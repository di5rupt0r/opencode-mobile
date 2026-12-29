package ai.opencode.feature.session

import ai.opencode.core.R as CoreR
import ai.opencode.core.dependencies.dependency
import ai.opencode.core.sharing.shared
import ai.opencode.core.ui.OpenCodeButtonRole
import ai.opencode.core.ui.OpenCodePrimaryButton
import ai.opencode.core.ui.OpenCodeSecondaryButton
import ai.opencode.core.ui.OpenCodeShape
import ai.opencode.core.ui.OpenCodeSurfaces
import ai.opencode.core.ui.OpenCodeTextStyles
import ai.opencode.core.ui.OpenCodeTheme
import ai.opencode.core.ui.appFormattingLocale
import ai.opencode.feature.composer.R as ComposerR
import ai.opencode.feature.composer.RequestErrorLine
import ai.opencode.feature.composer.RequestOptionRow
import ai.opencode.feature.system.elevation.ElevationClient
import ai.opencode.feature.transcript.rows.TranscriptFonts
import ai.opencode.server.model.OpenCodePermissionRequest
import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.util.Base64
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.ui.draw.clip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date

/**
 * The docked elevation request, in place of the permission choices: the exact
 * command the gate stored, the lease choice, and a fingerprint approval.
 * Signing happens here (the prompt needs an Activity); delivering the
 * signature and answering the permission are the reducer's effects.
 */
@Composable
fun ElevationPanel(
    permission: OpenCodePermissionRequest,
    elevation: ElevationRequest,
    keyReady: Boolean,
    publicKeyPem: String?,
    leaseSessionID: String?,
    leaseExpiresAtEpochSec: Long?,
    responding: Boolean,
    error: String?,
    onCreateKey: () -> Unit,
    onSigned: (signature: String, leaseMinutes: Int) -> Unit,
    onRevoke: () -> Unit,
    onDeny: () -> Unit,
) {
    val colors = OpenCodeTheme.colors
    val client = dependency(ElevationClient)
    val hasExistingKey = remember { keyReady || client.hasKey() }
    val context = LocalContext.current
    var leaseChoice by remember(permission.id) { mutableIntStateOf(0) }
    var customLeaseMinutes by remember(permission.id) { mutableIntStateOf(45) }
    val leaseMinutes = if (leaseChoice < 0) {
        customLeaseMinutes.coerceIn(1, ElevationRequest.MAX_LEASE_MINUTES)
    } else {
        leaseChoice
    }
    var promptError by remember(permission.id) { mutableStateOf<String?>(null) }
    val biometricTitle = stringResource(R.string.session_elevation_biometric_title)
    val biometricSubtitle = stringResource(R.string.session_elevation_biometric_subtitle)
    val unavailableText = stringResource(R.string.session_elevation_unavailable)
    val cancelText = stringResource(CoreR.string.common_cancel)

    fun authenticate(canonical: ByteArray, deliver: (String) -> Unit) {
        val activity = context as? Activity
        if (activity == null) {
            promptError = unavailableText
            return
        }
        val signer = try {
            client.prepareSignature(canonical)
        } catch (_: Exception) {
            promptError = unavailableText
            return
        }
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(biometricTitle)
            .setSubtitle(biometricSubtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton(cancelText, activity.mainExecutor) { _, _ -> }
            .build()
        prompt.authenticate(
            BiometricPrompt.CryptoObject(signer),
            CancellationSignal(),
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val signature = runCatching { client.finishSign(signer) }.getOrNull()
                    if (signature != null) deliver(signature) else promptError = unavailableText
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    promptError = errString.toString()
                }
            },
        )
    }

    val leaseActive = leaseSessionID == elevation.sessionID &&
        (leaseExpiresAtEpochSec ?: 0L) > System.currentTimeMillis() / 1000

    val scope = rememberCoroutineScope()
    var enrolledStatus by remember(permission.id) { mutableStateOf<Boolean?>(null) }
    var pairing by remember(permission.id) { mutableStateOf<PairingUi?>(null) }
    val gateChangedText = stringResource(R.string.session_elevation_pair_gate_changed)
    LaunchedEffect(permission.id, hasExistingKey || keyReady) {
        if ((hasExistingKey || keyReady) && enrolledStatus == null) {
            val keyID = client.keyID()
            if (keyID != null) {
                runCatching { client.pairStatus(elevation.gateURL, keyID) }
                    .onSuccess { enrolledStatus = it.enrolled }
            }
        }
    }

    fun startPairing() {
        promptError = null
        scope.launch {
            try {
                val spkiB64 = client.approvalSpkiB64() ?: throw IllegalStateException(unavailableText)
                val approvalDer = Base64.decode(spkiB64, Base64.NO_WRAP)
                val ephemeral = ElevationPairing.ephemeralKeyPair()
                val phoneEph = ElevationPairing.x963(ephemeral.public)
                val noncePhone = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
                val start = client.pairStart(
                    elevation.gateURL,
                    spkiB64,
                    Base64.encodeToString(phoneEph, Base64.NO_WRAP),
                    Base64.encodeToString(noncePhone, Base64.NO_WRAP),
                    "android",
                )
                val pinned = shared(elevationGatePinKey).value
                if (pinned != null && pinned != start.gateSpkiB64) {
                    runCatching { client.pairCancel(elevation.gateURL) }
                    promptError = gateChangedText
                    return@launch
                }
                shared(elevationGatePinKey).set(start.gateSpkiB64)
                val gateEph = Base64.decode(start.ephemeralPubB64, Base64.NO_WRAP)
                val sharedSecret = ElevationPairing.sharedSecret(ephemeral.private, gateEph)
                val sas = ElevationPairing.sas(
                    spkiB64,
                    Base64.encodeToString(phoneEph, Base64.NO_WRAP),
                    start.ephemeralPubB64,
                    Base64.encodeToString(noncePhone, Base64.NO_WRAP),
                    start.nonceGateB64,
                    "android",
                    sharedSecret,
                )
                pairing = PairingUi(ephemeral.private, approvalDer, phoneEph, gateEph, noncePhone, start, sas)
            } catch (error: Exception) {
                promptError = error.message ?: unavailableText
            }
        }
    }

    fun confirmPairing() {
        val current = pairing ?: return
        promptError = null
        val canonical = ElevationPairing.finishCanonical(
            current.approvalDer,
            current.phoneEphemeral,
            Base64.decode(current.start.ephemeralPubB64, Base64.NO_WRAP),
            Base64.encodeToString(current.noncePhone, Base64.NO_WRAP),
            current.start.nonceGateB64,
            current.sas,
            current.start.expiresAtEpochSec,
        )
        authenticate(canonical) { signature ->
            scope.launch {
                try {
                    client.pairFinish(elevation.gateURL, signature)
                    enrolledStatus = true
                    pairing = null
                } catch (error: Exception) {
                    promptError = error.message ?: unavailableText
                }
            }
        }
    }

    fun cancelPairing() {
        pairing = null
        scope.launch { runCatching { client.pairCancel(elevation.gateURL) } }
    }

    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            stringResource(R.string.session_elevation_title),
            style = OpenCodeTextStyles.headline,
            color = colors.text,
        )
        if (elevation.reason.isNotEmpty()) {
            Text(elevation.reason, style = OpenCodeTextStyles.subheadline, color = colors.secondaryText)
        }
        SelectionContainer {
            Text(elevation.command, style = TranscriptFonts.codeFont, color = colors.text)
        }
        if (elevation.directory.isNotEmpty()) {
            Text(elevation.directory, style = OpenCodeTextStyles.footnote, color = colors.secondaryText)
        }

        if (leaseActive) {
            val until = DateFormat.getTimeInstance(DateFormat.SHORT, appFormattingLocale())
                .format(Date((leaseExpiresAtEpochSec ?: 0L) * 1000))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(R.string.session_elevation_lease_on, until),
                    style = OpenCodeTextStyles.subheadline,
                    color = colors.text,
                    modifier = Modifier.weight(1f),
                )
                OpenCodeSecondaryButton(
                    text = stringResource(R.string.session_elevation_end_lease),
                    enabled = !responding,
                    role = OpenCodeButtonRole.Destructive,
                    onClick = onRevoke,
                )
            }
        }

        if (!hasExistingKey && !keyReady) {
            Text(stringResource(R.string.session_elevation_setup_title), style = OpenCodeTextStyles.headline, color = colors.text)
            Text(stringResource(R.string.session_elevation_setup_body), style = OpenCodeTextStyles.subheadline, color = colors.secondaryText)
            OpenCodePrimaryButton(
                text = stringResource(R.string.session_elevation_setup_button),
                enabled = !responding,
                onClick = onCreateKey,
            )
        }
        if (publicKeyPem != null) {
            Text(stringResource(R.string.session_elevation_enroll_body), style = OpenCodeTextStyles.footnote, color = colors.secondaryText)
            SelectionContainer {
                Text(publicKeyPem, style = TranscriptFonts.toolFont, color = colors.secondaryText)
            }
        }

        if ((hasExistingKey || keyReady) && enrolledStatus == false && pairing == null) {
            Text(stringResource(R.string.session_elevation_pair_body), style = OpenCodeTextStyles.subheadline, color = colors.secondaryText)
            OpenCodePrimaryButton(
                text = stringResource(R.string.session_elevation_pair_button),
                enabled = !responding,
                onClick = { startPairing() },
            )
        }
        pairing?.let { current ->
            Text(
                current.sas,
                style = OpenCodeTextStyles.headline,
                color = colors.text,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                stringResource(R.string.session_elevation_pair_sas_hint),
                style = OpenCodeTextStyles.footnote,
                color = colors.secondaryText,
            )
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                OpenCodeSecondaryButton(
                    text = stringResource(CoreR.string.common_cancel),
                    enabled = !responding,
                    onClick = { cancelPairing() },
                )
                OpenCodePrimaryButton(
                    text = stringResource(R.string.session_elevation_pair_confirm),
                    enabled = !responding,
                    onClick = { confirmPairing() },
                )
            }
        }

        if ((hasExistingKey || keyReady) && enrolledStatus != false) {
            Text(
                stringResource(R.string.session_elevation_lease_label),
                style = OpenCodeTextStyles.footnote,
                color = colors.secondaryText,
                modifier = Modifier.padding(top = 2.dp),
            )
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_none),
                description = null,
                selected = leaseChoice == 0,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = 0 }
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_custom),
                description = null,
                selected = leaseChoice < 0,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = -1 }
            if (leaseChoice < 0) {
                LeaseStepper(
                    minutes = customLeaseMinutes,
                    enabled = !responding,
                    onMinutes = { customLeaseMinutes = it.coerceIn(1, ElevationRequest.MAX_LEASE_MINUTES) },
                )
            }
        }

        promptError?.let { RequestErrorLine(it) }
        error?.let { RequestErrorLine(it) }

        Row(
            Modifier.widthIn(max = 720.dp).fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OpenCodeSecondaryButton(
                text = stringResource(ComposerR.string.composer_request_deny),
                enabled = !responding,
                role = OpenCodeButtonRole.Destructive,
                onClick = onDeny,
            )
            Spacer(Modifier.weight(1f))
            OpenCodePrimaryButton(
                text = stringResource(R.string.session_elevation_approve),
                enabled = (hasExistingKey || keyReady) && enrolledStatus != false && !responding,
                modifier = Modifier.heightIn(min = 48.dp),
                onClick = {
                    promptError = null
                    authenticate(elevation.canonicalApprove(leaseMinutes)) { signature ->
                        onSigned(signature, leaseMinutes)
                    }
                },
            )
        }
    }
}

@Composable
private fun LeaseStepper(minutes: Int, enabled: Boolean, onMinutes: (Int) -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(top = 2.dp, bottom = 6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StepButton("-", enabled && minutes > 1) { onMinutes(minutes - 1) }
            Text(
                stringResource(R.string.session_elevation_lease_minutes_value, minutes),
                style = OpenCodeTextStyles.headline,
                color = OpenCodeTheme.colors.text,
                maxLines = 1,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                modifier = Modifier.widthIn(min = 68.dp, max = 76.dp),
            )
            StepButton("+", enabled && minutes < ElevationRequest.MAX_LEASE_MINUTES) { onMinutes(minutes + 1) }
        }
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            for (preset in listOf(5, 15, 30, 45, 60)) {
                LeaseChip(
                    label = stringResource(R.string.session_elevation_lease_minutes_value, preset),
                    selected = preset == minutes,
                    enabled = enabled,
                ) { onMinutes(preset) }
            }
        }
    }
}

@Composable
private fun LeaseChip(label: String, selected: Boolean, enabled: Boolean, onClick: () -> Unit) {
    val scheme = androidx.compose.material3.MaterialTheme.colorScheme
    val container = if (selected) scheme.primary else OpenCodeSurfaces.neutralFill
    val content = if (selected) scheme.onPrimary else OpenCodeTheme.colors.text
    androidx.compose.foundation.layout.Box(
        Modifier
            .width(54.dp)
            .height(44.dp)
            .clip(OpenCodeShape.control)
            .background(container)
            .border(OpenCodeSurfaces.border, OpenCodeShape.control)
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(label, style = OpenCodeTextStyles.subheadline, color = content, maxLines = 1)
    }
}

@Composable
private fun StepButton(label: String, enabled: Boolean, onClick: () -> Unit) {
    OpenCodeSecondaryButton(
        text = label,
        enabled = enabled,
        onClick = onClick,
        modifier = Modifier.widthIn(min = 48.dp),
    )
}

private data class PairingUi(
    val ephemeralPrivate: java.security.PrivateKey,
    val approvalDer: ByteArray,
    val phoneEphemeral: ByteArray,
    val gateEphemeral: ByteArray,
    val noncePhone: ByteArray,
    val start: ai.opencode.feature.system.elevation.ElevationPairStart,
    val sas: String,
) {
    override fun equals(other: Any?): Boolean =
        other is PairingUi && sas == other.sas && start.nonceGateB64 == other.start.nonceGateB64

    override fun hashCode(): Int = sas.hashCode() * 31 + start.nonceGateB64.hashCode()
}
