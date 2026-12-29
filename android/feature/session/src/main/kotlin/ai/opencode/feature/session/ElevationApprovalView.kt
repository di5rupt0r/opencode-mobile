package ai.opencode.feature.session

import ai.opencode.core.R as CoreR
import ai.opencode.core.dependencies.dependency
import ai.opencode.core.ui.OpenCodeButtonRole
import ai.opencode.core.ui.OpenCodePrimaryButton
import ai.opencode.core.ui.OpenCodeSecondaryButton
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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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
    var customLeaseMinutes by remember(permission.id) { mutableStateOf("") }
    val leaseMinutes = if (leaseChoice < 0) {
        customLeaseMinutes.toIntOrNull()?.coerceIn(1, ElevationRequest.MAX_LEASE_MINUTES)
            ?: ElevationRequest.MAX_LEASE_MINUTES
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

        if (hasExistingKey || keyReady) {
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_none),
                description = null,
                selected = leaseChoice == 0,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = 0 }
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_five),
                description = null,
                selected = leaseChoice == 5,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = 5 }
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_ten),
                description = null,
                selected = leaseChoice == 10,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = 10 }
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_fifteen),
                description = null,
                selected = leaseChoice == ElevationRequest.MAX_LEASE_MINUTES,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = ElevationRequest.MAX_LEASE_MINUTES }
            RequestOptionRow(
                title = stringResource(R.string.session_elevation_lease_custom),
                description = null,
                selected = leaseChoice < 0,
                multiple = false,
                enabled = !responding,
            ) { leaseChoice = -1 }
            if (leaseChoice < 0) {
                LeaseMinutesField(
                    text = customLeaseMinutes,
                    enabled = !responding,
                    hint = stringResource(R.string.session_elevation_lease_minutes_hint),
                ) { typed ->
                    customLeaseMinutes = typed.filter { it.isDigit() }.take(2)
                }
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
                enabled = (hasExistingKey || keyReady) && !responding,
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
private fun LeaseMinutesField(text: String, enabled: Boolean, hint: String, onChange: (String) -> Unit) {
    val colors = OpenCodeTheme.colors
    Column(Modifier.fillMaxWidth().padding(start = 34.dp)) {
        HorizontalDivider(color = colors.border)
        TextField(
            value = text,
            onValueChange = onChange,
            enabled = enabled,
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            placeholder = { Text(hint, style = OpenCodeTextStyles.body, color = colors.tertiaryText) },
            textStyle = OpenCodeTextStyles.body.copy(color = colors.text),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                disabledContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
                disabledIndicatorColor = Color.Transparent,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .semantics { contentDescription = hint },
        )
    }
}
