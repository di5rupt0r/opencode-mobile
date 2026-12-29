package ai.opencode.feature.system.elevation

import ai.opencode.core.dependencies.DependencyKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.MessageDigest

/** A gate or key failure the panel can show verbatim. */
class ElevationFailure(message: String) : Exception(message)

data class ElevationPairStart(
    val nonceGateB64: String,
    val ephemeralPubB64: String,
    val gateSpkiB64: String,
    val expiresAtEpochSec: Long,
)

data class ElevationPairStatus(
    val enrolled: Boolean,
    val gateSpkiB64: String?,
)

/**
 * This phone's elevation approval key and its calls to the PC gate.
 *
 * The private half lives in Android Keystore behind biometric authentication:
 * [prepareSignature] starts a signature the system cancels unless the user
 * authenticates, and only [finishSign] after that authentication yields bytes
 * the gate accepts. The test value has no key and reaches no network.
 */
class ElevationClient(
    val hasKey: () -> Boolean = { false },
    /** The enrolled key's ID: the first 16 hex of SHA-256 over its SPKI encoding. */
    val keyID: () -> String? = { null },
    val publicKeyPem: () -> String? = { null },
    /** Creates the key (replacing any existing one) and returns its public key PEM. */
    val createKey: () -> String = { throw ElevationFailure("no elevation key") },
    /** Starts a biometric-bound signature over [canonical]. */
    val prepareSignature: (canonical: ByteArray) -> java.security.Signature = { throw ElevationFailure("no elevation key") },
    /** The DER signature, base64, once [prepareSignature]'s signer authenticated. */
    val finishSign: (signer: java.security.Signature) -> String = { throw ElevationFailure("no elevation key") },
    /** Approves [requestID] on the gate; returns the lease expiry (epoch seconds) if one was granted. */
    val approve: suspend (gateUrl: String, requestID: String, keyID: String, signatureB64: String, leaseMinutes: Int) -> Long? =
        { _, _, _, _, _ -> throw ElevationFailure("no elevation key") },
    /** Ends the session's lease. Revoking only lowers privilege, so it needs no signature. */
    val revoke: suspend (gateUrl: String, sessionID: String) -> Unit =
        { _, _ -> throw ElevationFailure("no elevation key") },
    /** This phone's approval public key, SPKI DER, base64. */
    val approvalSpkiB64: () -> String? = { null },
    /** Whether [keyID] is enrolled at the gate, and the gate's SPKI (base64) for pinning. */
    val pairStatus: suspend (gateUrl: String, keyID: String) -> ElevationPairStatus =
        { _, _ -> throw ElevationFailure("no elevation key") },
    /** Starts a pairing handshake; the gate answers with its nonce/ephemeral/SPKI. */
    val pairStart: suspend (gateUrl: String, approvalSpkiB64: String, ephemeralPubB64: String, noncePhoneB64: String, label: String) -> ElevationPairStart =
        { _, _, _, _, _ -> throw ElevationFailure("no elevation key") },
    /** Finishes pairing with the biometric signature; returns the enrolled key ID. */
    val pairFinish: suspend (gateUrl: String, signatureB64: String) -> String =
        { _, _ -> throw ElevationFailure("no elevation key") },
    /** Cancels a pending pairing on the gate. */
    val pairCancel: suspend (gateUrl: String) -> Unit =
        { throw ElevationFailure("no elevation key") },
) {
    companion object Key : DependencyKey<ElevationClient> {
        override val liveValue: ElevationClient by lazy { ElevationLive.client }
        override val testValue = ElevationClient()
    }
}

private object ElevationLive {
    private const val ALIAS = "opencode_elevation_v1"
    private const val KEYSTORE = "AndroidKeyStore"

    val client = ElevationClient(
        hasKey = { privateKey() != null },
        keyID = { publicKey()?.let(::keyIDOf) },
        publicKeyPem = { publicKey()?.let(::pemOf) },
        createKey = { pemOf(createKeyPair().public) },
        prepareSignature = { canonical ->
            val key = privateKey() ?: throw ElevationFailure("no elevation key")
            java.security.Signature.getInstance("SHA256withECDSA").apply {
                initSign(key)
                update(canonical)
            }
        },
        finishSign = { signer -> Base64.encodeToString(signer.sign(), Base64.NO_WRAP) },
        approve = { gateUrl, requestID, keyID, signature, leaseMinutes ->
            val body = JSONObject()
                .put("keyID", keyID)
                .put("signature", signature)
                .put("leaseMinutes", leaseMinutes)
            val response = post("$gateUrl/requests/$requestID/approve", body)
            if (response.has("leaseExpiresAt") && !response.isNull("leaseExpiresAt")) {
                response.optLong("leaseExpiresAt").takeIf { it > 0 }
            } else {
                null
            }
        },
        revoke = { gateUrl, sessionID ->
            val body = JSONObject().put("sessionID", sessionID)
            post("$gateUrl/revoke", body)
        },
        approvalSpkiB64 = { publicKey()?.let { Base64.encodeToString(it.encoded, Base64.NO_WRAP) } },
        pairStatus = { gateUrl, keyID ->
            val response = get("$gateUrl/pair/status?keyID=$keyID")
            ElevationPairStatus(
                enrolled = response.optBoolean("enrolled", false),
                gateSpkiB64 = response.optString("gateSpki").ifEmpty { null },
            )
        },
        pairStart = { gateUrl, approvalSpkiB64, ephemeralPubB64, noncePhoneB64, label ->
            val body = JSONObject()
                .put("approvalSpki", approvalSpkiB64)
                .put("ephemeralPub", ephemeralPubB64)
                .put("noncePhone", noncePhoneB64)
                .put("label", label)
            val response = post("$gateUrl/pair/start", body)
            ElevationPairStart(
                nonceGateB64 = response.optString("nonceGate"),
                ephemeralPubB64 = response.optString("ephemeralPub"),
                gateSpkiB64 = response.optString("gateSpki"),
                expiresAtEpochSec = response.optLong("expiresAt"),
            )
        },
        pairFinish = { gateUrl, signature ->
            val body = JSONObject().put("signature", signature)
            post("$gateUrl/pair/finish", body).optString("keyID")
        },
        pairCancel = { gateUrl ->
            post("$gateUrl/pair/cancel", JSONObject())
        },
    )

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun privateKey(): PrivateKey? =
        (keyStore().getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.privateKey

    private fun publicKey(): PublicKey? =
        (keyStore().getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.certificate?.publicKey

    private fun createKeyPair(): java.security.KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        generator.initialize(spec)
        return generator.generateKeyPair()
    }

    private fun keyIDOf(publicKey: PublicKey): String =
        MessageDigest.getInstance("SHA-256").digest(publicKey.encoded).joinToString("") { "%02x".format(it) }.take(16)

    private fun pemOf(publicKey: PublicKey): String {
        val body = Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
        val lines = body.chunked(64)
        return buildString {
            append("-----BEGIN PUBLIC KEY-----\n")
            lines.forEach { append(it).append('\n') }
            append("-----END PUBLIC KEY-----\n")
        }
    }

    private suspend fun get(url: String): JSONObject = withContext(Dispatchers.IO) {
        try {
            val connection = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 30_000
            }
            val status = connection.responseCode
            val text = (if (status in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            if (status !in 200..299) {
                val message = runCatching { JSONObject(text).optString("error") }.getOrNull()
                throw ElevationFailure(message?.ifEmpty { null } ?: "The elevation gate returned HTTP $status")
            }
            runCatching { JSONObject(text) }.getOrElse { throw ElevationFailure("The elevation gate sent an unreadable reply") }
        } catch (error: ElevationFailure) {
            throw error
        } catch (error: IOException) {
            throw ElevationFailure("Couldn’t reach the elevation gate")
        }
    }

    private suspend fun post(url: String, body: JSONObject): JSONObject = withContext(Dispatchers.IO) {
        try {
            val connection = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 10_000
                readTimeout = 30_000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val status = connection.responseCode
            val text = (if (status in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            if (status !in 200..299) {
                val message = runCatching { JSONObject(text).optString("error") }.getOrNull()
                throw ElevationFailure(message?.ifEmpty { null } ?: "The elevation gate returned HTTP $status")
            }
            runCatching { JSONObject(text) }.getOrElse { throw ElevationFailure("The elevation gate sent an unreadable reply") }
        } catch (error: ElevationFailure) {
            throw error
        } catch (error: IOException) {
            throw ElevationFailure("Couldn’t reach the elevation gate")
        }
    }
}
