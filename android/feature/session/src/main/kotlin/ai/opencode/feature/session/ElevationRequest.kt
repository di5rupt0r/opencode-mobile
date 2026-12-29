package ai.opencode.feature.session

import ai.opencode.core.sharing.SharedKey
import ai.opencode.server.model.OpenCodeJSONValue
import ai.opencode.server.model.OpenCodePermissionRequest
import kotlinx.serialization.Serializable
import java.security.MessageDigest

/** A granted admin lease, persisted so it can be ended after an app restart. */
@Serializable
data class ElevationLease(
    val sessionID: String,
    val gateURL: String,
    val expiresAtEpochSec: Long,
)

val elevationLeaseKey: SharedKey<ElevationLease?> = SharedKey.appStorage("elevation-lease", null)

/** The gate identity SPKI (base64) pinned at first pairing; a changed gate key fails pairing. */
val elevationGatePinKey: SharedKey<String?> = SharedKey.appStorage("elevation-gate-pin", null)

/**
 * The pairing handshake derivations. These formulas must match the gate
 * (`remote-elevation/gate/pair.go`) byte for byte; both test suites pin the
 * same fixed SAS vector.
 */
object ElevationPairing {
    const val CONTEXT = "opencode-elevation-pair/v1"
    const val SAS_CONTEXT = "opencode-elevation-pair/v1/sas"
    const val FINISH_CONTEXT = "opencode-elevation-pair/finish/v1"

    fun sas(approvalSpkiB64: String, phoneEphemeralB64: String, gateEphemeralB64: String, noncePhoneB64: String, nonceGateB64: String, label: String, sharedSecret: ByteArray): String {
        val transcript = listOf(
            CONTEXT, approvalSpkiB64, phoneEphemeralB64, gateEphemeralB64,
            noncePhoneB64, nonceGateB64, label, sha256HexBytes(sharedSecret),
        ).joinToString("\n")
        val digest = sha256("$SAS_CONTEXT\n$transcript".toByteArray(Charsets.UTF_8))
        val value = java.nio.ByteBuffer.wrap(digest).int.toLong() and 0xFFFFFFFFL
        return "%06d".format(value % 1_000_000)
    }

    fun finishCanonical(approvalSpkiDer: ByteArray, phoneEphemeral: ByteArray, gateEphemeral: ByteArray, noncePhoneB64: String, nonceGateB64: String, sas: String, expiresAtEpochSec: Long): ByteArray =
        listOf(
            FINISH_CONTEXT,
            sha256HexBytes(approvalSpkiDer),
            sha256HexBytes(phoneEphemeral),
            sha256HexBytes(gateEphemeral),
            noncePhoneB64, nonceGateB64, sas, expiresAtEpochSec.toString(),
        ).joinToString("\n").toByteArray(Charsets.UTF_8)

    fun ephemeralKeyPair(): java.security.KeyPair =
        java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    fun x963(publicKey: java.security.PublicKey): ByteArray {
        val ec = publicKey as java.security.interfaces.ECPublicKey
        fun fixed(v: java.math.BigInteger): ByteArray {
            val bytes = v.toByteArray()
            val out = ByteArray(32)
            bytes.copyInto(out, 32 - minOf(bytes.size, 32), maxOf(0, bytes.size - 32))
            return out
        }
        return byteArrayOf(4) + fixed(ec.w.affineX) + fixed(ec.w.affineY)
    }

    fun publicKeyFromX963(bytes: ByteArray): java.security.PublicKey {
        val params = java.security.AlgorithmParameters.getInstance("EC").apply {
            init(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        val point = java.security.spec.ECPoint(
            java.math.BigInteger(1, bytes.copyOfRange(1, 33)),
            java.math.BigInteger(1, bytes.copyOfRange(33, 65)),
        )
        return java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.ECPublicKeySpec(point, params))
    }

    fun sharedSecret(ephemeralPrivate: java.security.PrivateKey, peerPublicX963: ByteArray): ByteArray {
        val secret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
            init(ephemeralPrivate)
            doPhase(publicKeyFromX963(peerPublicX963), true)
            generateSecret()
        }
        if (secret.size >= 32) return secret.copyOfRange(secret.size - 32, secret.size)
        return ByteArray(32 - secret.size) + secret
    }

    internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    internal fun sha256HexBytes(data: ByteArray): String =
        sha256(data).joinToString("") { "%02x".format(it) }
}

/**
 * An `elevate` permission as the elevation panel presents it: the gate
 * request the PC plugin created, its snapshot of the command, and where the
 * gate answers. The canonical texts below are the signature contract the
 * gate (`remote-elevation/gate`) verifies; they must not drift.
 */
data class ElevationRequest(
    /** The gate request's ID (also the permission's resource). */
    val requestID: String,
    val sessionID: String,
    /** The exact command stored in the gate. */
    val command: String,
    val directory: String,
    val reason: String,
    /** The gate's phone-reachable URL (its `tailscale serve` HTTPS address). */
    val gateURL: String,
    /** When the gate forgets this request, epoch seconds. */
    val expiresAtEpochSec: Long,
) {
    /** The approval text for a lease of [leaseMinutes] (0 = this command only). */
    fun canonicalApprove(leaseMinutes: Int): ByteArray = canonical(
        APPROVE_CONTEXT, requestID, sessionID, sha256Hex(command), sha256Hex(directory),
        leaseMinutes.toString(), expiresAtEpochSec.toString(),
    )

    companion object {
        /** The permission action the elevation plugin asks under. */
        const val ACTION = "elevate"

        /** Lease lengths the panel offers, in minutes, longest last. */
        val LEASE_MINUTES = listOf(0, 5, 15)

        const val MAX_LEASE_MINUTES = 60

        private const val APPROVE_CONTEXT = "opencode-elevation/v1"

        private fun canonical(vararg lines: String): ByteArray =
            lines.joinToString("\n").toByteArray(Charsets.UTF_8)

        internal fun sha256Hex(text: String): String =
            MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }

        /** The elevation a permission carries, or null when it isn't one (or lacks the gate's fields). */
        fun parse(request: OpenCodePermissionRequest): ElevationRequest? {
            if (request.action != ACTION) return null
            val metadata = request.metadata ?: return null
            fun text(key: String): String? = (metadata[key] as? OpenCodeJSONValue.Str)?.value
            val command = text("command")?.takeIf { it.isNotEmpty() } ?: return null
            val gateURL = text("gateUrl")?.takeIf { it.isNotEmpty() } ?: return null
            val expiresAt = (metadata["expiresAt"] as? OpenCodeJSONValue.Number)?.value?.toLong() ?: 0L
            return ElevationRequest(
                requestID = text("requestId") ?: request.resources.firstOrNull() ?: request.id,
                sessionID = request.sessionID,
                command = command,
                directory = text("directory") ?: "",
                reason = text("reason") ?: "",
                gateURL = gateURL,
                expiresAtEpochSec = expiresAt,
            )
        }
    }
}
