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
