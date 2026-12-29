package ai.opencode.feature.session

import ai.opencode.server.model.OpenCodeJSONValue
import ai.opencode.server.model.OpenCodePermissionRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class ElevationRequestTests {
    private fun permission(
        action: String = "elevate",
        metadata: Map<String, OpenCodeJSONValue>? = null,
        resources: List<String> = listOf("elev-1"),
    ) = OpenCodePermissionRequest(
        id = "per_1",
        sessionID = "ses_1",
        action = action,
        resources = resources,
        metadata = metadata,
    )

    private fun metadata() = mapOf(
        "command" to OpenCodeJSONValue.Str("Restart-Service wuauserv"),
        "directory" to OpenCodeJSONValue.Str("C:\\work"),
        "reason" to OpenCodeJSONValue.Str("Apply the pending update"),
        "gateUrl" to OpenCodeJSONValue.Str("https://pc.tailnet.ts.net"),
        "requestId" to OpenCodeJSONValue.Str("elev-1"),
        "expiresAt" to OpenCodeJSONValue.Number(1_800_000_000.0),
    )

    private fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    @Test
    fun parsesElevateMetadata() {
        val elevation = ElevationRequest.parse(permission(metadata = metadata()))
        assertEquals("elev-1", elevation?.requestID)
        assertEquals("ses_1", elevation?.sessionID)
        assertEquals("Restart-Service wuauserv", elevation?.command)
        assertEquals("https://pc.tailnet.ts.net", elevation?.gateURL)
        assertEquals(1_800_000_000L, elevation?.expiresAtEpochSec)
    }

    @Test
    fun rejectsOtherActionsAndIncompleteMetadata() {
        assertNull(ElevationRequest.parse(permission(action = "shell", metadata = metadata())))
        assertNull(ElevationRequest.parse(permission(metadata = metadata() - "gateUrl")))
        assertNull(ElevationRequest.parse(permission(metadata = null)))
    }

    @Test
    fun sasMatchesTheGateVector() {
        // Same fixed inputs as the gate test (pair_test.go): 414909.
        assertEquals(
            "414909",
            ElevationPairing.sas("QUFBQUFB", "QkJCQkJC", "Q0NDQ0ND", "ERERERE=", "R0dHR0c=", "test-phone", "shared-secret".toByteArray(Charsets.UTF_8)),
        )
    }

    @Test
    fun canonicalApproveBindsTheSnapshotAndLease() {
        val elevation = ElevationRequest.parse(permission(metadata = metadata()))!!
        val expected = listOf(
            "opencode-elevation/v1",
            "elev-1",
            "ses_1",
            sha256Hex("Restart-Service wuauserv"),
            sha256Hex("C:\\work"),
            "5",
            "1800000000",
        ).joinToString("\n")
        assertEquals(expected, elevation.canonicalApprove(5).decodeToString())
        assertTrue(!elevation.canonicalApprove(5).contentEquals(elevation.canonicalApprove(0)))
    }

}
