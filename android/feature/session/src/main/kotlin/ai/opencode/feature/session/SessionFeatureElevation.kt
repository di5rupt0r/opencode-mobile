package ai.opencode.feature.session

import ai.opencode.core.experiments.ExperimentalFeature
import ai.opencode.core.store.Effect
import ai.opencode.core.store.Reduced
import ai.opencode.feature.composer.RequestDockFeature
import ai.opencode.feature.session.SessionFeature.Action
import ai.opencode.feature.session.SessionFeature.State
import ai.opencode.feature.system.elevation.ElevationFailure
import ai.opencode.server.OpenCodeClientError
import ai.opencode.server.model.OpenCodePermissionReply
import kotlinx.coroutines.CancellationException

// Remote elevation (Experimental): the phone-side half of the gate contract.
// The panel collects a biometric signature; these effects deliver it to the
// gate and only then answer the permission, so a bare permission reply from
// any client never runs a command.

internal fun SessionFeature.reduceElevation(state: State, action: Action): Reduced<State, Action>? {
    return when (action) {
        Action.ElevationKeyCreateTapped -> {
            if (!experimentalFeatures(ExperimentalFeature.remoteElevation)) return Reduced(state)
            // An existing key stays: replacing it would unenroll this phone at the gate.
            if (state.elevationKeyReady || elevationClient.hasKey()) {
                return Reduced(state.copy(elevationKeyReady = true, elevationPublicKeyPem = state.elevationPublicKeyPem ?: elevationClient.publicKeyPem()))
            }
            val client = elevationClient
            val effect = Effect.run<Action> { send ->
                try {
                    send(Action.ElevationKeyCreated(client.createKey()))
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    send(Action.ElevationFailed(error.message ?: "Couldn’t create the approval key"))
                }
            }
            return Reduced(state.copy(elevationError = null), effect)
        }

        is Action.ElevationKeyCreated -> Reduced<State, Action>(
            state.copy(
                elevationKeyReady = true,
                elevationPublicKeyPem = action.publicKeyPem,
                elevationError = null,
            ),
        )

        is Action.ElevationSigned -> {
            if (!experimentalFeatures(ExperimentalFeature.remoteElevation)) return Reduced(state)
            val dock = state.requestDock
            val request = dock.permissionRequests.firstOrNull { it.id == action.permissionID } ?: return Reduced(state)
            if (request.id in dock.respondingRequestIDs) return Reduced(state)
            val elevation = ElevationRequest.parse(request) ?: return Reduced(state)
            val leaseMinutes = action.leaseMinutes.coerceIn(0, ElevationRequest.MAX_LEASE_MINUTES)
            val server = state.server
            val client = elevationClient
            val next = state.copy(
                elevationError = null,
                requestDock = dock.copy(
                    respondingRequestIDs = dock.respondingRequestIDs + request.id,
                    requestErrors = dock.requestErrors - request.id,
                ),
            )
            val effect = Effect.run<Action> { send ->
                try {
                    val keyID = client.keyID() ?: throw ElevationFailure("no approval key on this phone")
                    val leaseExpiresAt = client.approve(
                        elevation.gateURL,
                        elevation.requestID,
                        keyID,
                        action.signature,
                        leaseMinutes,
                    )
                    if (leaseMinutes > 0 && leaseExpiresAt != null) {
                        send(Action.ElevationApproved(elevation.sessionID, leaseExpiresAt, elevation.gateURL))
                    }
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    send(Action.ElevationFailed(error.message ?: "Couldn’t approve the elevation request", request.id))
                    return@run
                }
                val replyError = try {
                    openCodeClient.replyPermission(server, request.sessionID, request.id, OpenCodePermissionReply.Once, null)
                    null
                } catch (error: CancellationException) {
                    throw error
                } catch (error: OpenCodeClientError) {
                    error
                } catch (error: Exception) {
                    OpenCodeClientError(error.message ?: "Couldn’t send the reply")
                }
                if (replyError != null) send(Action.ElevationFailed(replyError.message, request.id))
                send(
                    Action.RequestDock(
                        RequestDockFeature.Action.ResponseFinished(request.sessionID, request.id, replyError),
                    ),
                )
            }
            return Reduced(next, effect)
        }

        is Action.ElevationApproved -> Reduced<State, Action>(
            state.copy(
                elevationLeaseSessionID = action.sessionID,
                elevationLeaseExpiresAtEpochSec = action.leaseExpiresAtEpochSec,
                elevationLeaseGateURL = action.gateURL,
                elevationError = null,
            ),
        )

        Action.ElevationLeaseEndTapped -> {
            if (!experimentalFeatures(ExperimentalFeature.remoteElevation)) return Reduced(state)
            val sessionID = state.elevationLeaseSessionID ?: return Reduced(state)
            val gateURL = state.elevationLeaseGateURL ?: return Reduced(state)
            val client = elevationClient
            val effect = Effect.run<Action> { send ->
                try {
                    client.revoke(gateURL, sessionID)
                    send(Action.ElevationLeaseEnded)
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    send(Action.ElevationFailed(error.message ?: "Couldn’t end admin access"))
                }
            }
            return Reduced(state.copy(elevationError = null), effect)
        }

        Action.ElevationLeaseEnded -> Reduced<State, Action>(
            state.copy(
                elevationLeaseSessionID = null,
                elevationLeaseExpiresAtEpochSec = null,
                elevationLeaseGateURL = null,
                elevationError = null,
            ),
        )

        is Action.ElevationFailed -> {
            val dock = state.requestDock
            val responding = action.requestID?.let { dock.respondingRequestIDs - it } ?: dock.respondingRequestIDs
            Reduced<State, Action>(
                state.copy(
                    elevationError = action.message,
                    requestDock = dock.copy(respondingRequestIDs = responding),
                ),
            )
        }

        else -> return null
    }
}
