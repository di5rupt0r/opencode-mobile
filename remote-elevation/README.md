# Remote elevation for OpenCode

Approve administrator actions from your phone with a fingerprint, inside the
OpenCode app. No desktop UAC prompt, no Telegram, no browser juggling.

```text
agent ── elevation_run tool ──► gate (PC, admin service, loopback)
                                  │ creates a signed-approval request
                                  ▼
OpenCode permission ("elevate") ──► push ──► phone app
                                  │ tap Approve ──► fingerprint prompt
                                  │ phone signs the exact command snapshot
                                  ▼
gate verifies the ECDSA signature ──► executes as administrator
                                  ▼
agent receives output / exit code and continues
```

## Why it is shaped this way

- The agent runs as the interactive user, so anything running in the OpenCode
  server process is not a security boundary. The gate is a separate service
  under a dedicated local administrator (`oc-elevate`) whose state directory
  is ACL-locked against the interactive user.
- The phone holds an EC P-256 key in Android Keystore
  (`setUserAuthenticationRequired`), so a signature exists only after a
  biometric unlock. Approval inside the app is therefore worth more than a
  tap on any other client.
- The gate executes its own stored snapshot of the command, and the signature
  covers a hash of that snapshot. Showing one command and running another
  fails verification.
- A plain OpenCode "Allow once" (notification actions, voice, another client)
  executes nothing: the gate still waits for the phone signature and the
  request expires after 10 minutes.
- Optional leases: one fingerprint approval can keep admin open for a single
  chat for 5, 10, 15 minutes or a custom 1–60 (hard cap, no "always"). The
  phone can end it instantly (revoking only lowers privilege, so no
  signature); it also expires on its own.

## Pieces

| Path | What |
| --- | --- |
| `gate/` | Go service (stdlib only). `serve`, `enroll <pem>`, `revoke-all`, `status`. |
| `opencode-plugin/elevation.ts` | OpenCode plugin exposing the `elevation_run` tool. |
| Android app (`feature/remote-elevation` branch) | Elevation panel in the request dock, key setup, biometric signing, lease UI. Behind the **Remote Elevation** Experimental switch. |

## Wire contract

Canonical approval text (LF-joined, SHA-256, ECDSA P-256, DER signature):

```text
opencode-elevation/v1
<requestId>
<sessionID>
<sha256hex(command)>
<sha256hex(directory)>
<leaseMinutes 0..60, clamped>
<expiresAt unix seconds>
```

Revoke is unsigned (`POST /revoke` with `{sessionID}`): it only lowers privilege.

Gate HTTP (loopback `127.0.0.1:48152`, published to the phone with
`tailscale serve --bg --https=443 http://127.0.0.1:48152`):

| Endpoint | Caller | Notes |
| --- | --- | --- |
| `POST /requests` | plugin | snapshot + 10 min expiry |
| `POST /requests/{id}/approve` | phone | signature-gated; idempotent retries |
| `POST /requests/{id}/cancel` | plugin | on permission reject |
| `GET /requests/{id}` | plugin | status/output poll |
| `GET /lease?sessionID=` | plugin | lease check before prompting |
| `POST /leased` | plugin | execute under an active lease |
| `POST /revoke` | phone | ends the lease (unsigned: de-escalation only) |
| `POST /pair/start` | phone | handshake initiation (Policy A: unauthenticated, single pending, 5 min TTL) |
| `POST /pair/finish` | phone | biometric signature over SAS-bound transcript; enrolls the key |
| `GET /pair/pending` | plugin (loopback) | SAS for relay into the user's session chat |
| `POST /pair/cancel` | phone | drops the pending pairing |
| `GET /pair/status?keyID=` | phone | enrolled? + gate SPKI (pinning) |

Pairing handshake: phone sends approval SPKI + ephemeral ECDH pub + nonce;
gate answers nonce + ephemeral pub + its persistent identity SPKI. Both
derive ECDH shared secret; SAS = first 6 digits of SHA-256 over the
transcript (format pinned by matching Go/Kotlin test vectors). The plugin
posts the gate SAS into the most recent session chat; the user compares it
with the panel digits and confirms with a fingerprint. Enrollment completes
only on that signed finish — initiation alone enrolls nothing. The elevated
CLI `enroll <pem>` / `revoke-key <id>` remain as break-glass.

## Setup

1. **Gate (PC, elevated PowerShell):** `.\install-gate.ps1` — creates the
   `oc-elevate` service account, locks `%ProgramData%\OpenCodeElevation`,
   installs and starts the service. Then run the printed `tailscale serve`
   command.
2. **Plugin:** copy `opencode-plugin/elevation.ts` to
   `~/.config/opencode/plugins/elevation/index.ts` (or reference the folder
   from `opencode.json`) with options
   `{ "gateUrl": "http://127.0.0.1:48152", "publicGateUrl": "https://<machine>.<tailnet>.ts.net" }`,
   and force the prompt with the permission rule
   `{ "action": "elevate", "resource": "*", "effect": "ask" }` — without it the
   default allow resolves instantly and nothing reaches the phone.
3. **Phone:** enable **Remote Elevation** under Settings › Experimental. When
   an elevation request arrives, the panel offers **Set up phone approval**:
   it creates the key, then **Pair This Phone** runs the handshake above —
   compare the SAS in your chat with the panel digits and confirm with your
   fingerprint. No PC terminal step (CLI enroll remains break-glass).
   Afterwards, elevation requests show the exact command and reason; Approve
   asks for your fingerprint, then optionally keeps the chat leased.
4. **After an app reinstall** the key is gone: the panel detects
   "not enrolled" and offers Pair again — same handshake, no PC access needed.

## Dual-path approval (PC + phone)

The agent asks on **both** paths at once, because the user may answer from
either client: a background `sudo` (desktop UAC) launched first, and
`elevation_run` (phone fingerprint) right after. First approval wins:

- Phone first → gate executes; the desktop UAC can be declined/ignored
  (Yes would run the command twice — prefer idempotent commands).
- UAC first → deny/cancel the pending `elevate` permission immediately so
  `elevation_run` returns instead of polling to expiry.
- A desktop TUI "Allow" on `elevate` executes nothing without the phone
  signature; it is never an effective approval on its own.
- With an active lease, `elevation_run` alone suffices (prompt skipped).

The global `AGENTS.md` "Admin rights" rule documents this protocol.

## Operating

- `gate.exe status` — enrolled keys, active leases, pending requests.
- `gate.exe revoke-all` — kill every lease immediately (elevated).
- Audit trail: `%ProgramData%\OpenCodeElevation\audit.log`.
- Uninstall: stop/delete the service and remove the state directory (see the
  header of `install-gate.ps1`). Local UAC / Windows `sudo` are untouched and
  remain the at-the-desk fallback.

## Integrating onto `android11-api30`

This work lives on `feature/remote-elevation`, branched from the Android 11
port's tip, touching almost only new files. The port commit itself modified
`MainActivity.kt`, `SessionNotifications.kt`, `NotificationPermissionActivity.kt`
and a few UI files; this feature modifies none of those. To integrate:

```sh
git checkout android11-api30
git cherry-pick feature/remote-elevation   # or merge, if the port has not moved
```

Expected conflict surface, if the port moved meanwhile: `SessionFeature.kt`
(state fields, actions, dependency accessor, reducer chain), `SessionFeatureRequests.kt`
(auto-accept skip + reply guard), `SessionViewComposer.kt` (panel swap in
`RequestPanelContent`), `ExperimentalFeature.kt` + its stable-order test, and the
two `strings.xml` files. Everything else is new files. The feature code uses no
API above 30 (`BiometricPrompt`/`KeyGenParameterSpec` platform APIs), so no
version gating should be needed on the port; `minSdk` differences are already
handled by the port's `OpenCodePlugins.kt` pin.

## Threat model, honestly

- Anyone holding the phone key (unlocked phone, enrolled fingerprint) can
  approve. Treat the phone like the admin credential it is.
- A local process running as the interactive user can create gate requests
  and use an active lease, but cannot forge approvals, enroll keys, or read
  gate state. It can deny service by flooding pending requests (capped).
- The gate is a small loopback HTTP service; keep it on loopback behind
  `tailscale serve`, never bind it to a LAN/WAN address.
