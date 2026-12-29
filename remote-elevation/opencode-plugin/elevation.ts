import { Plugin } from "@opencode/plugin"

// elevation_run: run one PowerShell command through the elevation gate.
//
// The gate (../gate) stores the exact command and executes it only after a
// signature from the enrolled phone key approves that snapshot. This tool
// creates the gate request, surfaces a permission the phone app answers with
// a biometric approval, then waits for the gate's result. A plain permission
// "allow" executes nothing by itself: without the phone signature the gate
// request expires.
//
// Options (opencode.json plugins entry):
//   gateUrl        loopback URL of the gate (default http://127.0.0.1:48152)
//   publicGateUrl  URL the phone uses (the `tailscale serve` HTTPS URL)

const POLL_MS = 1_000
const EXECUTION_POLL_LIMIT_MS = 16 * 60_000

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

type GateRequest = {
  id: string
  status: string
  output?: string
  exitCode?: number
  expiresAt: number
}

export default Plugin.define({
  id: "elevation",
  async setup(ctx) {
    const gateUrl = String(ctx.options.gateUrl ?? "http://127.0.0.1:48152").replace(/\/$/, "")
    const publicGateUrl = String(ctx.options.publicGateUrl ?? gateUrl).replace(/\/$/, "")

    async function gate(path: string, init?: RequestInit): Promise<any> {
      const response = await fetch(`${gateUrl}${path}`, {
        ...init,
        headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
      })
      const body: any = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(body?.error ?? `gate HTTP ${response.status}`)
      return body
    }

    async function waitForResult(id: string, signal?: AbortSignal): Promise<GateRequest> {
      const deadline = Date.now() + EXECUTION_POLL_LIMIT_MS
      for (;;) {
        if (signal?.aborted) throw new Error("interrupted while waiting for the elevation gate")
        const request: GateRequest = await gate(`/requests/${id}`)
        if (["completed", "failed", "denied", "expired", "cancelled"].includes(request.status)) {
          return request
        }
        if (Date.now() > deadline) throw new Error(`elevation request ${id} still ${request.status}`)
        await sleep(POLL_MS)
      }
    }

    function resultText(request: GateRequest): string {
      if (request.status === "completed" || request.status === "failed") {
        const head = `Elevation gate: ${request.status} (exit ${request.exitCode ?? "?"})`
        return request.output ? `${head}\n${request.output}` : head
      }
      return `Elevation gate: ${request.status}. The command did not run.`
    }

    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "elevation",
        description: "Run a command as administrator through the elevation gate, approved with a fingerprint on the phone.",
      })
      editor.add({
        name: "run",
        description:
          "Run a PowerShell command with administrator rights via the elevation gate. The user approves on their phone with a fingerprint; an active approval lease for this chat (up to 60 minutes) skips the prompt. Per AGENTS.md, launch this concurrently with a background sudo attempt so the user can approve on PC or phone, whichever comes first. Use only when the task truly needs admin rights, and say why in reason.",
        input: {
          type: "object",
          properties: {
            command: { type: "string", description: "The exact PowerShell command to run elevated." },
            directory: { type: "string", description: "Working directory for the command. Optional." },
            reason: { type: "string", description: "One line on why admin rights are needed, shown to the user. Optional." },
          },
          required: ["command"],
          additionalProperties: false,
        },
        options: { codemode: false },
        execute: async (input: any, context: any) => {
          const command = String(input.command ?? "")
          const directory = String(input.directory ?? "")
          const reason = String(input.reason ?? "")
          const sessionID = String(context.sessionID)
          try {
            const lease = await gate(`/lease?sessionID=${encodeURIComponent(sessionID)}`)
            if (lease?.active) {
              const leased = await gate("/leased", {
                method: "POST",
                body: JSON.stringify({ sessionID, command, directory, reason }),
              })
              const done = await waitForResult(leased.id, context.signal)
              return { content: resultText(done) }
            }
          } catch (error) {
            return { content: `Elevation gate unreachable at ${gateUrl}: ${String(error)}` }
          }

          let created: GateRequest
          try {
            created = await gate("/requests", {
              method: "POST",
              body: JSON.stringify({ sessionID, command, directory, reason }),
            })
          } catch (error) {
            return { content: `Elevation gate unreachable at ${gateUrl}: ${String(error)}` }
          }

          try {
            await ctx.permission.assert({
              sessionID: context.sessionID,
              agent: context.agent,
              source: { type: "tool", messageID: context.messageID, id: context.id },
              action: "elevate",
              resources: [created.id],
              metadata: {
                command,
                directory,
                reason,
                gateUrl: publicGateUrl,
                requestId: created.id,
                expiresAt: created.expiresAt,
              },
            })
          } catch (error) {
            await gate(`/requests/${created.id}/cancel`, { method: "POST", body: "{}" }).catch(() => {})
            throw error
          }

          try {
            const done = await waitForResult(created.id, context.signal)
            return { content: resultText(done) }
          } catch (error) {
            await gate(`/requests/${created.id}/cancel`, { method: "POST", body: "{}" }).catch(() => {})
            return { content: `Elevation gate: ${String(error)}` }
          }
        },
      })
    })

    // Pairing relay: when the phone starts a pairing handshake, post the
    // gate's SAS digits into the user's most recent session chat so they can
    // compare them against the panel on the phone. Best-effort background
    // poll; the gate pending entry expires on its own.
    const controller = new AbortController()
    void (async () => {
      let relayedFor = ""
      while (!controller.signal.aborted) {
        try {
          const pending: any = await gate("/pair/pending").catch(() => null)
          if (pending?.sas && pending.sas !== relayedFor) {
            relayedFor = pending.sas
            const page: any = await ctx.session.list({ limit: 20 }).catch(() => null)
            const items: any[] = page?.items ?? page?.data ?? page?.sessions ?? []
            const best = [...items].sort(
              (a: any, b: any) => (b.time?.updated ?? 0) - (a.time?.updated ?? 0),
            )[0]
            if (best?.id) {
              await ctx.session
                .synthetic({
                  sessionID: best.id,
                  text: `Elevation pairing code: ${pending.sas}. Compare it with the digits in the elevation panel on your phone, then confirm there.`,
                })
                .catch(() => {})
            }
          }
          if (!pending) relayedFor = ""
        } catch {
          // Gate unreachable: retry on the next tick.
        }
        await sleep(5_000)
      }
    })()
    return () => controller.abort()
  },
})
