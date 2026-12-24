import type { InterceptRequest, InterceptResponse, PendingDecision } from './types.js'

const REQUEST_TIMEOUT_MS = 30_000

// UnreachableError means no response arrived from the core. Any response, including
// an error status, is an answer from the core and must never trigger failOpen: an
// agent can provoke those with crafted arguments.
export class UnreachableError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause))
    this.name = 'UnreachableError'
  }
}

async function send(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) })
  } catch (err) {
    throw new UnreachableError(err)
  }
}

export class AegisClient {
  private readonly base: string
  private readonly apiKey: string

  constructor(base: string, apiKey: string) {
    this.base = base.replace(/\/$/, '')
    this.apiKey = apiKey
  }

  async intercept(req: InterceptRequest): Promise<InterceptResponse> {
    const body = JSON.stringify(req)
    const res = await send(`${this.base}/v1/intercept`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aegis-Key': this.apiKey,
      },
      body,
    })

    if (!res.ok) {
      const text = await res.text().catch(() => res.statusText)
      throw new Error(`aegis: intercept failed (${res.status}): ${text}`)
    }

    return res.json() as Promise<InterceptResponse>
  }

  // getDecision polls a deferred decision for its current resolution status.
  async getDecision(id: string, agentId: string): Promise<PendingDecision> {
    const url = `${this.base}/v1/decisions/${encodeURIComponent(id)}?agent_id=${encodeURIComponent(agentId)}`
    const res = await send(url, {
      method: 'GET',
      headers: { 'X-Aegis-Key': this.apiKey },
    })

    if (!res.ok) {
      const text = await res.text().catch(() => res.statusText)
      throw new Error(`aegis: decision poll failed (${res.status}): ${text}`)
    }

    return res.json() as Promise<PendingDecision>
  }
}
