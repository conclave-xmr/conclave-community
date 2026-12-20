import { z } from 'zod'
import { ClientError, type ConclaveClient, type ErrorCode } from './ConclaveClient.ts'
import * as wire from './types.ts'

const errors: Record<number, ErrorCode> = {
  400: 'invalid_input', 401: 'unauthorized', 403: 'forbidden', 409: 'precondition_not_ready',
  410: 'expired', 413: 'too_large', 422: 'security_verification', 429: 'busy',
  503: 'network_tor_unreachable',
}
const credentials = z.object({csrf: wire.hex})
const vaults = z.object({vaults: wire.summary.array()})
const stream = z.object({handle: wire.hex})

function check(valid: unknown): asserts valid {
  if (!valid) throw new ClientError('invalid_response')
}

function id(value: string) {
  if (!wire.hex.safeParse(value).success) throw new ClientError('invalid_input')
  return value
}

function parse(text: string) {
  try { return JSON.parse(text) as unknown }
  catch { throw new ClientError('invalid_response') }
}

type Payload = object | undefined
type Output = z.ZodType | 'application/octet-stream' | 'image/svg+xml' | 'empty'

export class HttpConclaveClient implements ConclaveClient {
  #csrf?: string
  #generation = 0

  #invalidate() {
    this.#csrf = undefined
    this.#generation++
  }

  private request<T>(path: string, output: z.ZodType<T>, data?: Payload, signal?: AbortSignal): Promise<T>
  private request(path: string, output: 'empty', data: Payload): Promise<void>
  private request(path: string, output: 'application/octet-stream'|'image/svg+xml', data: Payload, signal?: AbortSignal): Promise<Blob>
  private async request(path: string, output: Output, data?: Payload, signal?: AbortSignal): Promise<unknown> {
    const generation = this.#generation
    const headers = new Headers()
    if (data && path !== '/session/bootstrap') {
      if (!this.#csrf) throw new ClientError('unauthorized')
      headers.set('X-Conclave-CSRF', this.#csrf)
    }
    if (data) headers.set('Content-Type', data instanceof Blob ? 'application/octet-stream' : 'application/json')
    try {
      const response = await fetch('/api' + path, {
        method: data ? 'POST' : 'GET', headers, signal, cache: 'no-store',
        credentials: 'same-origin', mode: 'same-origin', redirect: 'error',
        // Axum requires an explicit local Origin even though Referer is suppressed.
        referrer: '', referrerPolicy: 'same-origin',
        body: data instanceof Blob ? data : JSON.stringify(data),
      })
      if (!response.ok) {
        if (response.status === 401 && generation === this.#generation) this.#invalidate()
        if (response.status === 502) {
          const body = await response.json().catch(() => null)
          if (body?.error === 'daemon_upgrade_required') throw new ClientError('daemon_upgrade_required')
        }
        throw new ClientError(errors[response.status] ?? 'operational')
      }

      let value: unknown
      if (output === 'empty') {
        check(response.status === 204)
      } else if (typeof output === 'string') {
        const blob = await response.blob()
        check(blob.type.split(';')[0] === output)
        value = blob
      } else {
        const parsed = output.safeParse(parse(await response.text()))
        check(parsed.success)
        value = parsed.data
      }
      signal?.throwIfAborted()
      if (generation !== this.#generation) throw new ClientError('unauthorized')
      return value
    } catch (error) {
      signal?.throwIfAborted()
      if (error instanceof ClientError) throw error
      throw new ClientError('network')
    }
  }

  async bootstrap() {
    const {hash, pathname, search} = location
    if (!hash) return this.session()
    history.replaceState(null, '', pathname + search)
    const token = id(hash.slice('#token='.length))
    if (!hash.startsWith('#token=')) throw new ClientError('invalid_input')
    this.#csrf = (await this.request('/session/bootstrap', credentials, {token})).csrf
  }

  async session(signal?: AbortSignal) {
    this.#csrf = (await this.request('/session', credentials, undefined, signal)).csrf
  }

  async logout() {
    await this.request('/session/logout', 'empty', {})
    this.#invalidate()
  }

  async list(signal?: AbortSignal) {
    return (await this.request('/vaults', vaults, undefined, signal)).vaults
  }

  init(input: wire.Init) {
    return this.request('/vaults/init', wire.invitation, input)
  }

  join(input: wire.Join) {
    return this.request('/vaults/join', wire.summary, input)
  }

  private async state(vault: string, route: string, data?: Payload, signal?: AbortSignal) {
    const status = await this.request(`/vaults/${id(vault)}/${route}`, wire.status, data, signal)
    check(status.vault_id === vault)
    return status
  }

  status(vault: string, signal?: AbortSignal) {
    return this.state(vault, 'status', undefined, signal)
  }

  sync(vault: string) {
    return this.state(vault, 'sync', {})
  }

  async audit(vault: string, signal?: AbortSignal): Promise<wire.Audit> {
    const path = `/vaults/${id(vault)}/audit`
    const entries: wire.AuditEntry[] = []
    let head: string | undefined
    let cursor = ''
    let text = ''
    let offset = 0
    let previous = '0'.repeat(64)
    do {
      const page = await this.request(path + cursor, wire.page, undefined, signal)
      check(page.vault_id === vault)
      const {fragment, next, diagnostic, chain_valid, vault_id} = page
      if (!chain_valid) {
        check(diagnostic && !page.head && !fragment && !next && !page.entries.length)
        return {vault_id, chain_valid, diagnostic, head: null, entries: []}
      }
      check(page.head && !diagnostic)
      head ??= page.head
      check(head === page.head)
      if (fragment) {
        check(!page.entries.length && fragment.seq === String(entries.length + 1))
        check(fragment.offset === String(offset))
        text += fragment.text
        offset += new TextEncoder().encode(fragment.text).length
        if (!fragment.last) {
          check(next === `${fragment.seq}.${head}.${offset}`)
        } else {
          const row = wire.entry.safeParse(parse(text))
          check(row.success)
          page.entries.push(row.data)
          text = ''
          offset = 0
        }
      } else {
        check(offset === 0 && (page.entries.length || next === null))
      }
      for (const row of page.entries) {
        check(row.seq === String(entries.length + 1) && row.prev_entry_blake3 === previous)
        entries.push(row)
        previous = row.entry_blake3
      }
      if (next !== null && !offset) check(next === `${entries.length}.${head}`)
      cursor = next === null ? '' : '?after=' + next
    } while (cursor)
    check(!offset && previous === head)
    return {vault_id: vault, chain_valid: true, head, diagnostic: null, entries}
  }

  propose(vault: string, input: wire.Compose) {
    return this.state(vault, 'proposals', input)
  }

  async inspect(vault: string, proposal: string, signal?: AbortSignal) {
    const path = `/vaults/${id(vault)}/proposals/${id(proposal)}/inspect`
    const result = await this.request(path, wire.inspection, {}, signal)
    check(result.vault_id === vault && result.proposal_id === proposal)
    return result
  }

  async approve(vault: string, proposal: string, pins: wire.Review) {
    const parsed = wire.review.safeParse(pins)
    if (!parsed.success) throw new ClientError('invalid_input')
    return this.state(vault, `proposals/${id(proposal)}/approve`, parsed.data)
  }

  async reject(vault: string, proposal: string, reason: string) {
    return this.state(vault, `proposals/${id(proposal)}/reject`, {reason})
  }

  async cancel(vault: string, proposal: string) {
    return this.state(vault, `proposals/${id(proposal)}/cancel`, {})
  }

  async exportBundle(vault: string, peer?: number) {
    return this.request(`/vaults/${id(vault)}/airgap/export`, 'application/octet-stream', {peer})
  }

  async importBundle(vault: string, file: Blob) {
    return this.request(`/vaults/${id(vault)}/airgap/import`, wire.report, file)
  }

  async startQr(vault: string, input: wire.QrStart) {
    return (await this.request(`/vaults/${id(vault)}/airgap/qr/start`, stream, input)).handle
  }

  async nextQr(vault: string, handle: string, signal?: AbortSignal) {
    return this.request(`/vaults/${id(vault)}/airgap/qr/next`, 'image/svg+xml', {handle}, signal)
  }

  async pushQr(vault: string, handle: string, symbol: string) {
    return this.request(`/vaults/${id(vault)}/airgap/qr/push`, wire.progress, {handle, symbol})
  }

  async stopQr(vault: string, handle: string) {
    return this.request(`/vaults/${id(vault)}/airgap/qr/stop`, 'empty', {handle})
  }
}
