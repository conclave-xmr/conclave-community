import { z } from 'zod'

const text = z.string()
const flag = z.boolean()
const count = z.int().nonnegative()
const seat = count.max(65535)
export const hex = text.regex(/^[0-9a-f]{64}$/)
export const u64 = text.refine(s =>
  /^(0|[1-9][0-9]{0,19})$/.test(s) && BigInt(s) <= 18446744073709551615n)

export function formatXmr(piconero: string): string {
  const digits = u64.parse(piconero).padStart(13, '0')
  return digits.slice(0, -12) + '.' + digits.slice(-12)
}

const identity = {
  vault_id: hex, name: text.nullable(), threshold_m: seat, total_n: seat,
  network: z.enum(['mainnet','testnet','stagenet']),
}
export const invitation = z.object({...identity, invite: text, invite_qr_svg: text.nullable()})
export type Invitation = z.infer<typeof invitation>
export type Init = Omit<Invitation,'vault_id'|'invite'|'invite_qr_svg'|'name'> & {
  alias: string, name?: string, airgap_only?: boolean
}
export type Join = {invite: string, alias: string, airgap?: boolean}

const substate = z.discriminatedUnion('substate', [
  z.object({substate: z.enum(['syncing','ready'])}),
  z.object({substate: z.literal('proposed'), active_proposal_id: hex, competing_count: count}),
  z.object({substate: z.literal('signing'), active_proposal_id: hex}),
])
const common = {
  ...identity,
  phase: z.discriminatedUnion('phase', [
    z.object({phase: z.enum(['joining','roster_locking','verifying_address'])}),
    z.object({phase: z.literal('kex_round'), round: count}),
    z.object({phase: z.literal('active'), epoch: u64, substate}),
    z.object({phase: z.literal('faulted'), reason: z.enum(['address_divergence','protocol_violation'])}),
  ]),
  balance_piconero: u64.nullable(), unlocked_balance_piconero: u64.nullable(),
  transport_status: z.enum(['offline','ready','online','offline_tor_unreachable']),
  halted_pending_recovery: flag,
}
export const summary = z.object({...common, current_epoch: u64, pending_actions: count})
export type VaultSummary = z.infer<typeof summary>

const proposal = z.object({proposal_id: hex, proposer: seat})
const baton = {
  ...proposal.shape, verified_intent_hash: hex, baton_step: seat, baton_signers: seat.array(),
  assigned_next: z.object({seat, timestamp_ms: u64}).nullable(),
}
export const status = z.object({
  ...common,
  airgap: z.object({ peers: z.object({ seat: seat.nullable(), pending: count }).array() }),
  active_proposal: z.object({
    ...baton, baton_owner: seat.nullable(), approvals: seat.array(), rejections: seat.array(), local_approved: flag,
  }).nullable(),
  pending_proposals: proposal.array(), quarantined_proposals: proposal.array(),
  local_alias: text, local_index: seat.nullable(), primary_address: text.nullable(),
  roster_members: z.object({index: seat, alias: text, synced: flag, sig_pk: hex, nostr_pk: hex}).array(),
  roster_hash: hex.nullable(), sas_words: text.nullable(), wallet_height: u64,
  synced_peers_count: count, required_sync_peers: count, sync_available: flag,
  transport_error: flag, wallet_error: flag, pending_outbox_len: count,
  recovery: z.object({epoch: u64, operation: text}).nullable(), halted_recovery_epochs: u64.array(),
})
export type VaultStatus = z.infer<typeof status>
export type Compose = {
  destinations: {address: string, amount_xmr: string}[], memo?: string, signers?: number[]
}
export const review = z.object({epoch: u64, verified_intent_hash: hex})
export type Review = z.infer<typeof review>
export const inspection = z.object({
  ...baton, vault_id: hex, epoch: u64, verified_locally: flag,
  recipients: z.object({address: text, amount_piconero: u64, amount_xmr: text})
    .refine(r => decimal(r.amount_piconero) === r.amount_xmr).array(),
  fee_piconero: u64, fee_xmr: text, change_piconero: u64, change_xmr: text,
  change_address: text, change_verified: flag, unlock_time: u64, amount_in_piconero: u64,
  eligible_signers: seat.array(), memo: text.nullable(),
}).refine(r => r.fee_xmr === decimal(r.fee_piconero) && r.change_xmr === decimal(r.change_piconero))

function decimal(amount: string) {
  return u64.safeParse(amount).success ? formatXmr(amount) : null
}
export type Inspection = z.infer<typeof inspection>

const epoch = {epoch: u64}
const spend = {...epoch, proposal_id: hex}
const event = z.discriminatedUnion('kind', [
  z.object({kind: z.literal('vault_created')}),
  z.object({kind: z.literal('roster_locked'), roster_hash: hex}),
  z.object({kind: z.literal('vault_activated'), address_blake3: hex}),
  z.object({kind: z.literal('address_divergence_detected'), expected: hex, observed: hex, from: seat}),
  z.object({kind: z.enum(['proposal_created','proposal_quarantined']), ...spend, proposer: seat}),
  z.object({kind: z.literal('approval_recorded'), ...spend, approver: seat}),
  z.object({kind: z.enum(['baton_tampering_detected','signed_baton_step']), ...spend, step: count}),
  z.object({kind: z.literal('tx_submitted'), ...spend, tx_hashes: text.array()}),
  z.object({kind: z.literal('epoch_aborted'), ...epoch}),
  z.object({kind: z.literal('dkg_round_completed'), round: count}),
  z.object({kind: z.literal('key_images_imported'), ...epoch, sender: seat, info_hash: hex, n_outputs: u64}),
  z.object({kind: z.literal('view_key_images_imported'), ...epoch, sequence: u64, previous: hex,
    fingerprint: hex, n_outputs: u64}),
  z.object({kind: z.literal('intent_verified'), ...spend, step: count, verified_intent_hash: hex}),
])
export const entry = z.object({
  seq: u64, timestamp_ms: u64, prev_entry_blake3: hex, entry_blake3: hex,
}).and(event)
export const page = z.object({
  vault_id: hex, chain_valid: flag, diagnostic: z.literal('invalid_audit_chain').nullable(),
  head: hex.nullable(), entries: entry.array(), next: text.nullable(),
  fragment: z.object({seq: u64, offset: u64, text: text.min(1), last: flag}).nullable(),
})
export type AuditEntry = z.infer<typeof entry>
export type Audit = Omit<z.infer<typeof page>, 'fragment'|'next'>

export const report = z.object({applied: count, duplicate: count, deferred: count, rejected: count})
export type ImportReport = z.infer<typeof report>
export type QrStart = {direction: 'import'} | {direction: 'export', peer?: number}
export const progress = z.union([z.object({report}), z.object({received: count, total: count})])
export type QrProgress = z.infer<typeof progress>
