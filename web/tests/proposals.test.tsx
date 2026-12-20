import { afterEach, expect, test, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { App } from '../src/App'
import { ClientError, type ConclaveClient } from '../src/client/ConclaveClient'

vi.stubGlobal('matchMedia', () => ({
  matches: false,
  addEventListener() {},
  removeEventListener() {},
}))
vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
)
afterEach(cleanup)

const vault_id = 'a'.repeat(64)
const proposal_id = 'b'.repeat(64)
const verified_intent_hash = 'c'.repeat(64)
const epoch = '9007199254740993'
const baton = {
  proposal_id,
  verified_intent_hash,
  proposer: 0,
  baton_step: 1,
  baton_signers: [0],
  assigned_next: { seat: 2, timestamp_ms: '1' },
}
const phase = {
  phase: 'active',
  epoch,
  substate: { substate: 'proposed', active_proposal_id: proposal_id },
}
const active = { ...baton, baton_owner: 1, approvals: [0], rejections: [], local_approved: false }
const vault = {
  vault_id,
  name: 'Paris',
  threshold_m: 2,
  total_n: 3,
  phase,
  local_index: 1,
  transport_status: 'online',
  roster_hash: '1'.repeat(64),
  sas_words: 'un deux trois quatre cinq six',
  roster_members: [{ index: 0, alias: 'Alice' }],
  halted_recovery_epochs: [],
  primary_address: '4'.repeat(95),
  unlocked_balance_piconero: '1',
  balance_piconero: '1',
  network: 'stagenet',
  active_proposal: active,
  pending_proposals: [],
  quarantined_proposals: [],
}
const inspection = {
  ...baton,
  vault_id,
  epoch,
  verified_locally: true,
  unlock_time: '0',
  eligible_signers: [0, 1, 2],
  recipients: [
    {
      address: 'destination',
      amount_piconero: '9007199254740993',
      amount_xmr: '9007.199254740993',
    },
  ],
  fee_piconero: '1',
  fee_xmr: '0.000000000001',
  change_piconero: '0',
  change_xmr: '0.000000000000',
  change_verified: false,
  change_address: '',
  memo: 'Facture',
}
const click = async (label: string) => fireEvent.click(await screen.findByText(label))
const button = (name: string) => screen.getByRole('button', { name }) as HTMLButtonElement
function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}
async function open(state: object = vault, overrides = {}, verify = true) {
  const approve = vi.fn(() => new Promise(() => {}))
  const client = {
    list: async () => [vault],
    status: async () => state,
    inspect: async () => inspection,
    approve,
    ...overrides,
  }
  render(<App client={client as unknown as ConclaveClient} />)
  await click('Co-signataires / SAS')
  if (verify) await click('J’ai comparé les six mots et l’adresse avec tous les co-signataires')
  return approve
}
const inspect = 'Vérifier la transaction'
const approveLabel = 'Approuver'
test('current holder differs from the recorded assignment', async () => {
  await open()
  await click('File & Bâton')
  expect(await screen.findByText('Détenteur du bâton · Siège 1')).toBeTruthy()
  expect(screen.getByText('Attribution enregistrée · Siège 2')).toBeTruthy()
})
test('inspect before approval, retain exact amount and send pins only once', async () => {
  const approve = await open()
  await click('File & Bâton')
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
  fireEvent.click(button(approveLabel))
  expect(approve).not.toHaveBeenCalled()
  await click(inspect)
  await screen.findByText(/9007199254740993 piconeros/)
  screen.getByText(/9007\.199254740993 XMR/)
  screen.getByText('Facture')
  const action = button(approveLabel)
  fireEvent.click(action)
  fireEvent.click(action)
  expect(approve).toHaveBeenCalledExactlyOnceWith(vault_id, proposal_id, {
    epoch,
    verified_intent_hash,
  })
})

test.each([
  ['hash', { verified_intent_hash: 'e'.repeat(64) }],
  ['vault', { vault_id: 'e'.repeat(64) }],
  ['epoch', { epoch: '5' }],
  ['verification', { verified_locally: false }],
  ['unlock', { unlock_time: '1' }],
  ['change', { change_piconero: '1', change_verified: true, change_address: 'other' }],
])('blocks inconsistent %s', async (_, patch) => {
  await open(vault, { inspect: async () => ({ ...inspection, ...patch }) })
  await click('File & Bâton')
  await click(inspect)
  await screen.findByText('Vérification impossible')
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
})
test.each([
  ['SAS', {}, false],
  ['quarantine', { quarantined_proposals: [baton] }, true],
] as const)('blocks unsafe state %s', async (_, patch, verify) => {
  const request = vi.fn()
  await open({ ...vault, ...patch }, { inspect: request }, verify)
  await click('File & Bâton')
  fireEvent.click(button(inspect))
  expect(request).not.toHaveBeenCalled()
  expect(button(inspect).getAttribute('aria-disabled')).toBe('true')
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
})
test.each([
  ['Reprise requise', { halted_pending_recovery: true }],
  ['Divergence d’adresse', { phase: { phase: 'faulted', reason: 'address_divergence' } }],
] as const)('refresh after confirmed SAS blocks spending on %s', async (alert, patch) => {
  const status = vi.fn().mockResolvedValueOnce(vault).mockResolvedValue({ ...vault, ...patch })
  const request = vi.fn(async () => inspection)
  const approve = await open(vault, { status, inspect: request })
  await click('File & Bâton')
  await click(inspect)
  await screen.findByText('Facture')
  expect(button(approveLabel).getAttribute('aria-disabled')).not.toBe('true')
  await click('Actualiser')
  await screen.findByText(alert)
  expect(screen.queryByText('Facture')).toBeNull()
  for (const label of [inspect, approveLabel]) {
    expect(button(label).getAttribute('aria-disabled')).toBe('true')
    fireEvent.click(button(label))
  }
  expect(request).toHaveBeenCalledTimes(1)
  expect(approve).not.toHaveBeenCalled()
})
test('deferred approval upgrade error follows the vault across pages until refresh', async () => {
  const pending = Promise.withResolvers()
  await open(vault, { approve: () => pending.promise })
  await click('File & Bâton')
  await click(inspect)
  await screen.findByText('Facture')
  await click(approveLabel)
  await click('Aperçu')
  await act(async () => {
    pending.reject(new ClientError('daemon_upgrade_required'))
  })
  const message = /Mettez à jour le démon/
  screen.getByText(message)
  await click('File & Bâton')
  screen.getByText(message)
  await click('Actualiser')
  expect(screen.queryByText(message)).toBeNull()
})
test('phase transition discards a late inspection', async () => {
  const slow = Promise.withResolvers()
  const status = vi
    .fn()
    .mockResolvedValueOnce(vault)
    .mockResolvedValue({
      ...vault,
      phase: { ...phase, substate: { ...phase.substate, substate: 'signing' } },
    })
  await open(vault, { status, inspect: () => slow.promise })
  await click('File & Bâton')
  await click(inspect)
  await click('Actualiser')
  await act(async () => {
    slow.resolve(inspection)
  })
  expect(screen.queryByText('Facture')).toBeNull()
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
})
test('expired approval invalidates review', async () => {
  await open(vault, {
    approve: async () => {
      throw new ClientError('expired')
    },
  })
  await click('File & Bâton')
  await click(inspect)
  await screen.findByText('Facture')
  await click(approveLabel)
  await screen.findByText('Proposition expirée')
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
})
test('pre-approval is not a signature', async () => {
  await open({ ...vault, active_proposal: { ...active, local_approved: true } })
  await click('File & Bâton')
  await screen.findByText('Pré-approuvée · En attente du bâton')
  expect(button(approveLabel).getAttribute('aria-disabled')).toBe('true')
})
test('compose exact hybrid payment', async () => {
  const propose = vi.fn(async () => vault)
  await open(
    { ...vault, active_proposal: null, phase: { ...phase, substate: { substate: 'ready' } } },
    { propose },
  )
  await click('Nouvelle proposition')
  fill('Adresse 1', 'destination')
  fill('Montant XMR 1', '9007.199254740993')
  fill('Mémo', 'Facture')
  await click('Mode hybride')
  await click('Alice · 0')
  await click('Créer la proposition')
  expect(propose).toHaveBeenCalledExactlyOnceWith(vault_id, {
    destinations: [{ address: 'destination', amount_xmr: '9007.199254740993' }],
    memo: 'Facture',
    signers: [0],
  })
})

test('reject and disclose consequences', async () => {
  const reject = vi.fn(async () => vault)
  await open(vault, { reject })
  await click('File & Bâton')
  await click(inspect)
  await screen.findByText(/Le refus est diffusé/)
  fill('Motif du refus', 'Adresse')
  await click('Refuser')
  expect(reject).toHaveBeenCalledExactlyOnceWith(vault_id, proposal_id, 'Adresse')
})

test('proposer can cancel before second signature', async () => {
  const cancel = vi.fn(async () => vault)
  await open({ ...vault, local_index: 0 }, { cancel })
  await click('File & Bâton')
  await screen.findByText(/L’annulation interrompt/)
  await click('Annuler la proposition')
  expect(cancel).toHaveBeenCalledExactlyOnceWith(vault_id, proposal_id)
})
