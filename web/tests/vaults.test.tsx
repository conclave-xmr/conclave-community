import { afterEach, expect, test, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { App } from '../src/App'
import { ClientError, type ConclaveClient } from '../src/client/ConclaveClient'

vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }))
vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
)
afterEach(cleanup)
const first = {
  vault_id: 'a'.repeat(64),
  name: 'Paris',
  threshold_m: 2,
  total_n: 3,
  phase: { phase: 'active', substate: { substate: 'ready' } },
  transport_status: 'offline',
  roster_hash: '1'.repeat(64),
  sas_words: 'un deux trois quatre cinq six',
  roster_members: [],
  halted_recovery_epochs: [],
  primary_address: '4'.repeat(95),
  unlocked_balance_piconero: '1',
  balance_piconero: '1',
  network: 'stagenet',
}
const second = {
  ...first,
  vault_id: 'b'.repeat(64),
  name: 'Lyon',
  sas_words: 'six cinq quatre trois deux un',
}
function open(overrides: Partial<Record<keyof ConclaveClient, unknown>>) {
  render(
    <App
      client={
        { list: async () => [first, second], status: async () => first, ...overrides } as ConclaveClient
      }
    />,
  )
}
async function click(label: string) {
  fireEvent.click(await screen.findByText(label))
}
const sas = 'Co-signataires / SAS'
const confirm = 'J’ai comparé les six mots et l’adresse avec tous les co-signataires'
test('offline join, DKG and roster-scoped verification', async () => {
  const join = vi.fn(async () => first)
  const status = vi
    .fn()
    .mockResolvedValueOnce({ ...first, phase: { phase: 'kex_round', round: 2 }, sas_words: null })
    .mockResolvedValueOnce(first)
    .mockResolvedValue({ ...first, roster_hash: '2'.repeat(64) })
  open({ list: async () => [], join, status })
  await click('Rejoindre')
  fireEvent.change(screen.getByLabelText('Alias'), { target: { value: 'Alice' } })
  fireEvent.change(screen.getByLabelText('Invitation'), { target: { value: 'cv' } })
  await click('Participer hors ligne')
  await click('Rejoindre le coffre')
  await screen.findByText('DKG · Tour 2')
  expect(join).toHaveBeenCalledWith({ alias: 'Alice', invite: 'cv', airgap: true })
  await click('Actualiser')
  await screen.findByText('0.000000000001 XMR')
  await click(sas)
  await click(confirm)
  expect(screen.queryByText('SAS non vérifié')).toBeNull()
  await click('Actualiser')
  await screen.findByText('SAS non vérifié')
})
test('ignore late status even when the adapter ignores cancellation', async () => {
  const slow = Promise.withResolvers()
  open({
    status: vi
      .fn()
      .mockResolvedValueOnce(first)
      .mockReturnValueOnce(slow.promise)
      .mockResolvedValue(second),
  })
  await click(sas)
  await click(confirm)
  await click('Actualiser')
  fireEvent.click(screen.getAllByText('Paris')[0])
  await click('Lyon')
  await click(sas)
  await screen.findByText(second.sas_words)
  await act(async () => slow.resolve(first))
  expect(screen.queryByText(first.sas_words)).toBeNull()
  expect(screen.getByText('SAS non vérifié')).toBeTruthy()
})
test('recovery and divergence keep damaged audit accessible, session loss clears it', async () => {
  open({
    status: vi
      .fn()
      .mockResolvedValueOnce({
        ...first,
        halted_pending_recovery: true,
        phase: { phase: 'faulted', reason: 'address_divergence' },
      })
      .mockRejectedValue(new ClientError('unauthorized')),
    audit: async () => ({ chain_valid: false, entries: [] }),
  })
  await screen.findByText('Reprise requise')
  await screen.findByText('Divergence d’adresse')
  await click('Audit')
  await screen.findByText('Chaîne d’audit invalide')
  await click('Actualiser')
  await screen.findByText('Session fermée')
  expect(screen.queryByText('Paris')).toBeNull()
})
test('create keeps the daemon invitation text and QR available', async () => {
  const init = vi.fn(async () => ({ ...first, invite: 'invite-token', invite_qr_svg: '<svg/>' }))
  open({ list: async () => [], init })
  fireEvent.change(await screen.findByLabelText('Alias'), { target: { value: 'Alice' } })
  await click('Créer le coffre')
  await screen.findByText('invite-token')
  expect(screen.getByAltText('Code QR de l’invitation').getAttribute('src')).toBe(
    'data:image/svg+xml,%3Csvg%2F%3E',
  )
  expect(init).toHaveBeenCalledOnce()
})
test('audit pages remain available without wallet status', async () => {
  const entries = Array.from({ length: 21 }, (_, i) => ({ kind: 'vault_created', seq: String(i) }))
  open({
    status: async () => {
      throw new ClientError('operational')
    },
    audit: async () => ({ chain_valid: true, entries }),
  })
  await screen.findByText('État du coffre indisponible')
  await click('Audit')
  await screen.findByText('#0 · Création du coffre')
  await click('Suivante')
  await screen.findByText('#20 · Création du coffre')
})

test('delayed creation preserves invitation without leaving the newly selected vault', async () => {
  const pending = Promise.withResolvers()
  const third = { ...first, vault_id: 'c'.repeat(64), name: 'Nice', invite: 'invitation-nice' }
  open({
    init: () => pending.promise,
    status: async (id: string) => [first, second, third].find((v) => v.vault_id === id),
  })
  await click('Ajouter un coffre')
  fireEvent.change(screen.getByLabelText('Alias'), { target: { value: 'Alice' } })
  await click('Créer le coffre')
  fireEvent.click(screen.getAllByText('Paris')[0])
  await click('Lyon')
  await screen.findByText(second.vault_id)
  await act(async () => pending.resolve(third))
  expect(screen.getByText(second.vault_id)).toBeTruthy()
  fireEvent.click(screen.getAllByText('Lyon')[0])
  await click('Nice')
  await screen.findByText(third.invite)
})

test('a valid audit refresh clears the broken snapshot and its read-only restriction', async () => {
  open({
    audit: vi
      .fn()
      .mockResolvedValueOnce({ chain_valid: false, entries: [] })
      .mockResolvedValue({ chain_valid: true, entries: [] }),
  })
  await click('Audit')
  await screen.findByText('Chaîne d’audit invalide')
  await click('Actualiser')
  await screen.findByText('Chaîne d’audit valide')
  expect(screen.queryByText('Chaîne d’audit invalide')).toBeNull()
  await click(sas)
  await click(confirm)
  expect(screen.queryByText('SAS non vérifié')).toBeNull()
})
