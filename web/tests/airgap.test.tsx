import { afterEach, expect, test, vi } from 'vitest'
import { waitFor, act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { App } from '../src/App'
import { type ConclaveClient } from '../src/client/ConclaveClient'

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

vi.mock('jsqr', () => ({ default: () => ({ data: 'UR:CVMSG/SYMBOL' }) }))
const vault_id = 'a'.repeat(64)
const vault = {
  vault_id,
  balance_piconero: '1',
  unlocked_balance_piconero: '1',
  name: 'Lyon',
  threshold_m: 2,
  total_n: 3,
  local_index: 1,
  airgap: { peers: [{ seat: 0, pending: 3 }] },
  roster_members: [
    { index: 2, alias: 'En ligne' },
    { index: 1, alias: 'Moi' },
    { index: 0, alias: 'Alice' },
  ],
  phase: { phase: 'joining' },
  transport_status: 'offline',
  halted_recovery_epochs: [],
  pending_proposals: [],
  quarantined_proposals: [],
}
const report = { applied: 1, duplicate: 2, deferred: 3, rejected: 4 }
const click = async (label: string) => fireEvent.click(await screen.findByText(label))
const stop = vi.fn()
const stream = { getTracks: () => [{ stop }] }
async function open(getUserMedia: () => Promise<unknown>, proposal = false) {
  Object.defineProperty(navigator, 'mediaDevices', { configurable: true, value: { getUserMedia } })
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
    drawImage() {},
    getImageData: () => ({ data: new Uint8ClampedArray(4) }),
  } as any)
  vi.spyOn(HTMLMediaElement.prototype, 'play').mockResolvedValue()
  const client = {
    list: async () => [vault],
    status: vi.fn(async () => vault),
    approve: vi.fn(),
    startQr: vi.fn(async () => 'handle'),
    stopQr: vi.fn(async () => {}),
    pushQr: vi.fn(async () => ({ received: 1, total: 3 })),
    nextQr: vi.fn(async () => new Blob()),
    exportBundle: vi.fn(async () => new Blob()),
    importBundle: vi.fn(async () => report),
  }
  const view = render(<App client={client as unknown as ConclaveClient} />)
  if (proposal) {
    await click('File & Bâton')
    await click('Échange Air-Gap')
  } else await click('Air-Gap')
  return { ...view, client }
}
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  stop.mockClear()
  Reflect.deleteProperty(navigator, 'mediaDevices')
})

test('camera denial leaves file import available without approving', async () => {
  const { client, container } = await open(async () => {
    throw Error()
  })
  await click('Scanner un QR')
  await screen.findByText(/Caméra indisponible/)
  const file = new File(['payload'], 'message.cvmsg')
  fireEvent.change(container.querySelector('input[type=file]')!, { target: { files: [file] } })
  await click('Importer le fichier')
  await screen.findByText(/1 appliqués · 2 doublons · 3 différés · 4 rejetés/)
  expect(client.importBundle).toHaveBeenCalledWith(vault_id, file)
  expect(client.status).toHaveBeenCalledTimes(2)
  expect(client.approve).not.toHaveBeenCalled()
})

test('late permission after navigation stops every track', async () => {
  const grant = Promise.withResolvers<unknown>()
  const camera = vi.fn(() => grant.promise)
  await open(camera)
  await click('Scanner un QR')
  await waitFor(() => expect(camera).toHaveBeenCalled())
  await click('Aperçu')
  await act(async () => grant.resolve({ getTracks: () => [{ stop }, { stop }] }))
  expect(stop).toHaveBeenCalledTimes(2)
})

test('only decoded symbols reach Rust and unmount closes the scanner', async () => {
  const { client, unmount, container } = await open(async () => stream)
  await click('Scanner un QR')
  const video = container.querySelector('video')!
  Object.defineProperties(video, {
    videoWidth: { value: 1 },
    videoHeight: { value: 1 },
    readyState: { value: 4 },
  })
  await screen.findByText(/1 \/ 3/)
  expect(client.pushQr.mock.calls[0]).toEqual([vault_id, 'handle', 'UR:CVMSG/SYMBOL'])
  unmount()
  expect(stop).toHaveBeenCalled()
  expect(client.stopQr).toHaveBeenCalledWith(vault_id, 'handle')
  expect(client.approve).not.toHaveBeenCalled()
})

test('proposal uses selected seat zero for both exports and releases URLs', async () => {
  const revoke = vi.fn()
  Object.assign(URL, {
    createObjectURL: vi.fn().mockReturnValueOnce('blob:file').mockReturnValue('blob:image'),
    revokeObjectURL: revoke,
  })
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  const { client, unmount } = await open(async () => stream, true)
  fireEvent.click((await screen.findAllByText('Destination unique en attente'))[0])
  expect(screen.queryByText(/Siège 2 · En ligne/)).toBeNull()
  await click('Siège 0 · Alice · 3 en attente')
  await click('Exporter le fichier')
  await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:file'))
  expect(client.exportBundle).toHaveBeenCalledWith(vault_id, 0)
  await click('Afficher les QR')
  await screen.findByAltText('Trame QR')
  expect(client.startQr).toHaveBeenCalledWith(vault_id, { direction: 'export', peer: 0 })
  unmount()
  expect(client.stopQr).toHaveBeenCalledWith(vault_id, 'handle')
  expect(revoke).toHaveBeenCalledWith('blob:image')
})

test('pagehide closes camera and releases a late decoder handle', async () => {
  const handle = Promise.withResolvers<string>()
  const { client } = await open(async () => stream)
  client.startQr.mockReturnValueOnce(handle.promise)
  await click('Scanner un QR')
  await waitFor(() => expect(client.startQr).toHaveBeenCalled())
  fireEvent(window, new Event('pagehide'))
  await act(async () => handle.resolve('late'))
  expect(stop).toHaveBeenCalled()
  expect(client.stopQr).toHaveBeenCalledWith(vault_id, 'late')
})

test('completed scan closes camera and refreshes status without approval', async () => {
  const { client, container } = await open(async () => stream)
  client.pushQr.mockResolvedValueOnce({ report })
  await click('Scanner un QR')
  const video = container.querySelector('video')!
  Object.defineProperties(video, {
    videoWidth: { value: 1 },
    videoHeight: { value: 1 },
    readyState: { value: 4 },
  })
  await screen.findByText(/1 appliqués · 2 doublons · 3 différés · 4 rejetés/)
  expect(stop).toHaveBeenCalled()
  expect(client.status).toHaveBeenCalledTimes(2)
  expect(client.approve).not.toHaveBeenCalled()
  expect(client.stopQr).not.toHaveBeenCalled()
})

test.each(['file', 'QR'])('%s report survives slow and failed status refresh', async (mode) => {
  const { client, container } = await open(async () => stream, mode === 'file')
  await screen.findByText('Scanner un QR')
  const status = Promise.withResolvers<typeof vault>()
  client.status.mockReturnValueOnce(status.promise)
  if (mode === 'QR') {
    client.pushQr.mockResolvedValueOnce({ report })
    await click('Scanner un QR')
    Object.defineProperties(container.querySelector('video')!, {
      videoWidth: { value: 1 },
      videoHeight: { value: 1 },
      readyState: { value: 4 },
    })
  } else {
    const file = new File(['payload'], 'message.cvmsg')
    fireEvent.change(container.querySelector('input[type=file]')!, { target: { files: [file] } })
    await click('Importer le fichier')
  }
  await waitFor(() => expect(client.status).toHaveBeenCalledTimes(2))
  if (mode === 'QR') expect(stop).toHaveBeenCalled()
  const counts = /1 appliqués · 2 doublons · 3 différés · 4 rejetés/
  expect(screen.getByText(counts)).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Scanner un QR' }).getAttribute('aria-disabled')).toBe(
    'true',
  )
  await act(async () => status.reject(Error()))
  await screen.findByText('État du coffre indisponible')
  expect(screen.getByText(counts)).toBeTruthy()
  expect(client.approve).not.toHaveBeenCalled()
})
