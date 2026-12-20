import { test, expect, type Browser, type BrowserContext, type Page } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { once } from 'node:events'

const policy = "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data: blob:; font-src 'self'; frame-ancestors 'none'"
const contexts: BrowserContext[] = []
const children: ChildProcess[] = []
const errors: string[] = []
test.afterEach(async () => {
  try {
    await Promise.all(contexts.splice(0).map(context => context.close()))
  } finally {
    for (const child of children.splice(0)) {
      if (child.kill('SIGINT')) await once(child, 'exit')
    }
  }
  expect(errors.splice(0)).toEqual([])
})

async function launch(context: BrowserContext, seat: string, offline: boolean) {
  const root = process.env[(offline ? 'CV_ROOT_OFFLINE_' : 'CV_ROOT_ONLINE_') + seat]!
  expect(root, 'Run with the Rust fixture').toBeTruthy()
  const binary = process.env[seat === 'A' ? 'CV_BIN' : 'CONCLAVE_BIN']!
  const child = spawn(binary, ['--data-dir', root, 'ui', '--port', '0'], {
    cwd: root, env: { HOME: root }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  children.push(child)
  let output = ''
  child.stderr.on('data', chunk => { output += chunk })
  await expect.poll(() => output).toContain('/#token=')
  const origin = output.match(/http:\/\/127\.0\.0\.1:\d+/)![0]
  const file = join(root, 'ui_session.token')
  const token = readFileSync(file, 'utf8')
  const page = await context.newPage()
  await page.route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin === origin) return route.continue()
    errors.push(url.origin)
    return route.abort()
  })
  page.on('pageerror', err => errors.push(err.message))
  page.on('console', msg => {
    if (/Content Security Policy/i.test(msg.text())) errors.push(msg.text())
  })
  const api = context.request
  const denied = await api.get(origin + '/api/vaults')
  expect(denied.status()).toBe(401)
  expect(denied.headers()['content-security-policy']).toBe(policy)
  const bootstrap = origin + '/api/session/bootstrap'
  expect((await api.post(bootstrap, { headers: { Origin: 'null' }, data: { token } })).status()).toBe(403)
  const login = page.waitForResponse(bootstrap)
  const shell = await page.goto(origin + '/#token=' + token)
  expect(shell!.headers()['content-security-policy']).toBe(policy)
  expect((await login).status()).toBe(200)
  expect(new URL(page.url()).hash.length).toBe(0)
  const cookie = (await context.cookies()).find(c => c.name === 'conclave_session_' + new URL(origin).port)
  expect(cookie?.httpOnly).toBe(true)
  expect(cookie?.sameSite).toBe('Strict')
  expect(existsSync(file)).toBe(false)
  const headers = { Origin: origin }
  expect((await api.post(bootstrap, { headers, data: { token } })).status()).toBe(401)
  expect((await api.post(origin + '/api/session/logout', { headers, data: {} })).status()).toBe(403)
  return page
}

const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true })
const nav = (page: Page, name: string) => page.getByText(name, { exact: true }).first().click()

async function pair(browser: Browser, offline: boolean) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } })
  contexts.push(context)
  const a = await launch(context, 'A', offline)
  const b = await launch(context, 'B', offline)
  await a.getByLabel('Alias').fill('Alice')
  await a.getByLabel('Nombre de sièges').fill('2')
  if (offline) await a.getByText('Participer hors ligne').click()
  const created = a.waitForResponse('**/api/vaults/init')
  await button(a, 'Créer le coffre').press('Enter')
  expect((await created).status()).toBe(200)
  const invitation = a.getByText(/^cv1/)
  await expect(invitation).toBeVisible()
  const invite = await invitation.innerText()
  await expect(a.getByAltText('Code QR de l’invitation')).toBeVisible()
  await button(b, 'Rejoindre').click()
  await b.getByLabel('Alias').fill('Bob')
  await b.getByLabel('Invitation').fill(invite)
  if (offline) await b.getByText('Participer hors ligne').click()
  await button(b, 'Rejoindre le coffre').click()
  await expect(b.getByText('Air-Gap', { exact: true })).toBeVisible()
  return [a, b]
}

test('verified spend and baton', async ({ browser }) => {
  const [a, b] = await pair(browser, false)
  for (const page of [a, b]) {
    await page.reload()
    await nav(page, 'Co-signataires / SAS')
    await expect(async () => {
      await button(page, 'Actualiser').click()
      await expect(page.getByRole('checkbox', { name: /J’ai comparé/ })).toBeEnabled({ timeout: 400 })
    }).toPass({ timeout: 10_000 })
  }
  const addressPattern = /^4[1-9A-HJ-NP-Za-km-z]{94}$/
  const shared = await a.getByText(addressPattern).innerText()
  await expect(b.getByText(shared, { exact: true })).toBeVisible()
  const sas = await a.getByText(/^[a-z]+(-[a-z]+){5}$/).innerText()
  await expect(b.getByText(sas)).toBeVisible()
  for (const page of [a, b]) {
    await page.getByText(/J’ai comparé/).click()
  }
  await expect(async () => {
    await button(a, 'Actualiser').click()
    await expect(button(a, 'Nouvelle proposition')).toBeEnabled({ timeout: 400 })
  }).toPass({ timeout: 10_000 })
  await expect(a.getByRole('checkbox', { name: /J’ai comparé/ })).toBeChecked()
  await button(a, 'Nouvelle proposition').click()
  const address = process.env.CV_ADDRESS!
  await a.getByLabel('Adresse 1').fill(address)
  await a.getByLabel('Montant XMR 1').fill('0.000000000001')
  await button(a, 'Créer la proposition').click()
  await expect(a.getByText(/Signé · Siège/)).toBeVisible()
  await nav(b, 'File & Bâton')
  await expect(async () => {
    await button(b, 'Actualiser').click()
    await expect(button(b, 'Approuver')).toBeDisabled({ timeout: 400 })
  }).toPass({ timeout: 10_000 })
  await button(b, 'Vérifier la transaction').click()
  await expect(b.getByText('Transaction vérifiée localement')).toBeVisible()
  await expect(b.getByText(address)).toBeVisible()
  await expect(b.getByText('0.000000000001 XMR · 1 piconeros')).toBeVisible()
  await b.setViewportSize({ width: 360, height: 780 })
  await expect(b.getByText(/Époque \d+ · [a-f0-9]{64}/)).toBeVisible()
  expect(await b.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360)
  writeFileSync(process.env.CV_ADVANCE!, '')
  const approval = b.waitForResponse('**/approve')
  await button(b, 'Approuver').press('Enter')
  expect((await approval).status()).toBe(200)
  await b.setViewportSize({ width: 1280, height: 800 })
  await nav(b, 'Audit')
  await expect(b.getByText('Chaîne d’audit valide')).toBeVisible()
  await expect(b.getByText(/Intention vérifiée/).first()).toBeVisible()
  await expect(async () => {
    await button(b, 'Actualiser').click()
    await expect(b.getByText(/Signature du bâton/)).toBeVisible({ timeout: 500 })
  }).toPass({ timeout: 10_000 })
  // Lose the creator’s session while sensitive vault data is on screen.
  await nav(a, 'Co-signataires / SAS')
  await expect(a.getByText(shared)).toBeVisible()
  await expect(a.getByText(sas)).toBeVisible()
  await a.context().clearCookies({ name: 'conclave_session_' + new URL(a.url()).port })
  const expired = a.waitForResponse('**/api/vaults/*/status')
  await button(a, 'Actualiser').click()
  expect((await expired).status()).toBe(401)
  await expect(a.getByText('Session fermée')).toBeVisible()
  await expect(a.getByText(shared)).toHaveCount(0)
  await expect(a.getByText(sas)).toHaveCount(0)
  await expect(button(a, 'Nouvelle proposition')).toHaveCount(0)

  const logout = b.waitForResponse('**/api/session/logout')
  await button(b, 'Fermer la session').click()
  expect((await logout).status()).toBe(204)
  await expect(b.getByText('Session fermée')).toBeVisible()
  await b.reload()
  await expect(b.getByText('Session fermée')).toBeVisible()
})

test('offline exchange', async ({ browser }) => {
  const [a, b] = await pair(browser, true)
  await nav(a, 'Air-Gap')
  await nav(b, 'Air-Gap')

  // Replace only the camera. The receiver's video, canvas, jsQR and Rust
  // fountain decoder see the sender's actual QR pixels.
  await b.evaluate(() => {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 768
    const stream = canvas.captureStream(12)
    navigator.mediaDevices.getUserMedia = async () => stream
    Object.assign(window, { canvas, track: stream.getVideoTracks()[0] })
  })
  await button(b, 'Scanner un QR').click()
  await button(a, 'Afficher les QR').click()
  await expect(a.getByAltText('Trame QR')).toBeVisible()
  const applied = b.getByText(/Dernier import · 1 appliqués · 0 doublons/)
  await expect(async () => {
    const png = await a.getByAltText('Trame QR').evaluate((image: HTMLImageElement) => {
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 768
      canvas.getContext('2d')!.drawImage(image, 0, 0, 768, 768)
      return canvas.toDataURL()
    })
    await b.evaluate(async src => {
      const img = new Image()
      img.src = src
      await img.decode()
      const { canvas } = window as Window & { canvas: HTMLCanvasElement }
      canvas.getContext('2d')!.drawImage(img, 0, 0)
    }, png)
    await expect(applied).toBeVisible({ timeout: 160 })
  }).toPass({ intervals: [50], timeout: 45_000 })
  await button(a, 'Arrêter').click()
  await expect.poll(() => b.evaluate(() =>
    (window as Window & { track: MediaStreamTrack }).track.readyState)).toBe('ended')

  await a.evaluate(() => {
    navigator.mediaDevices.getUserMedia = async () => { throw new DOMException('denied', 'NotAllowedError') }
  })
  await button(a, 'Scanner un QR').click()
  await expect(a.getByText('Caméra indisponible. Utilisez un fichier.')).toBeVisible()
  const download = b.waitForEvent('download', { timeout: 5000 })
  await button(b, 'Exporter le fichier').click()
  const file = await download
  expect(file.suggestedFilename()).toBe('conclave.cvmsg')
  const path = test.info().outputPath('conclave.cvmsg')
  await file.saveAs(path)
  await a.locator('input[type=file]').setInputFiles(path)
  await button(a, 'Importer le fichier').click()
  // The return bundle may include frames the creator has seen already.
  await expect(a.getByText(/Dernier import/)).toHaveText(
    /Dernier import · [1-9]\d* appliqués · \d+ doublons · 0 différés · 0 rejetés/,
  )
})
