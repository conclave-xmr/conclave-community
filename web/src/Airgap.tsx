import { useEffectEvent, useEffect, useRef, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { FileInput } from '@astryxdesign/core/FileInput'
import { Selector } from '@astryxdesign/core/Selector'
import { Heading, Text } from '@astryxdesign/core/Text'
import { HStack, VStack } from '@astryxdesign/core/Stack'
import { openCamera } from './camera'
import type { ConclaveClient } from './client/ConclaveClient'
import type { QrProgress, QrStart, VaultStatus } from './client/types'

type Props = {
  client: ConclaveClient
  status: VaultStatus
  disabled: boolean
  fail: (e: unknown) => void
  receive: (action: () => Promise<QrProgress>) => Promise<QrProgress>
}

export function Airgap({ client, status, disabled, fail, receive }: Props) {
  const { vault_id: id, roster_members, airgap } = status
  const [destination, select] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [pending, setPending] = useState(false)
  const [session, start] = useState<QrStart>()
  const [frame, setFrame] = useState<string>()
  const [progress, setProgress] = useState('')
  const [error, setError] = useState('')
  const video = useRef<HTMLVideoElement>(null)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const peers = airgap.peers
  const peer = peers.find((m) => String(m.seat) === destination)?.seat ?? undefined
  const shared = peers.find((m) => m.seat === null)
  const options = peers.flatMap(({ seat, pending }) => {
    if (seat === null) return []
    const alias = roster_members.find((m) => m.index === seat)?.alias
    const label = `Siège ${seat}${alias ? ' · ' + alias : ''} · ${pending} en attente`
    return [{ value: String(seat), label }]
  })
  const locked = disabled || pending || !!session

  function reset() {
    setError('')
    setProgress('')
  }

  async function exchange(input?: File) {
    if (locked) return
    reset()
    setPending(true)
    try {
      if (input) {
        await receive(async () => ({ report: await client.importBundle(id, input) }))
        setFile(null)
      } else {
        const blob = await client.exportBundle(id, peer)
        if (!mounted.current) return
        const link = document.createElement('a')
        link.download = 'conclave.cvmsg'
        link.href = URL.createObjectURL(blob)
        try {
          link.click()
        } finally {
          URL.revokeObjectURL(link.href)
        }
      }
    } catch (e) {
      fail(e)
      setError(
        input
          ? 'Importation non confirmée. Vérifiez le fichier et l’audit.'
          : 'Exportation impossible. Vérifiez la destination et les messages en attente.',
      )
    } finally {
      setPending(false)
    }
  }

  const isBlocked = useEffectEvent(() => disabled)
  useEffect(() => {
    if (!session) return
    const controller = new AbortController()
    const { signal } = controller
    let handle: string | undefined
    let timer: number | undefined
    let url: string | undefined
    function release() {
      if (handle) {
        void client.stopQr(id, handle).catch(fail)
        handle = undefined
      }
    }
    async function run(input: QrStart) {
      let message = 'Caméra indisponible. Utilisez un fichier.'
      try {
        const read =
          input.direction === 'import' ? await openCamera(video.current!, signal) : undefined
        if (signal.aborted) return
        message = 'Échange QR interrompu. Vérifiez l’audit ou utilisez un fichier.'
        const token = await client.startQr(id, input)
        handle = token
        if (signal.aborted) return release()
        let count = 0
        async function tick() {
          try {
            if (signal.aborted) return
            if (read) {
              const symbol = isBlocked() ? undefined : read()
              if (symbol) {
                const result = await receive(() => client.pushQr(id, token, symbol))
                if (signal.aborted) return
                if ('report' in result) {
                  // Rust consumes the decoder on success.
                  handle = undefined
                  start(undefined)
                  return
                }
                setProgress(`${result.received} / ${result.total} blocs reçus`)
              }
            } else {
              const image = await client.nextQr(id, token, signal)
              if (signal.aborted) return
              if (url) URL.revokeObjectURL(url)
              url = URL.createObjectURL(image)
              setFrame(url)
              setProgress(`Trame ${++count}`)
            }
            timer = window.setTimeout(tick, read ? 150 : 500)
          } catch (e) {
            failed(e)
          }
        }
        void tick()
      } catch (e) {
        failed(e)
      }
      function failed(e: unknown) {
        fail(e)
        if (signal.aborted) return
        setError(message)
        start(undefined)
      }
    }
    void run(session)
    function dispose() {
      controller.abort()
      window.clearTimeout(timer)
      if (url) URL.revokeObjectURL(url)
      release()
    }
    function hide() {
      dispose()
      start(undefined)
    }
    window.addEventListener('pagehide', hide)
    return () => {
      window.removeEventListener('pagehide', hide)
      dispose()
    }
  }, [client, id, session, fail, receive])

  return (
    <VStack gap={4}>
      <Text>
        Les échanges concernent tout le coffre. L’importation ne donne aucune pré-approbation.
      </Text>
      {error && <Banner status="error" title={error} />}
      {session && (
        <VStack gap={2} maxWidth={480}>
          <Button label="Arrêter" onClick={() => start(undefined)} />
          <Text>{progress || 'Ouverture…'}</Text>
          {session.direction === 'import' ? (
            <video muted playsInline ref={video} width="100%" aria-label="Caméra" />
          ) : (
            frame && <img alt="Trame QR" src={frame} width="100%" />
          )}
        </VStack>
      )}
      <Heading level={2}>Recevoir</Heading>
      <FileInput
        label="Fichier .cvmsg"
        placeholder="Choisir un fichier"
        value={file}
        onChange={(f) => setFile(Array.isArray(f) ? f[0] : f)}
        isDisabled={locked}
      />
      <HStack gap={2} wrap="wrap">
        <Button
          label="Importer le fichier"
          isDisabled={locked || !file}
          onClick={() => file && exchange(file)}
        />
        <Button
          label="Scanner un QR"
          isDisabled={locked}
          onClick={() => {
            reset()
            start({ direction: 'import' })
          }}
        />
      </HStack>
      <Heading level={2}>Envoyer</Heading>
      <Selector
        label="Destinataire"
        value={peer === undefined ? 'auto' : String(peer)}
        isDisabled={locked}
        options={[
          { value: 'auto', label: shared
            ? `File commune · ${shared.pending} en attente`
            : 'Destination unique en attente' },
          ...options,
        ]}
        onChange={(v) => select(v ?? '')}
      />
      <HStack gap={2} wrap="wrap">
        <Button label="Exporter le fichier" isDisabled={locked} onClick={() => exchange()} />
        <Button
          label="Afficher les QR"
          isDisabled={locked}
          onClick={() => {
            reset()
            setFrame(undefined)
            start({ direction: 'export', peer })
          }}
        />
      </HStack>
    </VStack>
  )
}
