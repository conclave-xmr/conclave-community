import { useLayoutEffect, useRef, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { FormLayout } from '@astryxdesign/core/FormLayout'
import { Selector } from '@astryxdesign/core/Selector'
import { HStack, VStack } from '@astryxdesign/core/Stack'
import { TextInput } from '@astryxdesign/core/TextInput'
import { TextArea } from '@astryxdesign/core/TextArea'
import { Heading, Text } from '@astryxdesign/core/Text'
import { ClientError, type ConclaveClient } from './client/ConclaveClient'
import type { Init, Invitation, VaultSummary } from './client/types'
import { Mono } from './Vaults'

export function Invite({ invitation: i }: { invitation: Invitation }) {
  return (
    <Card padding={5}>
      <VStack gap={4}>
        <Heading level={2}>Invitation</Heading>
        <Text>
          Transmettez cette invitation en privé aux autres participants avant de quitter la session.
          Actualisez le coffre pour suivre les tours de génération des clés.
        </Text>
        {i.invite_qr_svg ? (
          <img
            width={240}
            alt="Code QR de l’invitation"
            src={'data:image/svg+xml,' + encodeURIComponent(i.invite_qr_svg)}
          />
        ) : (
          <Text>Code QR indisponible. Utilisez le texte ci-dessous.</Text>
        )}
        <Mono>{i.invite}</Mono>
      </VStack>
    </Card>
  )
}

export function Setup({
  client,
  fail,
  add,
}: {
  client: ConclaveClient
  fail: (error: unknown) => void
  add: (vault: VaultSummary | (Invitation & { invitation: Invitation }), activate: boolean) => void
}) {
  const active = useRef(true)
  useLayoutEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])
  const [join, setJoin] = useState(false)
  const [alias, setAlias] = useState('')
  const [name, setName] = useState('')
  const [invite, setInvite] = useState('')
  const [network, setNetwork] = useState<Init['network']>('mainnet')
  const [m, setM] = useState('2')
  const [n, setN] = useState('3')
  const [offline, setOffline] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const valid = /^[1-9]\d{0,4}$/.test(m) && /^[1-9]\d{0,4}$/.test(n) && +m <= +n && +n <= 65535

  async function submit() {
    setBusy(true)
    setError('')
    try {
      if (join) {
        const vault = await client.join({ alias: alias.trim(), invite: invite.trim(), airgap: offline })
        add(vault, active.current)
      } else {
        const invitation = await client.init({
          alias: alias.trim(),
          name: name.trim() || undefined,
          threshold_m: +m,
          total_n: +n,
          network,
          airgap_only: offline,
        })
        add({ ...invitation, invitation }, active.current)
      }
    } catch (error) {
      fail(error)
      setBusy(false)
      setError(
        error instanceof ClientError && error.code === 'invalid_input'
          ? 'Paramètres refusés. Vérifiez les champs.'
          : 'Opération non confirmée. Vérifiez la liste des coffres avant de réessayer.',
      )
    }
  }
  return (
    <Card padding={6} maxWidth={640}>
      <VStack gap={5}>
        <Heading level={2}>Coffre multisignature</Heading>
        <HStack gap={2} wrap="wrap">
          <Button
            label="Créer"
            isDisabled={busy}
            variant={join ? 'ghost' : 'secondary'}
            onClick={() => {
              setJoin(false)
              setError('')
            }}
          />
          <Button
            label="Rejoindre"
            isDisabled={busy}
            variant={join ? 'secondary' : 'ghost'}
            onClick={() => {
              setJoin(true)
              setError('')
            }}
          />
        </HStack>
        <FormLayout>
          <TextInput label="Alias" value={alias} onChange={setAlias} isDisabled={busy} />
          {join ? (
            <TextArea
              label="Invitation"
              value={invite}
              onChange={setInvite}
              hasSpellCheck={false}
              isDisabled={busy}
            />
          ) : (
            <>
              <TextInput
                label="Nom du coffre"
                value={name}
                onChange={setName}
                isDisabled={busy}
                isOptional
              />
              <Selector
                label="Réseau"
                options={['mainnet', 'stagenet', 'testnet']}
                value={network}
                isDisabled={busy}
                onChange={(v) => {
                  if (v === 'mainnet' || v === 'stagenet' || v === 'testnet') setNetwork(v)
                }}
              />
              <TextInput
                label="Signatures requises"
                inputMode="numeric"
                value={m}
                onChange={setM}
                isDisabled={busy}
              />
              <TextInput
                label="Nombre de sièges"
                inputMode="numeric"
                value={n}
                onChange={setN}
                isDisabled={busy}
              />
              {!valid && (
                <Banner
                  status="warning"
                  title="Le seuil doit être compris entre 1 et le nombre de sièges."
                />
              )}
            </>
          )}
          <CheckboxInput
            label="Participer hors ligne"
            description="Échangez les messages par fichier ou code QR dans Air-Gap."
            value={offline}
            onChange={setOffline}
            isDisabled={busy}
          />
        </FormLayout>
        {error && <Banner status="error" title={error} />}
        <Button
          label={join ? 'Rejoindre le coffre' : 'Créer le coffre'}
          variant="primary"
          isLoading={busy}
          isDisabled={!alias.trim() || (join ? !invite.trim() : !valid)}
          onClick={() => void submit()}
        />
      </VStack>
    </Card>
  )
}
