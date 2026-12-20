import type { ReactNode } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Grid } from '@astryxdesign/core/Grid'
import { VStack, HStack } from '@astryxdesign/core/Stack'
import { Table } from '@astryxdesign/core/Table'
import { Heading, Text } from '@astryxdesign/core/Text'
import { formatXmr, type VaultStatus } from './client/types'

export function Mono({ children }: { children: ReactNode }) {
  return (
    <Text type="code" style={{ overflowWrap: 'anywhere' }}>
      {children}
    </Text>
  )
}

export const transport = {
  offline: 'Hors ligne',
  ready: 'Transport prêt',
  online: 'En ligne',
  offline_tor_unreachable: 'Tor inaccessible',
}
type Props = { status: VaultStatus }
export function Alerts({ status: s, verified }: Props & { verified: boolean }) {
  return (
    <>
      {s.halted_pending_recovery && (
        <Banner status="error" title="Reprise requise">
          <Mono>Époques suspendues · {s.halted_recovery_epochs.join(', ')}</Mono>
          {s.recovery && (
            <Mono>
              {s.recovery.operation} · {s.recovery.epoch}
            </Mono>
          )}
        </Banner>
      )}
      {s.phase.phase === 'faulted' && (
        <Banner
          status="error"
          title={
            s.phase.reason === 'address_divergence' ? 'Divergence d’adresse' : 'Violation du protocole'
          }
          description="Dépenses bloquées. Consultez l’audit avant toute reprise."
        />
      )}
      {s.wallet_error && <Banner status="error" title="Portefeuille indisponible" />}
      {s.transport_error && <Banner status="warning" title="Échec du transport" />}
      {!verified && (
        <Banner
          status="warning"
          title="SAS non vérifié"
          description="Dépenses bloquées jusqu’à la comparaison dans Co-signataires / SAS."
        />
      )}
    </>
  )
}

function stage({ phase: p }: VaultStatus) {
  switch (p.phase) {
    case 'joining':
      return 'En attente des co-signataires'
    case 'roster_locking':
      return 'Verrouillage de la liste'
    case 'kex_round':
      return `DKG · Tour ${p.round}`
    case 'verifying_address':
      return 'Vérification de l’adresse commune'
    case 'faulted':
      return 'Suspendu'
    case 'active':
      return { syncing: 'Synchronisation', ready: 'Prêt', proposed: 'Proposition', signing: 'Signature' }[
        p.substate.substate
      ]
  }
}

export function Overview({
  status: s,
  sync,
  disabled,
  members,
}: Props & {
  sync: () => void
  disabled: boolean
  members: () => void
}) {
  const unlocked = s.unlocked_balance_piconero
  return (
    <>
      <Card padding={6}>
        <VStack gap={4}>
          <HStack hAlign="between" gap={2} wrap="wrap">
            <Heading level={3}>Solde disponible</Heading>
            <Text color="secondary">{s.network}</Text>
          </HStack>
          {unlocked === null ? (
            <Text>Indisponible</Text>
          ) : (
            <>
              <Text
                type="code"
                size="2xl"
                color="accent"
                weight="semibold"
                style={{ overflowWrap: 'anywhere' }}
              >
                {formatXmr(unlocked)} XMR
              </Text>
              <Mono>{unlocked} piconero</Mono>
            </>
          )}
          {s.balance_piconero !== null && (
            <Mono>
              Total · {formatXmr(s.balance_piconero)} XMR · {s.balance_piconero} piconero
            </Mono>
          )}
        </VStack>
      </Card>
      <Grid columns={{ minWidth: 230, max: 2 }} gap={4}>
        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={3}>{stage(s)}</Heading>
            <Text>
              {s.roster_members.length} / {s.total_n} sièges occupés · seuil de {s.threshold_m}
            </Text>
            <Text>
              {s.synced_peers_count} / {s.required_sync_peers} pairs requis synchronisés
            </Text>
            <Button label="Vérifier les co-signataires" onClick={members} />
          </VStack>
        </Card>
        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={3}>{transport[s.transport_status]}</Heading>
            <Mono>Hauteur · {s.wallet_height}</Mono>
            <Text>{s.pending_outbox_len} envois en attente</Text>
            <Button label="Synchroniser" isDisabled={disabled || !s.sync_available} onClick={sync} />
          </VStack>
        </Card>
      </Grid>
      <VStack gap={2}>
        <Heading level={3}>Adresse commune</Heading>
        <Mono>{s.primary_address ?? 'En attente de l’accord des participants'}</Mono>
        <Text color="secondary">Identifiant du coffre</Text>
        <Mono>{s.vault_id}</Mono>
      </VStack>
    </>
  )
}

export function Members({
  status: s,
  verified,
  disabled,
  confirm,
}: Props & {
  verified: boolean
  disabled: boolean
  confirm: (value: boolean) => void
}) {
  return (
    <>
      <Card padding={5}>
        <VStack gap={4}>
          <Heading level={3}>Comparaison hors bande</Heading>
          <Text>
            Appelez chaque co-signataire sur un canal indépendant. Comparez les mots dans l’ordre et
            l’adresse complète. En cas de différence, arrêtez la procédure.
          </Text>
          <Mono>{s.sas_words ?? 'SAS en attente'}</Mono>
          <Mono>{s.primary_address ?? 'Adresse en attente'}</Mono>
          <CheckboxInput
            label="J’ai comparé les six mots et l’adresse avec tous les co-signataires"
            value={verified}
            isDisabled={disabled}
            onChange={confirm}
          />
        </VStack>
      </Card>
      <HStack gap={2}>
        <Heading level={3}>Sièges</Heading>
        <Badge label={`${s.roster_members.length}/${s.total_n}`} />
      </HStack>
      <Mono>Votre alias · {s.local_alias}</Mono>
      <Mono>{s.roster_hash ?? 'Liste non verrouillée'}</Mono>
      <Table
        data={s.roster_members}
        idKey="index"
        textOverflow="wrap"
        emptyState="Aucun siège attribué"
        columns={[
          {
            key: 'alias',
            header: 'Co-signataire et clés publiques',
            renderCell: (m) => (
              <VStack gap={2}>
                <Text style={{ overflowWrap: 'anywhere' }} weight="semibold">
                  #{m.index} · {m.alias} · {m.synced ? 'Synchronisé' : 'En attente'}
                </Text>
                <Mono>Signature · {m.sig_pk}</Mono>
                <Mono>Nostr · {m.nostr_pk}</Mono>
              </VStack>
            ),
          },
        ]}
      />
    </>
  )
}
