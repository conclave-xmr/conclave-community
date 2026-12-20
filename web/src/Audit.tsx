import { useEffect, useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { Banner } from '@astryxdesign/core/Banner'
import { Table } from '@astryxdesign/core/Table'
import { HStack, VStack } from '@astryxdesign/core/Stack'
import { Text } from '@astryxdesign/core/Text'
import type { ConclaveClient } from './client/ConclaveClient'
import type { Audit as History, AuditEntry } from './client/types'
import { Mono } from './Vaults'

const titles: Record<AuditEntry['kind'], string> = {
  vault_created: 'Création du coffre',
  roster_locked: 'Liste verrouillée',
  vault_activated: 'Activation',
  address_divergence_detected: 'Divergence d’adresse',
  proposal_created: 'Proposition créée',
  proposal_quarantined: 'Proposition en quarantaine',
  approval_recorded: 'Pré-approbation',
  baton_tampering_detected: 'Altération du bâton',
  signed_baton_step: 'Signature du bâton',
  tx_submitted: 'Transaction diffusée',
  epoch_aborted: 'Époque annulée',
  dkg_round_completed: 'Tour DKG terminé',
  key_images_imported: 'Import des images de clé',
  view_key_images_imported: 'Import des images de clé de consultation',
  intent_verified: 'Intention vérifiée',
}
const labels: Record<string, string> = {
  timestamp_ms: 'Horodatage (ms)',
  prev_entry_blake3: 'Empreinte précédente',
  entry_blake3: 'Empreinte',
  roster_hash: 'Liste',
  address_blake3: 'Adresse (BLAKE3)',
  expected: 'Attendu',
  observed: 'Observé',
  from: 'Source',
  proposal_id: 'Proposition',
  proposer: 'Auteur',
  epoch: 'Époque',
  approver: 'Approbateur',
  step: 'Étape',
  tx_hashes: 'TxID',
  round: 'Tour',
  sender: 'Émetteur',
  info_hash: 'Données (empreinte)',
  n_outputs: 'Sorties',
  sequence: 'Séquence',
  previous: 'Précédent',
  fingerprint: 'Empreinte importée',
  verified_intent_hash: 'Intention (empreinte)',
}

function evidence({ kind, seq, ...details }: AuditEntry) {
  return (
    <VStack gap={2}>
      <Text weight="semibold">
        #{seq} · {titles[kind]}
      </Text>
      {Object.entries(details).map(([key, value]) => (
        <Mono key={key}>
          {labels[key] ?? key} · {Array.isArray(value) ? value.join(' · ') : value}
        </Mono>
      ))}
    </VStack>
  )
}

const size = 20
export function Audit({
  client,
  id,
  fail,
  broken,
}: {
  client: ConclaveClient
  id: string
  fail: (error: unknown) => void
  broken: (invalid: boolean) => void
}) {
  const [audit, setAudit] = useState<History>()
  const [page, setPage] = useState(0)
  const [error, setError] = useState(false)
  const [attempt, retry] = useState(0)
  useEffect(() => {
    const request = new AbortController()
    client.audit(id, request.signal).then(
      (data) => {
        if (request.signal.aborted) return
        setAudit(data)
        broken(!data.chain_valid)
      },
      (error) => {
        fail(error)
        if (!request.signal.aborted) setError(true)
      },
    )
    return () => request.abort()
  }, [client, id, fail, broken, attempt])

  if (error)
    return (
      <>
        <Banner status="error" title="Audit indisponible" />
        <Button
          label="Recharger l’audit"
          onClick={() => {
            setError(false)
            retry(attempt + 1)
          }}
        />
      </>
    )
  if (!audit) return <Text>Vérification de la chaîne…</Text>
  if (!audit.chain_valid) return <Mono>{id} · invalid_audit_chain</Mono>
  const pages = Math.ceil(audit.entries.length / size)
  return (
    <>
      <Banner status="success" title="Chaîne d’audit valide" />
      {audit.head && <Mono>Dernière empreinte · {audit.head}</Mono>}
      {pages > 1 && (
        <HStack gap={3} wrap="wrap">
          <Button label="Précédente" isDisabled={!page} onClick={() => setPage(page - 1)} />
          <Text>
            {page + 1} / {pages}
          </Text>
          <Button label="Suivante" isDisabled={page + 1 === pages} onClick={() => setPage(page + 1)} />
        </HStack>
      )}
      <Table
        data={audit.entries.slice(page * size, (page + 1) * size)}
        idKey="seq"
        textOverflow="wrap"
        emptyState="Aucun événement"
        columns={[{ key: 'kind', header: 'Journal chronologique', renderCell: evidence }]}
      />
    </>
  )
}
