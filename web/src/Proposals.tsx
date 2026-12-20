import { useEffect, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { VStack } from '@astryxdesign/core/Stack'
import { Stepper, Step } from '@astryxdesign/core/Stepper'
import { Heading, Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import type { ConclaveClient } from './client/ConclaveClient'
import type { Inspection, VaultStatus } from './client/types'
import { Mono } from './Vaults'

export type SpendProps = {
  client: ConclaveClient
  status: VaultStatus
  safe: boolean
  fail: (e: unknown) => void
  mutate: (action: () => Promise<VaultStatus>) => void
}

export function Proposals({ exchange, ...props }: SpendProps & { exchange: React.ReactNode }) {
  const [open, toggle] = useState(false)
  const { status: s, safe } = props
  const p = s.active_proposal
  return (
    <VStack gap={4}>
      {exchange && <Button label="Échange Air-Gap" onClick={() => toggle(!open)} />}
      {open && exchange}
      {p && (
        <Active
          {...props}
          key={JSON.stringify([s.phase, p, safe, s.quarantined_proposals])}
          proposal={p}
        />
      )}
      {!p && !s.pending_proposals.length && !s.quarantined_proposals.length && (
        <Text>Aucune proposition en cours.</Text>
      )}
      {s.pending_proposals.map((q) => (
        <Banner
          key={q.proposal_id}
          status="info"
          title={`Vérification en attente · Siège ${q.proposer}`}
        >
          <Mono>{q.proposal_id}</Mono>
        </Banner>
      ))}
      {s.quarantined_proposals.map((q) => (
        <Banner key={q.proposal_id} status="error" title={`En quarantaine · Siège ${q.proposer}`}>
          <Mono>{q.proposal_id}</Mono>
        </Banner>
      ))}
    </VStack>
  )
}

type Proposal = NonNullable<VaultStatus['active_proposal']>
function Active({
  client,
  status: s,
  safe,
  fail,
  mutate,
  proposal: p,
}: SpendProps & { proposal: Proposal }) {
  const [open, setOpen] = useState(false)
  const [review, setReview] = useState<Inspection>()
  const [failed, setFailed] = useState(false)
  const [reason, setReason] = useState('')
  const { vault_id, phase, local_index: local } = s
  const { proposal_id, baton_signers, assigned_next } = p
  const enabled =
    safe &&
    phase.phase === 'active' &&
    'active_proposal_id' in phase.substate &&
    phase.substate.active_proposal_id === proposal_id &&
    !s.quarantined_proposals.some((q) => q.proposal_id === proposal_id)
  const own = local === p.proposer
  const signed = local !== null && baton_signers.includes(local)
  const eligible =
    enabled &&
    review &&
    local !== null &&
    review.eligible_signers.includes(local) &&
    !signed &&
    !p.rejections.includes(local)

  useEffect(() => {
    if (!open || !enabled) return
    const request = new AbortController()
    async function verify() {
      try {
        const i = await client.inspect(vault_id, proposal_id, request.signal)
        if (request.signal.aborted) return
        if (
          i.vault_id !== vault_id ||
          i.proposal_id !== proposal_id ||
          phase.phase !== 'active' ||
          i.epoch !== phase.epoch ||
          i.verified_intent_hash !== p.verified_intent_hash ||
          !i.verified_locally ||
          !i.recipients.length ||
          i.unlock_time !== '0' ||
          i.proposer !== p.proposer ||
          i.baton_step !== p.baton_step ||
          i.baton_signers.join() !== baton_signers.join() ||
          i.assigned_next?.seat !== assigned_next?.seat ||
          (i.change_piconero !== '0' &&
            (!i.change_verified || i.change_address !== s.primary_address))
        ) {
          setFailed(true)
          return
        }
        setReview(i)
      } catch (error) {
        fail(error)
        if (!request.signal.aborted) setFailed(true)
      }
    }
    void verify()
    return () => request.abort()
  }, [
    open,
    enabled,
    client,
    vault_id,
    proposal_id,
    phase,
    p,
    baton_signers,
    assigned_next,
    s.primary_address,
    fail,
  ])

  return (
    <Card>
      <VStack gap={4}>
        <Heading level={2}>Proposition du siège {p.proposer}</Heading>
        <Mono>{proposal_id}</Mono>
        <Text>Approbations · {p.approvals.join(', ') || '—'}</Text>
        <Text>Refus · {p.rejections.join(', ') || '—'}</Text>
        <Text>Bâton · Étape {p.baton_step}</Text>
        <Stepper label="Signatures" orientation="vertical" activeStep={baton_signers.length}>
          {baton_signers.map((seat, i) => (
            <Step key={seat} step={i} label={`Signé · Siège ${seat}`} />
          ))}
          <Step
            step={baton_signers.length}
            label={
              p.baton_owner === null
                ? 'Aucun détenteur du bâton'
                : `Détenteur du bâton · Siège ${p.baton_owner}`
            }
          />
        </Stepper>
        {assigned_next && <Text>Attribution enregistrée · Siège {assigned_next.seat}</Text>}
        {signed ? (
          <Banner status="success" title="Signature locale enregistrée" />
        ) : (
          p.local_approved && <Banner status="info" title="Pré-approuvée · En attente du bâton" />
        )}
        <Button
          label={open ? 'Masquer les détails' : 'Vérifier la transaction'}
          aria-expanded={open}
          isDisabled={!enabled}
          onClick={() => {
            setOpen(!open)
            setReview(undefined)
            setFailed(false)
          }}
        />
        {failed && (
          <Banner
            status="error"
            title="Vérification impossible"
            description="Actualisez le coffre avant toute décision."
          />
        )}
        {open && !failed && !review && <Text>Vérification locale…</Text>}
        {review && <Details review={review} />}
        {!own && !signed && !p.local_approved && (
          <Banner
            status="warning"
            title="L’approbation autorise la signature automatique."
            description="La signature intervient après vérification dès que vous détenez le bâton, sans autre confirmation."
          />
        )}
        <Button
          variant="primary"
          label="Approuver"
          isDisabled={!eligible || p.local_approved || own}
          onClick={() =>
            review &&
            mutate(() =>
              client.approve(vault_id, proposal_id, {
                epoch: review.epoch,
                verified_intent_hash: review.verified_intent_hash,
              }),
            )
          }
        />
        {own && p.baton_step === 1 && (
          <>
            <Text>L’annulation interrompt l’époque avant la deuxième signature.</Text>
            <Button
              label="Annuler la proposition"
              variant="destructive"
              isDisabled={!enabled}
              onClick={() => mutate(() => client.cancel(vault_id, proposal_id))}
            />
          </>
        )}
        {!own && eligible && (
          <>
            <Text>
              Le refus est diffusé, retire votre pré-approbation et interrompt l’époque si le seuil
              de signatures devient impossible.
            </Text>
            <TextInput label="Motif du refus" value={reason} onChange={setReason} />
            <Button
              label="Refuser"
              variant="destructive"
              onClick={() => mutate(() => client.reject(vault_id, proposal_id, reason))}
            />
          </>
        )}
      </VStack>
    </Card>
  )
}

function Details({ review: r }: { review: Inspection }) {
  return (
    <VStack gap={2}>
      <Banner status="success" title="Transaction vérifiée localement" />
      <Mono>
        Époque {r.epoch} · {r.verified_intent_hash}
      </Mono>
      {r.recipients.map((d, i) => (
        <VStack key={i} gap={1}>
          <Text>Destinataire {i + 1}</Text>
          <Mono>{d.address}</Mono>
          <Mono>
            {d.amount_xmr} XMR · {d.amount_piconero} piconeros
          </Mono>
        </VStack>
      ))}
      <Mono>
        Frais · {r.fee_xmr} XMR · {r.fee_piconero} piconeros
      </Mono>
      <Mono>
        Monnaie · {r.change_xmr} XMR · {r.change_piconero} piconeros
      </Mono>
      {r.change_piconero !== '0' && (
        <>
          <Text>Adresse de retour vérifiée avec le coffre</Text>
          <Mono>{r.change_address}</Mono>
        </>
      )}
      <Mono>unlock_time = {r.unlock_time}</Mono>
      <Text>Signataires admissibles · {r.eligible_signers.join(', ')}</Text>
      {r.memo && (
        <>
          <Text>Mémo</Text>
          <Mono>{r.memo}</Mono>
        </>
      )}
    </VStack>
  )
}
