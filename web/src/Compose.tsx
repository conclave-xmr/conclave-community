import { useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { FormLayout } from '@astryxdesign/core/FormLayout'
import { VStack } from '@astryxdesign/core/Stack'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import type { SpendProps } from './Proposals'

const blank = { address: '', amount_xmr: '' }

export function Compose({ client, status: s, safe, mutate }: SpendProps) {
  const [destinations, setDestinations] = useState([blank])
  const [memo, setMemo] = useState('')
  const [hybrid, setHybrid] = useState(false)
  const [signers, setSigners] = useState<number[]>([])
  const ready = s.phase.phase === 'active' && s.phase.substate.substate === 'ready'
  const count = s.threshold_m - 1
  const valid =
    destinations.every((d) => d.address.trim() && d.amount_xmr.trim()) &&
    (!hybrid || signers.length === count)

  return (
    <Card>
      <VStack gap={4}>
        {!ready && <Banner status="warning" title="Attendez que le coffre soit prêt." />}
        <FormLayout>
          {destinations.map((d, i) => {
            function edit(patch: Partial<typeof blank>) {
              setDestinations(
                destinations.map((item, j) => (j === i ? { ...item, ...patch } : item)),
              )
            }
            return (
              <VStack key={i} gap={2}>
                <TextInput
                  isDisabled={!safe}
                  label={`Adresse ${i + 1}`}
                  value={d.address}
                  onChange={(address) => edit({ address })}
                />
                <TextInput
                  isDisabled={!safe}
                  label={`Montant XMR ${i + 1}`}
                  value={d.amount_xmr}
                  description="Décimales séparées par un point, jusqu’à 12 chiffres."
                  onChange={(amount_xmr) => edit({ amount_xmr })}
                />
                {destinations.length > 1 && (
                  <Button
                    isDisabled={!safe}
                    label={`Retirer le destinataire ${i + 1}`}
                    onClick={() => setDestinations(destinations.filter((_, j) => i !== j))}
                  />
                )}
              </VStack>
            )
          })}
          <Button
            isDisabled={!safe}
            label="Ajouter un destinataire"
            onClick={() => setDestinations([...destinations, blank])}
          />
          <TextInput isDisabled={!safe} label="Mémo" value={memo} onChange={setMemo} />
          <CheckboxInput
            isDisabled={!safe}
            label="Mode hybride"
            value={hybrid}
            onChange={setHybrid}
          />
          {hybrid && (
            <VStack gap={2}>
              <Text>
                Depuis la source en ligne, choisissez {count} autres signataires synchronisés.
              </Text>
              {s.roster_members
                .filter((m) => m.index !== s.local_index)
                .map(({ index, alias }) => (
                  <CheckboxInput
                    isDisabled={!safe}
                    key={index}
                    label={`${alias} · ${index}`}
                    value={signers.includes(index)}
                    onChange={(add) =>
                      setSigners(add ? [...signers, index] : signers.filter((i) => i !== index))
                    }
                  />
                ))}
            </VStack>
          )}
        </FormLayout>
        <Banner
          status="warning"
          title="La création signe la première étape et verrouille l’époque."
        />
        <Button
          label="Créer la proposition"
          variant="primary"
          isDisabled={!safe || !ready || !valid}
          onClick={() =>
            mutate(() =>
              client.propose(s.vault_id, {
                destinations,
                memo: memo || undefined,
                signers: hybrid ? signers : undefined,
              }),
            )
          }
        />
      </VStack>
    </Card>
  )
}
