import { useCallback, useEffect, useRef, useState } from 'react'
import { Icon } from '@astryxdesign/core/Icon'
import { AppShell } from '@astryxdesign/core/AppShell'
import { SideNav, SideNavItem, SideNavSection } from '@astryxdesign/core/SideNav'
import { Heading, Text } from '@astryxdesign/core/Text'
import { HStack, VStack } from '@astryxdesign/core/Stack'
import { Button } from '@astryxdesign/core/Button'
import { Selector } from '@astryxdesign/core/Selector'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { ClientError, type ConclaveClient } from './client/ConclaveClient'
import type {
  ImportReport,
  Invitation,
  QrProgress,
  VaultStatus,
  VaultSummary,
} from './client/types'
import { Overview, Members, Alerts, transport } from './Vaults'
import { Setup, Invite } from './Setup'
import { Compose } from './Compose'
import { Proposals } from './Proposals'
import { Airgap } from './Airgap'
import { Audit } from './Audit'

const icons = ['viewColumns', 'menu', 'arrowsUpDown', 'checkDouble', 'clock'] as const
const pages = ['Aperçu', 'File & Bâton', 'Air-Gap', 'Co-signataires / SAS', 'Audit'] as const
type Page = (typeof pages)[number] | 'Nouvelle proposition' | 'Ajouter un coffre'

export function Closed() {
  return (
    <VStack padding={6}>
      <Banner
        status="error"
        title="Session fermée"
        description="Relancez cv ui et ouvrez le nouveau lien local."
      />
    </VStack>
  )
}

type Props = { client: ConclaveClient }
export function App({ client }: Props) {
  const [closed, setClosed] = useState(false)
  const [logoutFailed, setLogoutFailed] = useState(false)
  const fail = useCallback((error: unknown) => {
    if (error instanceof ClientError && error.code === 'unauthorized') setClosed(true)
  }, [])
  if (closed)
    return logoutFailed ? (
      <Banner
        status="error"
        title="Déconnexion non confirmée"
        description="Arrêtez cv ui pour invalider la session."
      />
    ) : (
      <Closed />
    )
  return (
    <Workspace
      client={client}
      fail={fail}
      close={async () => {
        setClosed(true)
        try {
          await client.logout()
        } catch {
          setLogoutFailed(true)
        }
      }}
    />
  )
}

type Session = Props & { fail: (error: unknown) => void; close: () => void }
type Vault = Pick<VaultSummary, 'name' | 'threshold_m' | 'total_n' | 'vault_id'> & {
  invitation?: Invitation
}

function Workspace(props: Session) {
  const { client, fail } = props
  const [vaults, setVaults] = useState<Vault[]>()
  const [selected, select] = useState('')
  const [error, setError] = useState(false)
  const [attempt, retry] = useState(0)
  useEffect(() => {
    const request = new AbortController()
    client.list(request.signal).then(
      (list) => {
        if (request.signal.aborted) return
        setVaults(list)
        select(list[0]?.vault_id ?? '')
      },
      (error) => {
        fail(error)
        if (!request.signal.aborted) setError(true)
      },
    )
    return () => request.abort()
  }, [client, fail, attempt])

  if (!vaults)
    return (
      <VStack padding={6} gap={4}>
        {error ? (
          <>
            <Banner status="error" title="Liste des coffres indisponible" />
            <Button
              label="Réessayer"
              onClick={() => {
                setError(false)
                retry(attempt + 1)
              }}
            />
          </>
        ) : (
          <Text>Chargement des coffres…</Text>
        )}
      </VStack>
    )
  return (
    <Console
      key={selected}
      {...props}
      vaults={vaults}
      id={selected}
      select={select}
      add={(vault, activate) => {
        setVaults((old) => [...(old ?? []).filter((v) => v.vault_id !== vault.vault_id), vault])
        if (activate) select(vault.vault_id)
      }}
    />
  )
}

function Console({
  client,
  fail,
  close,
  vaults,
  id,
  select,
  add,
}: Session & {
  vaults: Vault[]
  id: string
  select: (id: string) => void
  add: (vault: Vault, activate: boolean) => void
}) {
  const vault = vaults.find((v) => v.vault_id === id)
  const [auditVersion, setAuditVersion] = useState(0)
  const [page, navigate] = useState<Page>(vault ? 'Aperçu' : 'Ajouter un coffre')
  const [open, setOpen] = useState(false)
  const [status, setStatus] = useState<VaultStatus>()
  const [confirmed, setConfirmed] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const [auditBroken, setAuditBroken] = useState(false)
  const [report, setReport] = useState<ImportReport>()
  const [spending, setSpending] = useState(false)
  const [spendError, setSpendError] = useState<string>()
  const title = useRef<HTMLHeadingElement>(null)
  const request = useRef<AbortController | null>(null)

  const refresh = useCallback(
    async (sync = false) => {
      request.current?.abort()
      const controller = new AbortController()
      request.current = controller
      setSpendError(undefined)
      setBusy(true)
      setFailed(false)
      try {
        const next = await (sync ? client.sync(id) : client.status(id, controller.signal))
        if (controller.signal.aborted) return
        if (next.vault_id !== id) throw new ClientError('invalid_response')
        setStatus(next)
        setConfirmed((previous) => (previous === verificationKey(next) ? previous : undefined))
      } catch (error) {
        fail(error)
        if (controller.signal.aborted) return
        setConfirmed(undefined)
        setStatus(undefined)
        setFailed(true)
      } finally {
        if (!controller.signal.aborted) setBusy(false)
      }
    },
    [client, id, fail],
  )

  useEffect(() => {
    if (id) void refresh()
    return () => request.current?.abort()
  }, [id, refresh])
  useEffect(() => {
    if (open) return
    // MobileNav restores its opener after the native dialog finishes closing.
    const dialog = document.querySelector('dialog[open]')
    const focus = () => title.current?.focus()
    if (!dialog) {
      focus()
      return
    }
    dialog.addEventListener('close', focus, { once: true })
    return () => dialog.removeEventListener('close', focus)
  }, [page, open])

  function go(next: Page) {
    setOpen(false)
    navigate(next)
  }
  const key = status && verificationKey(status)
  const verified = !!key && confirmed === key
  const safe =
    verified &&
    !busy &&
    !spending &&
    !auditBroken &&
    !status?.halted_pending_recovery &&
    !status?.wallet_error &&
    status?.phase.phase === 'active'
  async function mutate(action: () => Promise<VaultStatus>) {
    if (!safe) return
    setSpending(true)
    try {
      const next = await action()
      if (next.vault_id !== id) throw new ClientError('invalid_response')
      setStatus(next)
      setConfirmed((previous) => (previous === verificationKey(next) ? previous : undefined))
      navigate((previous) => (previous === 'Nouvelle proposition' ? 'File & Bâton' : previous))
    } catch (error) {
      fail(error)
      const code = error instanceof ClientError && error.code
      setSpendError(
        code === 'daemon_upgrade_required'
          ? 'Mettez à jour le démon pour approuver en toute sécurité.'
          : code === 'expired'
            ? 'Proposition expirée'
            : code === 'invalid_input'
              ? 'Vérifiez les adresses, les montants et les signataires.'
              : 'Action non confirmée. Actualisez le coffre avant de continuer.',
      )
    } finally {
      setSpending(false)
    }
  }
  const receive = useCallback(
    async (action: () => Promise<QrProgress>) => {
      setSpending(true)
      setReport(undefined)
      const reload = () => void refresh().finally(() => setSpending(false))
      try {
        const result = await action()
        if ('report' in result) {
          setReport(result.report)
          // Release the camera immediately while spending stays locked.
          reload()
        } else {
          setSpending(false)
        }
        return result
      } catch (error) {
        reload()
        throw error
      }
    },
    [refresh],
  )
  const exchange = status && !auditBroken && (
    <Airgap
      client={client}
      status={status}
      disabled={busy || spending}
      receive={receive}
      fail={fail}
    />
  )
  const syncLabel =
    status?.phase.phase === 'active'
      ? status.phase.substate.substate === 'syncing'
        ? 'Synchronisation en cours'
        : `${status.synced_peers_count} / ${status.required_sync_peers} pairs synchronisés`
      : 'Configuration'
  const rail = (
    <SideNav
      header={
        <VStack padding={2}>
          <Heading color="accent" level={2}>
            Conclave
          </Heading>
        </VStack>
      }
      topContent={
        vault && (
          <VStack gap={4}>
            <Selector
              label="Coffre"
              options={vaults.map((v) => ({ label: v.name || v.vault_id, value: v.vault_id }))}
              value={id}
              onChange={(value) => {
                if (value) select(value)
                setOpen(false)
              }}
            />
            <HStack gap={2} wrap="wrap">
              <Badge label={`${vault.threshold_m}/${vault.total_n}`} />
              <Text type="supporting">
                {status
                  ? transport[status.transport_status]
                  : failed
                    ? 'Indisponible'
                    : 'Chargement…'}
              </Text>
            </HStack>
            {status && (
              <Text type="supporting" color="secondary">
                {syncLabel}
              </Text>
            )}
            <Button
              label="Nouvelle proposition"
              variant="primary"
              isDisabled={
                !safe ||
                status?.phase.phase !== 'active' ||
                status.phase.substate.substate !== 'ready'
              }
              onClick={() => go('Nouvelle proposition')}
            />
          </VStack>
        )
      }
      footer={<Button label="Fermer la session" variant="ghost" onClick={close} />}
    >
      {vault && (
        <SideNavSection title="Coffre" isHeaderHidden>
          {pages.map((item, i) => (
            <SideNavItem
              icon={<Icon icon={icons[i]} />}
              key={item}
              label={item}
              isSelected={item === page}
              onClick={() => go(item)}
            />
          ))}
        </SideNavSection>
      )}
      <SideNavItem
        icon={<Icon icon="wrench" />}
        label="Ajouter un coffre"
        isSelected={!vault || page === 'Ajouter un coffre'}
        onClick={() => go('Ajouter un coffre')}
      />
    </SideNav>
  )
  return (
    <AppShell
      variant="section"
      sideNav={rail}
      mobileNav={{ isOpen: open, onOpenChange: setOpen }}
      contentPadding={6}
    >
      <VStack gap={6} maxWidth={960}>
        <HStack hAlign="between" wrap="wrap" gap={3}>
          <Heading level={1} ref={title} tabIndex={-1}>
            {vault ? page : 'Bienvenue sur Conclave'}
          </Heading>
          {vault && (
            <Button
              label="Actualiser"
              isLoading={busy}
              isDisabled={spending}
              onClick={() => {
                void refresh()
                if (page === 'Audit') setAuditVersion((n) => n + 1)
              }}
            />
          )}
        </HStack>
        {report && (
          <Banner
            status={report.rejected ? 'warning' : 'success'}
            title={`Dernier import · ${report.applied} appliqués · ${report.duplicate} doublons · ${report.deferred} différés · ${report.rejected} rejetés`}
          >
            <Button label="Masquer le bilan" onClick={() => setReport(undefined)} />
          </Banner>
        )}
        {spendError && (
          <Banner status="error" title={spendError}>
            <Button label="J’ai compris" onClick={() => setSpendError(undefined)} />
          </Banner>
        )}
        {page === 'Ajouter un coffre' ? (
          <Setup client={client} fail={fail} add={add} />
        ) : (
          <>
            {failed && (
              <Banner
                status="error"
                title="État du coffre indisponible"
                description="Actualisez le coffre ou consultez l’audit."
              />
            )}
            {auditBroken && (
              <Banner
                status="error"
                title="Chaîne d’audit invalide"
                description="Coffre en lecture seule."
              />
            )}
            {status && <Alerts status={status} verified={verified} />}
            {page === 'Aperçu' && vault?.invitation && <Invite invitation={vault.invitation} />}
            {page === 'Audit' ? (
              <Audit
                key={auditVersion}
                client={client}
                id={id}
                fail={fail}
                broken={setAuditBroken}
              />
            ) : (
              status && (
                <>
                  {page === 'Nouvelle proposition' && (
                    <Compose
                      key={status.roster_hash}
                      client={client}
                      status={status}
                      safe={safe}
                      fail={fail}
                      mutate={mutate}
                    />
                  )}
                  {page === 'Air-Gap' && exchange}
                  {page === 'File & Bâton' && (
                    <Proposals
                      exchange={exchange}
                      client={client}
                      status={status}
                      safe={safe}
                      fail={fail}
                      mutate={mutate}
                    />
                  )}
                  {page === 'Aperçu' && (
                    <Overview
                      status={status}
                      sync={() => void refresh(true)}
                      disabled={
                        busy ||
                        spending ||
                        auditBroken ||
                        status.halted_pending_recovery ||
                        status.phase.phase === 'faulted'
                      }
                      members={() => go('Co-signataires / SAS')}
                    />
                  )}
                  {page === 'Co-signataires / SAS' && (
                    <Members
                      status={status}
                      verified={verified}
                      disabled={!key || busy || auditBroken}
                      confirm={(value) => setConfirmed(value ? key : undefined)}
                    />
                  )}
                </>
              )
            )}
          </>
        )}
      </VStack>
    </AppShell>
  )
}

function verificationKey(status: VaultStatus) {
  const { vault_id, roster_hash, sas_words, primary_address } = status
  if (
    roster_hash &&
    sas_words &&
    sas_words.split(/[-\s]+/).length === 6 &&
    primary_address &&
    status.phase.phase === 'active'
  )
    return JSON.stringify([vault_id, roster_hash, sas_words, primary_address])
}
