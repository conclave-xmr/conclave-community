import type {
  Audit, Compose, ImportReport, Init, Inspection, Invitation, Join, QrProgress,
  QrStart, Review, VaultStatus, VaultSummary,
} from './types'

export interface ConclaveClient {
  bootstrap(): Promise<void>
  session(signal?: AbortSignal): Promise<void>
  logout(): Promise<void>
  list(signal?: AbortSignal): Promise<VaultSummary[]>
  status(vault: string, signal?: AbortSignal): Promise<VaultStatus>
  init(input: Init): Promise<Invitation>
  join(input: Join): Promise<VaultSummary>
  sync(vault: string): Promise<VaultStatus>
  audit(vault: string, signal?: AbortSignal): Promise<Audit>
  propose(vault: string, input: Compose): Promise<VaultStatus>
  inspect(vault: string, proposal: string, signal?: AbortSignal): Promise<Inspection>
  approve(vault: string, proposal: string, pins: Review): Promise<VaultStatus>
  reject(vault: string, proposal: string, reason: string): Promise<VaultStatus>
  cancel(vault: string, proposal: string): Promise<VaultStatus>
  exportBundle(vault: string, peer?: number): Promise<Blob>
  importBundle(vault: string, file: Blob): Promise<ImportReport>
  startQr(vault: string, input: QrStart): Promise<string>
  nextQr(vault: string, handle: string, signal?: AbortSignal): Promise<Blob>
  pushQr(vault: string, handle: string, symbol: string): Promise<QrProgress>
  stopQr(vault: string, handle: string): Promise<void>
}

export type ErrorCode = 'invalid_input' | 'unauthorized' | 'forbidden' | 'precondition_not_ready'
  | 'expired' | 'too_large' | 'security_verification' | 'busy' | 'daemon_upgrade_required'
  | 'network_tor_unreachable' | 'operational' | 'network' | 'invalid_response'

export class ClientError extends Error {
  readonly code: ErrorCode
  constructor(code: ErrorCode) {
    super(code)
    this.code = code
  }
}
