# 02 — Deterministic Vault & Spend-Epoch State Machine

- **Status:** Draft v0.1.0
- **Crate:** `conclave-core`
- **Depends on:** `00-overview.md`, `01-architecture.md`

---

## 1. Functional Core Design Pattern

`conclave-core` implements a pure, deterministic state machine with zero side effects:

```rust
pub fn step(
    state: VaultState,
    now_ms: u64,
    input: VaultInput,
) -> Result<(VaultState, Vec<Effect>), TransitionError>;
```

- **`VaultState`**: Complete serializable snapshot of one vault on the local node.
- **`VaultInput`**: Either a verified peer `ConclaveFrame`, a local user command (`UserCommand::Propose`, `UserCommand::Approve`, `UserCommand::Reject`, `UserCommand::Cancel`), a completed `WalletBackend` callback (`WalletEvent`), or a timer tick (`Tick`).
- **`Effect`**: Declarative side-effect requests executed by the imperative shell (`PersistState`, `PublishFrame`, `CallWalletPrepareMultisig`, `CallWalletDescribeTransfer`, `RecordSignOnceAndSignMultisig`, `EmitAuditEvent`, `NotifyUser`).

Because `now_ms` and all wallet outputs enter explicitly via `VaultInput`, any multi-node execution over hours or days can be replayed deterministically in microseconds inside `conclave-sim`.

---

## 2. Phase I — Vault Initialization Lifecycle (DKG)

The core accepts $1 \le M \le N \le 16$. Check the live wallet's capabilities before setup. Monero v0.18.5.5 runs `prepare_multisig`, `make_multisig`, then $N - M + 1$ calls to `exchange_multisig_keys` for supported multisig configurations. This includes one verification exchange for 2-of-2 and two exchanges for 2-of-3.

Keep wallet-driven termination bounded by `MAX_KEX_ROUNDS = (N - M) + 3`. The [wallet adapter](04-wallet-backend.md#3-monero-wallet-rpc-v01855) maps a validated ready result to `next_multisig_info = None`, even if the final RPC response contains data. Only then query the primary address and require unanimous peer attestation.

### 2.1 Setup States

```text
[Invited / Created]
        │  All N seats filled in room
        ▼
[RosterLocking] ──(Optional SAS check)──▶ All N sign `RosterCommit`
        │
        ▼
[KexRound { r = 1 }] ──▶ Local `prepare_multisig` ──▶ Broadcast `KexPayload(r=1)`
        │  Collect N-1 peer `KexPayload(r=1)`
        ▼
[KexRound { r = 2 }] ──▶ Local `make_multisig(M, peers_r1)`
        │
        ├── If wallet `ready && next_info.is_empty()` ─────────────────┐
        │                                                              │
        ▼  Else broadcast `KexPayload(r=2)`                            │
[KexRound { r = 3..=MAX }] ──▶ Collect N-1 `KexPayload(r-1)`           │
        │                      Local `exchange_multisig_keys`          │
        │                      Loop until `ready && next_info.empty()` │
        ▼                                                              │
[VerifyingAddress] ◀───────────────────────────────────────────────────┘
        │  Broadcast `VaultReadyAttestation { primary_address_hash }`
        │  Collect all N matching attestations
        ▼
[Active { epoch: 1 }]    (or [Faulted::AddressDivergence] on any mismatch)
```

### 2.2 Roster Lock & Sybil/MITM Protection
1. **Initiator** creates room parameters `(vault_id, network, threshold_m, total_n, created_at_ms)` and claims seat `0` with `(member_sig_pk_0, member_nostr_pk_0, alias_0)`.
2. **Joiners** decrypt the invite bootstrap parameters and publish `JoinRequest { member_sig_pk, member_nostr_pk, alias }` authenticated under a proof-of-possession of `room_seed`.
3. Once $N$ distinct `member_sig_pk`s arrive, members are canonically ordered by `BLAKE3(member_sig_pk)` into deterministic `MemberIndex(0..N-1)`.
4. Every participant computes `roster_hash = BLAKE3(vault_id || network || M || N || sorted_members)` and signs `RosterCommit { roster_hash }`.
5. Conclave derives a human-readable **6-word Short Authentication String (SAS)** from `roster_hash` (displayed in CLI/UI) so high-security co-signers can optionally confirm out-of-band that no relay/invite MITM substituted a seat before DKG begins.
6. Once all $N$ `RosterCommit` signatures are collected, the room transitions to **Pinned Roster Mode**: all subsequent frames MUST be signed by one of the $N$ pinned `member_sig_pk` keys and are addressed strictly to the $N - 1$ pinned per-member Nostr mailbox pubkeys (`member_nostr_pk`), retiring the bootstrap rendezvous keypair.

### 2.3 Unanimous Address Convergence (`INV-UNANIMOUS-ADDRESS`)
After `is_multisig().ready == true`, each node queries `get_address()` on its wallet and broadcasts:
```text
VaultReadyAttestation {
    vault_id,
    kex_rounds_completed: u8,
    address_blake3: [u8; 32],
}
```
Only when **all $N$** members submit identical `address_blake3` matching the local wallet's primary address does the vault enter `Active { epoch: 1 }`. Any conflicting hash triggers `Faulted::AddressDivergence` and locks deposit address display behind a critical warning.

---

## 3. Phase II — Spend Epochs & Proactive Key-Image Sync

Once `Active`, the vault progresses through strictly monotonic integer **Spend Epochs** (`epoch: u64`, starting at `1`).

### 3.1 Epoch Sub-States

```text
                   ┌────────────────────────────────────────────────┐
                   │              Active { epoch: E }               │
                   │                                                │
                   │  ┌──────────────┐   ≥ M-1 peer SyncInfo        │
      Entry ──────▶│  │   Syncing    │───────────────────────┐      │
                   │  └──────────────┘                       ▼      │
                   │         ▲                        ┌───────────┐ │
                   │         │ New outputs            │   Ready   │ │
                   │         │ detected               └─────┬─────┘ │
                   │         │                              │       │
                   │         │        ProposalCreated       ▼       │
                   │         │                       ┌────────────┐ │
                   │         │        ┌──────────────│  Proposed  │ │
                   │         │        │ QuorumReject └──────┬─────┘ │
                   │         │        │ or Expired          │       │
                   │         │        ▼                     ▼       │
                   │         │  (Abort -> E+1)       ┌────────────┐ │
                   │         └───────────────────────│  Signing   │ │
                   │                                 │  (Baton)   │ │
                   │                                 └──────┬─────┘ │
                   └────────────────────────────────────────┼───────┘
                                                            │ Step == M (`submit_multisig`)
                                                            ▼
                                                [Broadcast -> Active { epoch: E + 1 }]
```

### 3.2 Proactive Key-Image Synchronization & `eligible_signers`
In Monero RingCT/CLSAG multisig, a wallet can construct and sign a spend only across partial key images exported by co-signers via `export_multisig_info` and imported via `import_multisig_info`. Critically: **if Proposer $P_0$ constructs a `multisig_txset` after importing `multisig_info` from subset $S \subseteq \text{Members}$ ($|S| \ge M$), ONLY members in $S$ can validly call `sign_multisig` on that `multisig_txset`!**

Conclave handles this transparently:
1. On entering `Active { epoch: E }` (and whenever wallet `refresh` detects new incoming outputs at a higher `blockchain_height`), each online node automatically calls `export_multisig_info()` and broadcasts `SyncInfo { epoch: E, wallet_height, info_hash, info_hex }`.
2. Peers import unseen `SyncInfo` blobs via `import_multisig_info` (deduplicated by `(sender, info_hash)`).
3. As soon as a node has imported fresh `SyncInfo` for the current output set from at least $M - 1$ peers, it enters `EpochSubState::Ready`. If additional peers are online, a short configurable grace window (e.g., `sync_collect_grace_ms = 3000`) gathers up to all $N - 1$ peers so maximum co-signers are eligible to sign.
4. When Proposer $P_0$ creates a proposal, `ProposalCreated` explicitly embeds `eligible_signers: BTreeSet<MemberIndex>` (always containing $P_0$ plus every peer whose latest `SyncInfo` was imported into $P_0$'s wallet before calling `transfer`). Only `eligible_signers` may participate in the Signing Baton for that proposal.

---

## 4. Phase III — Spend Proposals, Conflict Resolution & Asynchronous Approvals

### 4.1 Proposal Creation (`ProposalCreated`)
When Proposer $P_0$ executes `cv propose --to <addr> --amount <xmr> [--memo "..."]`:
1. $P_0$ verifies `EpochSubState::Ready` and checks `sign_once_guard(vault_id, E)` is unset, then atomically records `sign_once_guard(vault_id, E) = ProposerSigned(proposal_id)` and invokes `transfer(..., do_not_relay = true)` on `WalletBackend`.
2. $P_0$ calls `describe_transfer(multisig_txset)` on its own wallet to obtain the ground-truth `VerifiedTransferSummary` (`recipients`, `fee`, `change_address`, `change_amount`, `unlock_time`).
3. $P_0$ computes:
   - `verified_intent_hash = BLAKE3("conclave.intent.v1" || vault_id || E || canonical_cbor(recipients, fee, change_address, change_amount, unlock_time=0))`
   - `proposal_id = BLAKE3("conclave.proposal.v1" || vault_id || E || P_0 || verified_intent_hash || created_at_ms)`
4. $P_0$ broadcasts `ProposalCreated` containing:
   - `proposal_id`, `epoch: E`, `proposer: P_0`
   - `intent: CanonicalSpendIntent` (`recipients`, `fee`, `change_address`, `change_amount`, `unlock_time: 0`, `eligible_signers`, `encrypted_memo`)
   - `verified_intent_hash`
   - Initial `BatonCheckpoint { step: 1, signers: vec![P_0], txset_hex, assigned_next: None }` (unless $M == 1$, in which case $P_0$ submits immediately).

### 4.2 Deterministic Concurrent Proposal Tie-Breaking (`INV-EPOCH-LOCK`)
Because co-signers operate asynchronously over high-latency Tor/Nostr or offline `.cvmsg`, two members $P_a$ and $P_b$ may concurrently emit `ProposalCreated` for the same `epoch: E` before seeing each other's message.

Deterministic resolution rule on **every** node:
1. If an active proposal already has `baton.step >= 2` (at least one second co-signer has already wrapped the `multisig_txset`), that proposal is locked in and late competing `ProposalCreated` frames for `epoch: E` are ignored.
2. While `baton.step == 1` on both proposals, the proposal with the **lexicographically smaller `proposal_id`** (`[u8; 32]`) wins deterministically across all nodes regardless of arrival order!
3.Wait—what if $P_b$'s local proposal lost the tie-break?
   - Because $P_b$ already consumed its `sign_once_guard(vault_id, E)` when creating the losing proposal, $P_b$ **never** signs $P_a$'s winning proposal in `epoch: E` unless $M = N$ requires aborting `epoch: E` to `E + 1`!
   - Specifically: if remaining unspent signers in `P_a.eligible_signers \ {losers_who_already_signed_in_E}` has cardinality $< M - 1$, all nodes deterministically abort `epoch: E` → `epoch: E + 1` (triggering fresh sync) and re-queue the winning proposal! Otherwise, the remaining $\ge M - 1$ eligible co-signers complete $P_a$'s proposal in `epoch: E`, while $P_b$'s losing `CanonicalSpendIntent` is saved in $P_b$'s local Draft Queue for one-click re-proposal in `epoch: E + 1`.

---

## 5. Phase IV — Local Approval Intent & The Automatic Signing Baton

### 5.1 Independent Zero-Trust Pre-Verification (`INV-ZERO-TRUST-VERIFY`)
Upon receiving `ProposalCreated` (and before exposing an "Approve" button or accepting `cv approve`):
1. The co-signer's daemon passes `initial_baton.txset_hex` to its **own** local `WalletBackend::describe_transfer`.
2. It verifies:
   - `unlock_time == 0` (mandatory Monero v0.18.3.4+ relay & lockup safety rule);
   - `change_amount == 0 || change_address == vault_primary_address`;
   - Exact multiset equality of `(address, amount)` recipients and exact `fee` against `ProposalCreated.intent`;
   - Recomputed `verified_intent_hash` matches `ProposalCreated.verified_intent_hash`.
3. Any discrepancy marks the proposal `Quarantined::FraudulentTxset { reason }`, logs a high-severity audit entry attributing `proposer` (verified by Ed25519 signature), and blocks approval.

### 5.2 Asynchronous User Approval (`LocalApprovalIntent`)
A co-signer $P_k \in \text{eligible\_signers}$ can approve **at any moment** (immediately or days later, whether or not $P_k$ currently holds the baton):
1. User runs `cv approve <proposal_id>` (or clicks **Approve** in the loopback Web UI).
2. `conclave` persists a durable **`LocalApprovalIntent`**:
   ```rust
   pub struct LocalApprovalIntent {
       pub vault_id: VaultId,
       pub epoch: u64,
       pub proposal_id: ProposalId,
       pub verified_intent_hash: [u8; 32],
       pub approved_at_ms: u64,
   }
   ```
3. `conclave` immediately broadcasts `ApprovalSignal { proposal_id, approver: P_k, verified_intent_hash }` to all vault peers.
4. **No second manual confirmation is ever needed.** From this point forward, `conclave` handles baton acquisition, verification, signing, and forwarding/broadcasting automatically in the background.

### 5.3 Sequential Baton Routing & Single-Sign Guarantee (`INV-SIGN-ONCE`)

```text
Proposer P0                 Co-Signer P2 (Approved)        Co-Signer P1 (Approved later)
───────────                 ───────────────────────        ─────────────────────────────
1. transfer(do_not_relay)
   emit ProposalCreated
   Baton(step=1, [P0]) ───────────▶
                            2. User clicks "Approve"
                               Saves LocalApprovalIntent
                               Holds Baton -> runs local
                               `describe_transfer` check!
                               Commits `sign_once_guard`
                               Calls `sign_multisig`
                               Emits Baton(step=2, [P0,P2]) ──────────▶
                                                           3. Comes online, clicks "Approve"
                                                              Saves LocalApprovalIntent
                                                              Verifies `describe_transfer`
                                                              on step=2 txset == intent_hash!
                                                              Commits `sign_once_guard`
                                                              Calls `sign_multisig` (step=3==M)
                                                              Calls `submit_multisig`!
                               ◀───────────────────────────── Emits TxSubmitted(tx_hashes)
                               All nodes advance to Epoch E+1 & auto-sync key images
```

#### Exclusive Baton Ownership Rules (Preventing Forked Signing Chains)
At any `BatonCheckpoint { step: k, signers, txset_hex, assigned_next, emitted_at_ms }` where $1 \le k < M$:
Let `RemainingEligible = proposal.eligible_signers \ signers \ locally_exhausted_signers`.

1. **Explicit Lease Fast-Path (`assigned_next = Some((holder, lease_until_ms))`):**
   - When signer $S_k$ emits `BatonCheckpoint` at step $k$, if there is already at least one member in `RemainingEligible` who has broadcast a valid `ApprovalSignal`, $S_k$ sets `holder = min(RemainingEligible ∩ ApprovedMembers)` and `lease_until_ms = now_ms + baton_lease_secs * 1000` (default 120s).
   - While `now_ms + clock_skew_guard_ms < lease_until_ms`, **only `holder`** may sign `step = k` to produce `step = k + 1`.
2. **Deterministic Slotted Fallback (Lease Expired or `assigned_next == None`):**
   - If no one had pre-approved when `step = k` was emitted (`assigned_next == None`), or if `holder` went offline before signing and `now_ms >= lease_until_ms + clock_skew_guard_ms`:
   - Time after `base_ms = lease_until_ms.unwrap_or(emitted_at_ms)` is divided into exclusive deterministic slots of `baton_fallback_slot_secs` (default 60s) with `clock_skew_guard_secs` (default 10s) dead-zones at each boundary:
     - `slot_idx = (now_ms - base_ms) / slot_ms`
     - `active_owner = RemainingEligible[slot_idx % RemainingEligible.len()]`
   - Within the safe interior `[slot_start + guard_ms, slot_end - guard_ms]`, if `active_owner` is this local node AND has a matching `LocalApprovalIntent`, it claims the baton and signs!
3. **Automatic Execution When Baton Lands Locally:**
   When the local node $P_k$ is the active baton owner for `BatonCheckpoint(step = k)` and holds a matching `LocalApprovalIntent`:
   - **Step A (Re-verify incoming `txset_hex`):** Calls `WalletBackend::describe_transfer(&checkpoint.txset_hex)`. Asserts that recomputed `BLAKE3` summary equals `LocalApprovalIntent.verified_intent_hash` **byte-for-byte** (guaranteeing no intermediate signer between step $1$ and step $k$ mutated recipients, amounts, fee, change address, or `unlock_time`).
   - **Step B (Durable `INV-SIGN-ONCE` commit):** Atomically writes `sign_once_guard(vault_id, E) = CoSigned { proposal_id, step: k + 1 }` in `redb` **before** calling `sign_multisig`. If `sign_once_guard(vault_id, E)` is already set, aborts immediately without calling RPC.
   - **Step C (Sign):** Calls `WalletBackend::sign_multisig(&checkpoint.txset_hex)` → receives `(new_txset_hex, tx_hash_list)`.
   - **Step D (Forward or Broadcast):**
     - If `k + 1 < M`: picks `assigned_next` from `RemainingEligible \ {P_k} ∩ ApprovedMembers` (if any) and publishes `BatonCheckpoint { step: k + 1, signers: [..signers, P_k], txset_hex: new_txset_hex, assigned_next, emitted_at_ms: now_ms }`.
     - If `k + 1 == M` (threshold reached!): calls `WalletBackend::submit_multisig(&new_txset_hex)` → broadcasts transaction to the Monero network, publishes `TxSubmitted { epoch: E, proposal_id, signers: [..signers, P_k], tx_hashes: tx_hash_list }`, transitions local state to `Active { epoch: E + 1 }`, and triggers automatic post-spend `export_multisig_info`!

### 5.4 Rejections, Cancellation & Abort Quorums
- Any eligible co-signer may run `cv reject <proposal_id> [--reason "..."]`, publishing `RejectionSignal { proposal_id, rejector }`.
- **Impossibility Quorum:** As soon as `eligible_signers.len() - rejections.len() < M`, reaching $M$ signatures is mathematically impossible. Every node immediately aborts the proposal, advances `epoch` to `E + 1` (clearing epoch state cleanly while preserving `INV-SIGN-ONCE` history for `E`), and enters `Ready`/`Syncing` for `E + 1`.
- **Proposer Cancel:** While `baton.step == 1` (no second signer has signed yet), `proposer` may publish `ProposalCancelled { proposal_id }`, immediately advancing all nodes to `E + 1`.

---

## 6. Idempotency & Out-of-Order Frame Handling (`INV-IDEMPOTENT-FSM`)

Nostr relays and air-gapped `.cvmsg` files deliver frames with arbitrary delay, duplication, and reordering:
1. **Deduplication:** Every `ConclaveFrame` carries `msg_id = BLAKE3(canonical_frame_without_outer_wrap)`. `applied_frames` tracks all processed `msg_id`s; duplicates are acknowledged as no-ops (`Ok((state, vec![]))`).
2. **Stale Epoch Pruning:** Frames with `frame.epoch < state.current_epoch` (except late `TxSubmitted` audit confirmations) are safely discarded.
3. **Bounded Future Buffering:** Frames with `frame.epoch == state.current_epoch + 1` or `kex_round == state.kex_round + 1` (up to `MAX_BUFFERED_FRAMES_PER_PEER = 8`, max 256 KiB per peer) are held in `pending_future_frames` and automatically re-fed into `step()` as soon as the local node advances to that round/epoch.
