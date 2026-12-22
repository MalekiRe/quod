-- ============================================================================
-- Quod (QOD) L1 Protocol State-Machine Formal Proofs — Part 4:
--   Direct 1-to-1 Alignment with `src/ledger.glorious` (`fix/items-1-4`):
--     - Theorem 11: Two-Step Commit-Then-Prove Finality (Attack 10)
--     - Theorem 12: Single-Use Client Nullifier Replay Safety (Attack 11)
--     - Theorem 13: Per-Session Weight Expiry & Spam Non-Extension (Attacks 4 & 12)
--     - Theorem 14: Slashing Semantics, Attack 15 Non-Rechallengeability,
--                   Self-Challenge Rejection, & Exact Supply Conservation
--     - Theorem 15: Bond-Gated & Burn-Gated Work-Weight Caps
--   ZERO `sorry`, ZERO custom axioms, ZERO warnings!
-- ============================================================================

namespace SpotZK.ProtocolSafety

-- ============================================================================
-- 1. Core Protocol Types & Constants (1-to-1 with `src/ledger.glorious`)
-- ============================================================================

/-- Rolling 24-hour inference work expiry window (`INFERENCE_WORK_WINDOW_BLOCKS = 1440`). -/
def inferenceWorkWindow : Nat := 1440

/-- Audit challenge response deadline (`AUDIT_CHALLENGE_TIMEOUT_BLOCKS = 12`). -/
def auditTimeoutBlocks : Nat := 12

/-- Canonical client request nullifier `(clientPk, reqNonce)` (`Attack 11`). -/
structure ClientNullifier where
  clientPk : Nat
  reqNonce : Nat
  deriving DecidableEq, Repr

/-- On-chain inference work session (`OnChainWorkSession` in `src/ledger.glorious`). -/
structure WorkSession where
  providerPk : Nat
  modelId : Nat
  sessionStateRoot : Nat
  freshGflops : Nat
  burnAmount : Nat
  submittedHeight : Nat
  audited : Bool
  auditedHeight : Nat
  deriving DecidableEq, Repr

/-- Audit challenge lifecycle status (`AUDIT_STATUS_*` in `src/ledger.glorious`). -/
inductive AuditStatus where
  | openChallenge
  | passed
  | slashedFraud100
  | slashedTimeout75
  deriving DecidableEq, Repr

/-- On-chain audit challenge (`OnChainAuditChallenge` in `src/ledger.glorious`). -/
structure AuditChallenge where
  challengeId : Nat
  providerPk : Nat
  challengerPk : Nat
  modelId : Nat
  sessionStateRoot : Nat
  auditBeacon : Nat
  openedHeight : Nat
  deadlineHeight : Nat
  status : AuditStatus
  deriving DecidableEq, Repr

/-- Exact integer fraction slashing matching `ledger_slash_provider_bond_fraction`:
      `target_slash = (avail / den) * num + ((avail % den) * num) / den`. -/
def slashFraction (avail num den : Nat) : Nat :=
  (avail / den) * num + ((avail % den) * num) / den

/-- Challenger bounty split (10% when `challengerPk ≠ 0 ∧ challengerPk ≠ providerPk`, else 0). -/
def slashBounty (slashed providerPk challengerPk : Nat) : Nat :=
  if challengerPk ≠ 0 ∧ challengerPk ≠ providerPk then slashed / 10 else 0

/-- Burned/recycled portion of a slash (`target_slash - bounty`). -/
def slashBurned (slashed providerPk challengerPk : Nat) : Nat :=
  slashed - slashBounty slashed providerPk challengerPk

-- ============================================================================
-- 2. Per-Session Active Weight & Expiry (`ledger_provider_inference_weight`)
-- ============================================================================

/-- Active FLOPs contributed by a single session `ws` at ledger height `h`
    under rolling window `window`:
    strictly `0` if unaudited, wrong provider, zero FLOPs/burn, or expired (`h ≥ ws.auditedHeight + window`). -/
def sessionActiveFlops (h window providerPk : Nat) (ws : WorkSession) : Nat :=
  if ws.providerPk == providerPk && ws.audited && 0 < ws.freshGflops && 0 < ws.burnAmount &&
     (h < ws.auditedHeight || h - ws.auditedHeight < window)
  then ws.freshGflops
  else 0

/-- Active burned coins contributed by a single session `ws` at ledger height `h`
    under rolling window `window`. -/
def sessionActiveBurn (h window providerPk : Nat) (ws : WorkSession) : Nat :=
  if ws.providerPk == providerPk && ws.audited && 0 < ws.freshGflops && 0 < ws.burnAmount &&
     (h < ws.auditedHeight || h - ws.auditedHeight < window)
  then ws.burnAmount
  else 0

/-- Sum of unexpired audited FLOPs for `providerPk` across `sessions`. -/
def providerActiveFlops (h window providerPk : Nat) : List WorkSession → Nat
  | [] => 0
  | ws :: rest => sessionActiveFlops h window providerPk ws + providerActiveFlops h window providerPk rest

/-- Sum of unexpired audited burn for `providerPk` across `sessions`. -/
def providerActiveBurn (h window providerPk : Nat) : List WorkSession → Nat
  | [] => 0
  | ws :: rest => sessionActiveBurn h window providerPk ws + providerActiveBurn h window providerPk rest

/-- Exact active inference consensus weight matching `ledger_provider_inference_weight`:
      - `0` if `activeBond < minProposerBond`, `fActive = 0`, or `burnActive = 0`
      - otherwise `min(kappa * fActive, min(4 * burnActive, activeBond / 20))`. -/
def providerInferenceWeight
    (h window kappa minProposerBond activeBond providerPk : Nat)
    (sessions : List WorkSession) : Nat :=
  if activeBond < minProposerBond then
    0
  else
    let fActive := providerActiveFlops h window providerPk sessions
    let burnActive := providerActiveBurn h window providerPk sessions
    if fActive == 0 || burnActive == 0 then
      0
    else
      Nat.min (kappa * fActive) (Nat.min (4 * burnActive) (activeBond / 20))

-- ============================================================================
-- 3. L1 Protocol State Machine (`ProtocolState`, `ProtocolStep`, `ProtocolTrace`)
-- ============================================================================

/-- Abstract L1 protocol state modeling the fields relevant to inference work,
    commit-then-prove beacons, single-use client nullifiers, audit challenges,
    and bond/liquid/burned supply accounting. -/
structure ProtocolState where
  height : Nat
  kappa : Nat
  minProposerBond : Nat
  /-- Beacon available for block height `h`: `some b` iff block `h` has closed (`h ≤ height` and `h > 0`). -/
  beaconAt : Nat → Option Nat
  /-- Active slashable bond balance per provider. -/
  bondOf : Nat → Nat
  /-- Spendable liquid balance per account. -/
  liquidOf : Nat → Nat
  /-- Aggregate supply invariants tracked across the ledger. -/
  totalBondSupply : Nat
  totalLiquidSupply : Nat
  totalBurned : Nat
  /-- Recorded on-chain work sessions. -/
  sessions : List WorkSession
  /-- Active & historical audit challenges. -/
  challenges : List AuditChallenge
  /-- Consumed single-use client request nullifiers (`Attack 11`). -/
  consumedNullifiers : List ClientNullifier

/-- Update a single account balance map `f` at key `k` to value `v`. -/
def updateMap (f : Nat → Nat) (k v : Nat) : Nat → Nat :=
  fun x => if x = k then v else f x

/-- Look up whether `(providerPk, sessionStateRoot)` exists in `sessions`. -/
def hasSessionRoot (sessions : List WorkSession) (providerPk root : Nat) : Prop :=
  ∃ ws ∈ sessions, ws.providerPk = providerPk ∧ ws.sessionStateRoot = root

/-- Look up whether a challenge ID already exists in `challenges`. -/
def hasChallengeId (challenges : List AuditChallenge) (cid : Nat) : Prop :=
  ∃ c ∈ challenges, c.challengeId = cid

/-- Elementwise audit-finalization transform on a single `WorkSession`. -/
def markSessionAuditedOne (providerPk modelId root auditHeight : Nat) (ws : WorkSession) : WorkSession :=
  if ws.providerPk == providerPk && ws.modelId == modelId &&
     ws.sessionStateRoot == root && !ws.audited
  then { ws with audited := true, auditedHeight := auditHeight }
  else ws

/-- Mark a matching unaudited session as audited at `auditHeight`. -/
def markSessionAudited (providerPk modelId root auditHeight : Nat) (xs : List WorkSession) : List WorkSession :=
  xs.map (markSessionAuditedOne providerPk modelId root auditHeight)

/-- Elementwise zeroing transform for a slashed provider (`ledger_zero_provider_work`). -/
def zeroProviderSessionOne (providerPk : Nat) (ws : WorkSession) : WorkSession :=
  if ws.providerPk == providerPk
  then { ws with freshGflops := 0, burnAmount := 0, audited := false, auditedHeight := 0 }
  else ws

/-- Zero all work sessions for a slashed provider (`ledger_zero_provider_work`). -/
def zeroProviderSessions (providerPk : Nat) (xs : List WorkSession) : List WorkSession :=
  xs.map (zeroProviderSessionOne providerPk)

/-- Close any open audit challenge matching `(providerPk, sessionStateRoot)` upon finalization
    (1-to-1 with `src/ledger.glorious:6908-6912`, never mutating terminal or unrelated challenges). -/
def closeOpenChallengeForSessionOne (providerPk root : Nat) (c : AuditChallenge) : AuditChallenge :=
  if c.providerPk == providerPk && c.sessionStateRoot == root && c.status == AuditStatus.openChallenge
  then { c with status := AuditStatus.passed }
  else c

/-- Close matching open audit challenges for `(providerPk, sessionStateRoot)`. -/
def closeOpenChallengeForSession (providerPk root : Nat) (cs : List AuditChallenge) : List AuditChallenge :=
  cs.map (closeOpenChallengeForSessionOne providerPk root)

/-- Elementwise challenge status update (only updates open challenges matching `cid`). -/
def setChallengeStatusOne (cid : Nat) (newStatus : AuditStatus) (c : AuditChallenge) : AuditChallenge :=
  if c.challengeId == cid && c.status == AuditStatus.openChallenge
  then { c with status := newStatus }
  else c

/-- Update the status of a challenge by `cid`. -/
def setChallengeStatus (cid : Nat) (newStatus : AuditStatus) (cs : List AuditChallenge) : List AuditChallenge :=
  cs.map (setChallengeStatusOne cid newStatus)

/-- Sum of unexpired submitted FLOPs for `providerPk` at `blockHeight` (matching `GOV_OP_SUBMIT_INFERENCE_WORK`). -/
def submittedUnexpiredFlops (blockHeight window providerPk : Nat) : List WorkSession → Nat
  | [] => 0
  | ws :: rest =>
      (if ws.providerPk == providerPk && 0 < ws.freshGflops &&
          (blockHeight < ws.submittedHeight || blockHeight - ws.submittedHeight < window)
       then ws.freshGflops else 0) +
      submittedUnexpiredFlops blockHeight window providerPk rest

/-- Sum of unexpired submitted burn for `providerPk` at `blockHeight`. -/
def submittedUnexpiredBurn (blockHeight window providerPk : Nat) : List WorkSession → Nat
  | [] => 0
  | ws :: rest =>
      (if ws.providerPk == providerPk && 0 < ws.freshGflops &&
          (blockHeight < ws.submittedHeight || blockHeight - ws.submittedHeight < window)
       then ws.burnAmount else 0) +
      submittedUnexpiredBurn blockHeight window providerPk rest

/-- Protocol actions matching the governance & block transitions in `src/ledger.glorious`. -/
inductive ProtocolAction where
  | advanceBlock (newBeacon : Nat)
  | submitWork
      (providerPk modelId sessionStateRoot freshGflops burnAmount inlineProofLen : Nat)
  | finalizeWork
      (providerPk modelId sessionStateRoot cid : Nat)
      (nul : ClientNullifier)
      (auditBeacon : Nat)
  | openChallenge
      (challengerPk providerPk modelId sessionStateRoot cid : Nat)
  | answerChallengeValid
      (providerPk cid : Nat)
      (nul : ClientNullifier)
  | answerChallengeInvalid
      (providerPk cid : Nat)
  | timeoutChallenge
      (callerPk cid : Nat)

/-- Single atomic L1 protocol transition (`ProtocolStep st act st'`), capturing the
    exact consensus checks of `src/ledger.glorious` (`fix/items-1-4`). -/
inductive ProtocolStep : ProtocolState → ProtocolAction → ProtocolState → Prop where
  /-- Closing block `st.height` publishes its post-commit beacon `newBeacon` at `st.height`
      and advances to the next block `st.height + 1`. -/
  | advanceBlock (st : ProtocolState) (newBeacon : Nat) :
      ProtocolStep st (ProtocolAction.advanceBlock newBeacon)
        { st with
          height := st.height + 1,
          beaconAt := fun h => if h = st.height then some newBeacon else st.beaconAt h }

  /-- Step 1 of Two-Step Commit-Then-Prove (`GOV_OP_SUBMIT_INFERENCE_WORK`, Attack 10):
      - Rejects inline proofs (`inlineProofLen = 0`).
      - Rejects duplicate `(providerPk, sessionStateRoot)`.
      - Enforces Rule 1 (`kappa * F ≤ 4 * burn`), Rule 2 (`80 * kappa * F ≤ activeBond`),
        and minimum proposer bond (`minProposerBond ≤ activeBond`).
      - Atomically burns `burnAmount` from liquid supply into `totalBurned`.
      - Records session with `audited := false, auditedHeight := 0`. -/
  | submitWork (st : ProtocolState)
      (providerPk modelId sessionStateRoot freshGflops burnAmount inlineProofLen : Nat)
      (hNoInline : inlineProofLen = 0)
      (hProvNz : providerPk ≠ 0) (hModNz : modelId ≠ 0) (hRootNz : sessionStateRoot ≠ 0)
      (hFlopsPos : 0 < freshGflops) (hBurnPos : 0 < burnAmount)
      (hNoDup : ¬ hasSessionRoot st.sessions providerPk sessionStateRoot)
      (hRule1Single : st.kappa * freshGflops ≤ 4 * burnAmount)
      (hRule1Cum :
        st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + freshGflops) ≤
        4 * (submittedUnexpiredBurn st.height inferenceWorkWindow providerPk st.sessions + burnAmount))
      (hRule2Cum :
        80 * st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + freshGflops) ≤
        st.bondOf providerPk)
      (hMinBond : st.minProposerBond ≤ st.bondOf providerPk)
      (hLiq : burnAmount ≤ st.liquidOf providerPk)
      (hLiqTot : burnAmount ≤ st.totalLiquidSupply) :
      ProtocolStep st
        (ProtocolAction.submitWork providerPk modelId sessionStateRoot freshGflops burnAmount inlineProofLen)
        { st with
          liquidOf := updateMap st.liquidOf providerPk (st.liquidOf providerPk - burnAmount),
          totalLiquidSupply := st.totalLiquidSupply - burnAmount,
          totalBurned := st.totalBurned + burnAmount,
          sessions :=
            { providerPk := providerPk,
              modelId := modelId,
              sessionStateRoot := sessionStateRoot,
              freshGflops := freshGflops,
              burnAmount := burnAmount,
              submittedHeight := st.height,
              audited := false,
              auditedHeight := 0 } :: st.sessions }

  /-- Step 2 of Two-Step Commit-Then-Prove (`GOV_OP_FINALIZE_INFERENCE_WORK`, Attacks 10 & 11):
      - Requires an existing unaudited session `ws` with `ws.submittedHeight < st.height`.
      - Requires post-commit beacon `st.beaconAt ws.submittedHeight = some auditBeacon`.
      - Requires distinct client (`nul.clientPk ≠ 0 ∧ nul.clientPk ≠ providerPk`) and fresh nullifier (`nul ∉ st.consumedNullifiers`).
      - Marks `ws.audited := true, ws.auditedHeight := st.height` and consumes `nul`. -/
  | finalizeWork (st : ProtocolState)
      (providerPk modelId sessionStateRoot cid : Nat)
      (nul : ClientNullifier) (auditBeacon : Nat)
      (ws : WorkSession)
      (hMem : ws ∈ st.sessions)
      (hMatchProv : ws.providerPk = providerPk)
      (hMatchMod : ws.modelId = modelId)
      (hMatchRoot : ws.sessionStateRoot = sessionStateRoot)
      (hUnaudited : ws.audited = false)
      (hFlopsPos : 0 < ws.freshGflops)
      (hStrictlyAfter : ws.submittedHeight < st.height)
      (hBeacon : st.beaconAt ws.submittedHeight = some auditBeacon)
      (hClientDistinct : nul.clientPk ≠ 0 ∧ nul.clientPk ≠ providerPk)
      (hNulFresh : nul ∉ st.consumedNullifiers) :
      ProtocolStep st
        (ProtocolAction.finalizeWork providerPk modelId sessionStateRoot cid nul auditBeacon)
        { st with
          sessions := markSessionAudited providerPk modelId sessionStateRoot st.height st.sessions,
          challenges := closeOpenChallengeForSession providerPk sessionStateRoot st.challenges,
          consumedNullifiers := nul :: st.consumedNullifiers }

  /-- Permissionless audit challenge opening (`GOV_OP_OPEN_AUDIT_CHALLENGE`, Attack 15):
      - Rejects self-challenge (`challengerPk ≠ providerPk`).
      - Rejects already-audited sessions (`ws.audited = false`).
      - Rejects same-block challenge (`ws.submittedHeight < st.height`).
      - Rejects duplicate `cid` and zero-bond providers. -/
  | openChallenge (st : ProtocolState)
      (challengerPk providerPk modelId sessionStateRoot cid : Nat)
      (ws : WorkSession) (bcn : Nat)
      (hChNz : challengerPk ≠ 0) (hProvNz : providerPk ≠ 0)
      (hNoSelf : challengerPk ≠ providerPk)
      (hMem : ws ∈ st.sessions)
      (hMatchProv : ws.providerPk = providerPk)
      (hMatchMod : ws.modelId = modelId)
      (hMatchRoot : ws.sessionStateRoot = sessionStateRoot)
      (hNotAudited : ws.audited = false)
      (hAfterCommit : ws.submittedHeight < st.height)
      (hBondPos : 0 < st.bondOf providerPk)
      (hNoDupCid : ¬ hasChallengeId st.challenges cid)
      (hBcn : st.beaconAt (st.height - 1) = some bcn) :
      ProtocolStep st
        (ProtocolAction.openChallenge challengerPk providerPk modelId sessionStateRoot cid)
        { st with
          challenges :=
            { challengeId := cid,
              providerPk := providerPk,
              challengerPk := challengerPk,
              modelId := modelId,
              sessionStateRoot := sessionStateRoot,
              auditBeacon := bcn,
              openedHeight := st.height,
              deadlineHeight := st.height + auditTimeoutBlocks,
              status := AuditStatus.openChallenge } :: st.challenges }

  /-- Valid proof response to an open audit challenge (`GOV_OP_ANSWER_AUDIT_CHALLENGE`, passed branch):
      - Requires open challenge `c` before deadline (`st.height < c.deadlineHeight`).
      - Consumes single-use client nullifier `nul ∉ st.consumedNullifiers`.
      - Marks challenge `passed` and session `audited := true, auditedHeight := st.height`. -/
  | answerChallengeValid (st : ProtocolState)
      (providerPk cid : Nat) (nul : ClientNullifier) (c : AuditChallenge)
      (hMem : c ∈ st.challenges)
      (hCid : c.challengeId = cid)
      (hOpen : c.status = AuditStatus.openChallenge)
      (hProv : c.providerPk = providerPk)
      (hBeforeDeadline : st.height < c.deadlineHeight)
      (hClientDistinct : nul.clientPk ≠ 0 ∧ nul.clientPk ≠ providerPk)
      (hNulFresh : nul ∉ st.consumedNullifiers) :
      ProtocolStep st
        (ProtocolAction.answerChallengeValid providerPk cid nul)
        { st with
          sessions := markSessionAudited providerPk c.modelId c.sessionStateRoot st.height st.sessions,
          challenges := setChallengeStatus cid AuditStatus.passed st.challenges,
          consumedNullifiers := nul :: st.consumedNullifiers }

  /-- Invalid/forged proof response (`GOV_OP_ANSWER_AUDIT_CHALLENGE`, fraud branch):
      - Slashes 100% (`1/1`) of provider's slashable bond (`slashFraction avail 1 1 = avail`).
      - Splits slashed bond into `bounty` (10% to challenger if distinct & nonzero) + `burned` (90%).
      - Sets challenge status to `slashedFraud100` and zeroes provider work. -/
  | answerChallengeInvalid (st : ProtocolState)
      (providerPk cid : Nat) (c : AuditChallenge)
      (hMem : c ∈ st.challenges)
      (hCid : c.challengeId = cid)
      (hOpen : c.status = AuditStatus.openChallenge)
      (hProv : c.providerPk = providerPk)
      (hBeforeDeadline : st.height < c.deadlineHeight)
      (hAvailPos : 0 < st.bondOf providerPk)
      (hBondLeTot : st.bondOf providerPk ≤ st.totalBondSupply) :
      ProtocolStep st
        (ProtocolAction.answerChallengeInvalid providerPk cid)
        { st with
          bondOf := updateMap st.bondOf providerPk
            (st.bondOf providerPk - slashFraction (st.bondOf providerPk) 1 1),
          liquidOf := updateMap st.liquidOf c.challengerPk
            (st.liquidOf c.challengerPk + slashBounty (slashFraction (st.bondOf providerPk) 1 1) providerPk c.challengerPk),
          totalBondSupply := st.totalBondSupply - slashFraction (st.bondOf providerPk) 1 1,
          totalLiquidSupply := st.totalLiquidSupply +
            slashBounty (slashFraction (st.bondOf providerPk) 1 1) providerPk c.challengerPk,
          totalBurned := st.totalBurned +
            slashBurned (slashFraction (st.bondOf providerPk) 1 1) providerPk c.challengerPk,
          sessions := zeroProviderSessions providerPk st.sessions,
          challenges := setChallengeStatus cid AuditStatus.slashedFraud100 st.challenges }

  /-- Timeout slash (`GOV_OP_TIMEOUT_AUDIT_CHALLENGE`):
      - Requires `c.deadlineHeight ≤ st.height` on an open challenge.
      - Slashes 75% (`3/4`) of provider's slashable bond (`slashFraction avail 3 4`).
      - Splits slashed bond cleanly into `bounty` + `burned`, sets `slashedTimeout75`, zeroes work. -/
  | timeoutChallenge (st : ProtocolState)
      (callerPk cid : Nat) (c : AuditChallenge)
      (hMem : c ∈ st.challenges)
      (hCid : c.challengeId = cid)
      (hOpen : c.status = AuditStatus.openChallenge)
      (hPastDeadline : c.deadlineHeight ≤ st.height)
      (hAvailPos : 0 < st.bondOf c.providerPk)
      (hSlashPos : 0 < slashFraction (st.bondOf c.providerPk) 3 4)
      (hBondLeTot : st.bondOf c.providerPk ≤ st.totalBondSupply) :
      ProtocolStep st
        (ProtocolAction.timeoutChallenge callerPk cid)
        { st with
          bondOf := updateMap st.bondOf c.providerPk
            (st.bondOf c.providerPk - slashFraction (st.bondOf c.providerPk) 3 4),
          liquidOf := updateMap st.liquidOf (if c.challengerPk ≠ 0 then c.challengerPk else callerPk)
            (st.liquidOf (if c.challengerPk ≠ 0 then c.challengerPk else callerPk) +
              slashBounty (slashFraction (st.bondOf c.providerPk) 3 4) c.providerPk
                (if c.challengerPk ≠ 0 then c.challengerPk else callerPk)),
          totalBondSupply := st.totalBondSupply - slashFraction (st.bondOf c.providerPk) 3 4,
          totalLiquidSupply := st.totalLiquidSupply +
            slashBounty (slashFraction (st.bondOf c.providerPk) 3 4) c.providerPk
              (if c.challengerPk ≠ 0 then c.challengerPk else callerPk),
          totalBurned := st.totalBurned +
            slashBurned (slashFraction (st.bondOf c.providerPk) 3 4) c.providerPk
              (if c.challengerPk ≠ 0 then c.challengerPk else callerPk),
          sessions := zeroProviderSessions c.providerPk st.sessions,
          challenges := setChallengeStatus cid AuditStatus.slashedTimeout75 st.challenges }

/-- Multi-step execution trace over the L1 protocol state machine. -/
inductive ProtocolTrace : ProtocolState → ProtocolState → Prop where
  | refl (st : ProtocolState) : ProtocolTrace st st
  | step {s0 s1 s2 : ProtocolState} {act : ProtocolAction}
      (hstep : ProtocolStep s0 act s1)
      (htr : ProtocolTrace s1 s2) :
      ProtocolTrace s0 s2

-- ============================================================================
-- 4. Exact Slashing Arithmetic Lemmas
-- ============================================================================

theorem slashFraction_one_one (avail : Nat) :
    slashFraction avail 1 1 = avail := by
  unfold slashFraction
  omega

theorem slashFraction_three_four (avail : Nat) :
    slashFraction avail 3 4 = (3 * avail) / 4 ∧
    4 * slashFraction avail 3 4 ≤ 3 * avail ∧
    3 * avail ≤ 4 * slashFraction avail 3 4 + 3 := by
  unfold slashFraction
  omega

theorem slashFraction_le_avail (avail num den : Nat) (hden : 0 < den) (hle : num ≤ den) :
    slashFraction avail num den ≤ avail := by
  unfold slashFraction
  have hdiv_eq : avail = den * (avail / den) + avail % den := (Nat.div_add_mod avail den).symm
  have h1 : (avail / den) * num ≤ (avail / den) * den := Nat.mul_le_mul_left (avail / den) hle
  have h2 : ((avail % den) * num) / den ≤ avail % den := by
    have hm : (avail % den) * num ≤ (avail % den) * den := Nat.mul_le_mul_left (avail % den) hle
    have hdiv := Nat.div_le_div_right (c := den) hm
    rwa [Nat.mul_div_cancel _ hden] at hdiv
  have hcomm : (avail / den) * den = den * (avail / den) := Nat.mul_comm _ _
  omega

theorem slash_split_exact_conservation (avail num den providerPk challengerPk : Nat)
    (hden : 0 < den) (hle : num ≤ den) :
    let slashed := slashFraction avail num den
    let bounty := slashBounty slashed providerPk challengerPk
    let burned := slashBurned slashed providerPk challengerPk
    slashed ≤ avail ∧
    bounty ≤ slashed ∧
    bounty + burned = slashed ∧
    (avail - slashed) + bounty + burned = avail ∧
    (challengerPk = providerPk → bounty = 0 ∧ burned = slashed) := by
  dsimp only
  have hsl : slashFraction avail num den ≤ avail := slashFraction_le_avail avail num den hden hle
  have hb_le : slashBounty (slashFraction avail num den) providerPk challengerPk ≤
      slashFraction avail num den := by
    unfold slashBounty
    split
    · exact Nat.div_le_self _ 10
    · exact Nat.zero_le _
  have hsum : slashBounty (slashFraction avail num den) providerPk challengerPk +
      slashBurned (slashFraction avail num den) providerPk challengerPk =
      slashFraction avail num den := by
    unfold slashBurned
    omega
  have hcons : (avail - slashFraction avail num den) +
      slashBounty (slashFraction avail num den) providerPk challengerPk +
      slashBurned (slashFraction avail num den) providerPk challengerPk = avail := by
    omega
  have hself : challengerPk = providerPk →
      slashBounty (slashFraction avail num den) providerPk challengerPk = 0 ∧
      slashBurned (slashFraction avail num den) providerPk challengerPk =
        slashFraction avail num den := by
    intro heq
    subst heq
    unfold slashBurned slashBounty
    simp
  exact ⟨hsl, hb_le, hsum, hcons, hself⟩

-- ============================================================================
-- 5. Generic Map-Preservation & Inductive Protocol Invariant
-- ============================================================================

private theorem map_preserves_key_unique {α β : Type} (key : α → β) (f : α → α)
    (hkey : ∀ x, key (f x) = key x)
    (xs : List α)
    (huniq : ∀ x ∈ xs, ∀ y ∈ xs, key x = key y → x = y) :
    ∀ x' ∈ xs.map f, ∀ y' ∈ xs.map f, key x' = key y' → x' = y' := by
  intro x' hx' y' hy' hkeq
  rcases List.mem_map.mp hx' with ⟨x, hx, rfl⟩
  rcases List.mem_map.mp hy' with ⟨y, hy, rfl⟩
  rw [hkey x, hkey y] at hkeq
  have hxy : x = y := huniq x hx y hy hkeq
  subst hxy
  rfl

private theorem markSessionAuditedOne_keys (p m r h : Nat) (ws : WorkSession) :
    (markSessionAuditedOne p m r h ws).providerPk = ws.providerPk ∧
    (markSessionAuditedOne p m r h ws).modelId = ws.modelId ∧
    (markSessionAuditedOne p m r h ws).sessionStateRoot = ws.sessionStateRoot ∧
    (markSessionAuditedOne p m r h ws).submittedHeight = ws.submittedHeight := by
  unfold markSessionAuditedOne
  split <;> exact ⟨rfl, rfl, rfl, rfl⟩

private theorem zeroProviderSessionOne_keys (p : Nat) (ws : WorkSession) :
    (zeroProviderSessionOne p ws).providerPk = ws.providerPk ∧
    (zeroProviderSessionOne p ws).modelId = ws.modelId ∧
    (zeroProviderSessionOne p ws).sessionStateRoot = ws.sessionStateRoot ∧
    (zeroProviderSessionOne p ws).submittedHeight = ws.submittedHeight := by
  unfold zeroProviderSessionOne
  split <;> exact ⟨rfl, rfl, rfl, rfl⟩

private theorem closeOpenChallengeForSessionOne_keys (providerPk root : Nat) (c : AuditChallenge) :
    (closeOpenChallengeForSessionOne providerPk root c).challengeId = c.challengeId ∧
    (closeOpenChallengeForSessionOne providerPk root c).providerPk = c.providerPk ∧
    (closeOpenChallengeForSessionOne providerPk root c).modelId = c.modelId ∧
    (closeOpenChallengeForSessionOne providerPk root c).sessionStateRoot = c.sessionStateRoot ∧
    (closeOpenChallengeForSessionOne providerPk root c).openedHeight = c.openedHeight := by
  unfold closeOpenChallengeForSessionOne
  split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

private theorem setChallengeStatusOne_keys (cid : Nat) (s : AuditStatus) (c : AuditChallenge) :
    (setChallengeStatusOne cid s c).challengeId = c.challengeId ∧
    (setChallengeStatusOne cid s c).providerPk = c.providerPk ∧
    (setChallengeStatusOne cid s c).modelId = c.modelId ∧
    (setChallengeStatusOne cid s c).sessionStateRoot = c.sessionStateRoot ∧
    (setChallengeStatusOne cid s c).openedHeight = c.openedHeight := by
  unfold setChallengeStatusOne
  split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- Full inductive L1 protocol safety invariant preserved by every `ProtocolStep`. -/
def protocolInvariant (st : ProtocolState) : Prop :=
  -- (1) Every session was committed at height `≤ st.height`
  (∀ ws ∈ st.sessions, ws.submittedHeight ≤ st.height) ∧
  -- (2) Every audited session was finalized strictly after commitment (`submittedHeight < auditedHeight ≤ height`)
  (∀ ws ∈ st.sessions, ws.audited = true → ws.submittedHeight < ws.auditedHeight ∧ ws.auditedHeight ≤ st.height) ∧
  -- (3) Current & future block beacons are unavailable until block close (`∀ h ≥ st.height, beaconAt h = none`)
  (∀ h, st.height ≤ h → st.beaconAt h = none) ∧
  -- (4) `(providerPk, sessionStateRoot)` uniquely identifies a work session
  (∀ ws1 ∈ st.sessions, ∀ ws2 ∈ st.sessions,
    ws1.providerPk = ws2.providerPk → ws1.sessionStateRoot = ws2.sessionStateRoot → ws1 = ws2) ∧
  -- (5) Every challenge references an existing session and was opened strictly after commit height
  (∀ c ∈ st.challenges,
    hasSessionRoot st.sessions c.providerPk c.sessionStateRoot ∧
    (∀ ws ∈ st.sessions, c.providerPk = ws.providerPk → c.modelId = ws.modelId →
      c.sessionStateRoot = ws.sessionStateRoot → ws.submittedHeight < c.openedHeight ∧ c.openedHeight ≤ st.height)) ∧
  -- (6) `challengeId` uniquely identifies a challenge
  (∀ c1 ∈ st.challenges, ∀ c2 ∈ st.challenges, c1.challengeId = c2.challengeId → c1 = c2) ∧
  -- (7) Consumed client request nullifiers are strictly duplicate-free
  st.consumedNullifiers.Nodup

/-- Any clean genesis state (empty sessions, challenges, nullifiers, and no future beacons)
    satisfies `protocolInvariant`. -/
theorem genesis_satisfies_protocolInvariant (st : ProtocolState)
    (hs : st.sessions = [])
    (hc : st.challenges = [])
    (hn : st.consumedNullifiers = [])
    (hb : ∀ h, st.height ≤ h → st.beaconAt h = none) :
    protocolInvariant st := by
  refine ⟨?_, ?_, hb, ?_, ?_, ?_, ?_⟩
  · intro ws h; rw [hs] at h; cases h
  · intro ws h; rw [hs] at h; cases h
  · intro ws1 h; rw [hs] at h; cases h
  · intro c h; rw [hc] at h; cases h
  · intro c1 h; rw [hc] at h; cases h
  · rw [hn]; exact List.nodup_nil

theorem protocolStep_preserves_protocolInvariant
    {s0 s1 : ProtocolState} {act : ProtocolAction}
    (hinv : protocolInvariant s0)
    (hstep : ProtocolStep s0 act s1) :
    protocolInvariant s1 := by
  rcases hinv with ⟨hsub_le, haud_lt, hfuture_bcn, huniq_ws, hch_ref, huniq_ch, hnodup_nul⟩
  cases hstep with
  | advanceBlock newBeacon =>
    dsimp only [protocolInvariant]
    refine ⟨?_, ?_, ?_, huniq_ws, ?_, huniq_ch, hnodup_nul⟩
    · intro ws hws; have := hsub_le ws hws; omega
    · intro ws hws ha; have ⟨h1, h2⟩ := haud_lt ws hws ha; omega
    · intro h hle
      have hne : h ≠ s0.height := by omega
      simp [hne, hfuture_bcn h (by omega)]
    · intro c hc
      have ⟨href, hafter⟩ := hch_ref c hc
      refine ⟨href, fun ws hws hp hm hr => ?_⟩
      have ⟨h1, h2⟩ := hafter ws hws hp hm hr
      omega
  | submitWork providerPk modelId sessionStateRoot freshGflops burnAmount inlineProofLen
      _ _ _ _ _ _ hNoDup _ _ _ _ _ _ =>
    refine ⟨?_, ?_, hfuture_bcn, ?_, ?_, huniq_ch, hnodup_nul⟩
    · intro ws hws
      rcases List.mem_cons.mp hws with rfl | htail
      · exact Nat.le_refl _
      · exact hsub_le ws htail
    · intro ws hws ha
      rcases List.mem_cons.mp hws with rfl | htail
      · cases ha
      · exact haud_lt ws htail ha
    · intro ws1 h1 ws2 h2 hp hr
      rcases List.mem_cons.mp h1 with rfl | ht1 <;> rcases List.mem_cons.mp h2 with rfl | ht2
      · rfl
      · exfalso; exact hNoDup ⟨ws2, ht2, hp.symm, hr.symm⟩
      · exfalso; exact hNoDup ⟨ws1, ht1, hp, hr⟩
      · exact huniq_ws ws1 ht1 ws2 ht2 hp hr
    · intro c hc
      have ⟨⟨ws0, hws0, hp0, hr0⟩, hafter⟩ := hch_ref c hc
      refine ⟨⟨ws0, List.mem_cons_of_mem _ hws0, hp0, hr0⟩, ?_⟩
      intro ws hws hp hm hr
      rcases List.mem_cons.mp hws with rfl | htail
      · exfalso
        exact hNoDup ⟨ws0, hws0, hp0.trans hp, hr0.trans hr⟩
      · exact hafter ws htail hp hm hr
  | finalizeWork providerPk modelId sessionStateRoot cid nul auditBeacon ws0
      hMem hMatchProv hMatchMod hMatchRoot _ _ hStrictlyAfter _ _ hNulFresh =>
    refine ⟨?_, ?_, hfuture_bcn, ?_, ?_, ?_, List.nodup_cons.mpr ⟨hNulFresh, hnodup_nul⟩⟩
    · intro ws hws
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      rw [(markSessionAuditedOne_keys providerPk modelId sessionStateRoot s0.height w).2.2.2]
      exact hsub_le w hw
    · intro ws hws ha
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      unfold markSessionAuditedOne at ha ⊢
      split at ha
      · rename_i hcond
        simp only [hcond, ↓reduceIte]
        simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hcond
        have hweq : w = ws0 :=
          huniq_ws w hw ws0 hMem (hcond.1.1.1.trans hMatchProv.symm) (hcond.1.2.trans hMatchRoot.symm)
        subst hweq
        exact ⟨hStrictlyAfter, Nat.le_refl _⟩
      · rename_i hcond
        simp only [hcond]
        exact haud_lt w hw ha
    · intro ws1 h1 ws2 h2 hp hr
      have hku := map_preserves_key_unique
        (fun w : WorkSession => (w.providerPk, w.sessionStateRoot))
        (markSessionAuditedOne providerPk modelId sessionStateRoot s0.height)
        (fun w => by
          have hk := markSessionAuditedOne_keys providerPk modelId sessionStateRoot s0.height w
          exact Prod.ext hk.1 hk.2.2.1)
        s0.sessions
        (fun x hx y hy hkeq =>
          huniq_ws x hx y hy (congrArg Prod.fst hkeq) (congrArg Prod.snd hkeq))
      exact hku ws1 h1 ws2 h2 (Prod.ext hp hr)
    · intro c hc
      rcases List.mem_map.mp hc with ⟨c0, hc0, rfl⟩
      have hck := closeOpenChallengeForSessionOne_keys providerPk sessionStateRoot c0
      have ⟨⟨w0, hw0, hp0, hr0⟩, hafter⟩ := hch_ref c0 hc0
      refine ⟨?_, ?_⟩
      · refine ⟨markSessionAuditedOne providerPk modelId sessionStateRoot s0.height w0,
          List.mem_map.mpr ⟨w0, hw0, rfl⟩, ?_, ?_⟩
        · rw [(markSessionAuditedOne_keys _ _ _ _ w0).1, hck.2.1]; exact hp0
        · rw [(markSessionAuditedOne_keys _ _ _ _ w0).2.2.1, hck.2.2.2.1]; exact hr0
      · intro ws hws hp hm hr
        rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
        have hwk := markSessionAuditedOne_keys providerPk modelId sessionStateRoot s0.height w
        rw [hwk.1, hck.2.1] at hp
        rw [hwk.2.1, hck.2.2.1] at hm
        rw [hwk.2.2.1, hck.2.2.2.1] at hr
        rw [hwk.2.2.2, hck.2.2.2.2]
        exact hafter w hw hp hm hr
    · exact map_preserves_key_unique
        (fun c : AuditChallenge => c.challengeId)
        (closeOpenChallengeForSessionOne providerPk sessionStateRoot)
        (fun c => (closeOpenChallengeForSessionOne_keys providerPk sessionStateRoot c).1)
        s0.challenges huniq_ch
  | openChallenge challengerPk providerPk modelId sessionStateRoot cid ws0 bcn
      _ _ _ hMem hMatchProv hMatchMod hMatchRoot _ hAfterCommit _ hNoDupCid _ =>
    refine ⟨hsub_le, haud_lt, hfuture_bcn, huniq_ws, ?_, ?_, hnodup_nul⟩
    · intro c hc
      rcases List.mem_cons.mp hc with rfl | htail
      · refine ⟨⟨ws0, hMem, hMatchProv, hMatchRoot⟩, ?_⟩
        intro ws hws hp _ hr
        have hweq : ws = ws0 := huniq_ws ws hws ws0 hMem (hp.symm.trans hMatchProv.symm) (hr.symm.trans hMatchRoot.symm)
        subst hweq
        exact ⟨hAfterCommit, Nat.le_refl _⟩
      · exact hch_ref c htail
    · intro c1 h1 c2 h2 hcid
      rcases List.mem_cons.mp h1 with rfl | ht1 <;> rcases List.mem_cons.mp h2 with rfl | ht2
      · rfl
      · exfalso; exact hNoDupCid ⟨c2, ht2, hcid.symm⟩
      · exfalso; exact hNoDupCid ⟨c1, ht1, hcid⟩
      · exact huniq_ch c1 ht1 c2 ht2 hcid
  | answerChallengeValid providerPk cid nul c0 hMem _ _ hProv _ _ hNulFresh =>
    refine ⟨?_, ?_, hfuture_bcn, ?_, ?_, ?_, List.nodup_cons.mpr ⟨hNulFresh, hnodup_nul⟩⟩
    · intro ws hws
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      rw [(markSessionAuditedOne_keys providerPk c0.modelId c0.sessionStateRoot s0.height w).2.2.2]
      exact hsub_le w hw
    · intro ws hws ha
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      unfold markSessionAuditedOne at ha ⊢
      split at ha
      · rename_i hcond
        simp only [hcond, ↓reduceIte]
        simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hcond
        have ⟨_, hafter⟩ := hch_ref c0 hMem
        have ⟨hsub_lt_open, hopen_le_h⟩ := hafter w hw
          (hProv.trans hcond.1.1.1.symm) hcond.1.1.2.symm hcond.1.2.symm
        exact ⟨Nat.lt_of_lt_of_le hsub_lt_open hopen_le_h, Nat.le_refl _⟩
      · rename_i hcond
        simp only [hcond]
        exact haud_lt w hw ha
    · intro ws1 h1 ws2 h2 hp hr
      have hku := map_preserves_key_unique
        (fun w : WorkSession => (w.providerPk, w.sessionStateRoot))
        (markSessionAuditedOne providerPk c0.modelId c0.sessionStateRoot s0.height)
        (fun w => by
          have hk := markSessionAuditedOne_keys providerPk c0.modelId c0.sessionStateRoot s0.height w
          exact Prod.ext hk.1 hk.2.2.1)
        s0.sessions
        (fun x hx y hy hkeq =>
          huniq_ws x hx y hy (congrArg Prod.fst hkeq) (congrArg Prod.snd hkeq))
      exact hku ws1 h1 ws2 h2 (Prod.ext hp hr)
    · intro c hc
      rcases List.mem_map.mp hc with ⟨c1, hc1, rfl⟩
      have hck := setChallengeStatusOne_keys cid AuditStatus.passed c1
      have ⟨⟨w0, hw0, hp0, hr0⟩, hafter⟩ := hch_ref c1 hc1
      refine ⟨?_, ?_⟩
      · refine ⟨markSessionAuditedOne providerPk c0.modelId c0.sessionStateRoot s0.height w0,
          List.mem_map.mpr ⟨w0, hw0, rfl⟩, ?_, ?_⟩
        · rw [(markSessionAuditedOne_keys _ _ _ _ w0).1, hck.2.1]; exact hp0
        · rw [(markSessionAuditedOne_keys _ _ _ _ w0).2.2.1, hck.2.2.2.1]; exact hr0
      · intro ws hws hp hm hr
        rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
        have hwk := markSessionAuditedOne_keys providerPk c0.modelId c0.sessionStateRoot s0.height w
        rw [hwk.1, hck.2.1] at hp
        rw [hwk.2.1, hck.2.2.1] at hm
        rw [hwk.2.2.1, hck.2.2.2.1] at hr
        rw [hwk.2.2.2, hck.2.2.2.2]
        exact hafter w hw hp hm hr
    · exact map_preserves_key_unique
        (fun c : AuditChallenge => c.challengeId)
        (setChallengeStatusOne cid AuditStatus.passed)
        (fun c => (setChallengeStatusOne_keys cid AuditStatus.passed c).1)
        s0.challenges huniq_ch
  | answerChallengeInvalid providerPk cid c0 _ _ _ _ _ _ _ =>
    refine ⟨?_, ?_, hfuture_bcn, ?_, ?_, ?_, hnodup_nul⟩
    · intro ws hws
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      rw [(zeroProviderSessionOne_keys providerPk w).2.2.2]
      exact hsub_le w hw
    · intro ws hws ha
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      unfold zeroProviderSessionOne at ha ⊢
      split at ha
      · cases ha
      · rename_i hcond
        simp only [hcond]
        exact haud_lt w hw ha
    · intro ws1 h1 ws2 h2 hp hr
      have hku := map_preserves_key_unique
        (fun w : WorkSession => (w.providerPk, w.sessionStateRoot))
        (zeroProviderSessionOne providerPk)
        (fun w => by
          have hk := zeroProviderSessionOne_keys providerPk w
          exact Prod.ext hk.1 hk.2.2.1)
        s0.sessions
        (fun x hx y hy hkeq =>
          huniq_ws x hx y hy (congrArg Prod.fst hkeq) (congrArg Prod.snd hkeq))
      exact hku ws1 h1 ws2 h2 (Prod.ext hp hr)
    · intro c hc
      rcases List.mem_map.mp hc with ⟨c1, hc1, rfl⟩
      have hck := setChallengeStatusOne_keys cid AuditStatus.slashedFraud100 c1
      have ⟨⟨w0, hw0, hp0, hr0⟩, hafter⟩ := hch_ref c1 hc1
      refine ⟨?_, ?_⟩
      · refine ⟨zeroProviderSessionOne providerPk w0, List.mem_map.mpr ⟨w0, hw0, rfl⟩, ?_, ?_⟩
        · rw [(zeroProviderSessionOne_keys providerPk w0).1, hck.2.1]; exact hp0
        · rw [(zeroProviderSessionOne_keys providerPk w0).2.2.1, hck.2.2.2.1]; exact hr0
      · intro ws hws hp hm hr
        rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
        have hwk := zeroProviderSessionOne_keys providerPk w
        rw [hwk.1, hck.2.1] at hp
        rw [hwk.2.1, hck.2.2.1] at hm
        rw [hwk.2.2.1, hck.2.2.2.1] at hr
        rw [hwk.2.2.2, hck.2.2.2.2]
        exact hafter w hw hp hm hr
    · exact map_preserves_key_unique
        (fun c : AuditChallenge => c.challengeId)
        (setChallengeStatusOne cid AuditStatus.slashedFraud100)
        (fun c => (setChallengeStatusOne_keys cid AuditStatus.slashedFraud100 c).1)
        s0.challenges huniq_ch
  | timeoutChallenge callerPk cid c0 _ _ _ _ _ _ _ =>
    refine ⟨?_, ?_, hfuture_bcn, ?_, ?_, ?_, hnodup_nul⟩
    · intro ws hws
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      rw [(zeroProviderSessionOne_keys c0.providerPk w).2.2.2]
      exact hsub_le w hw
    · intro ws hws ha
      rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
      unfold zeroProviderSessionOne at ha ⊢
      split at ha
      · cases ha
      · rename_i hcond
        simp only [hcond]
        exact haud_lt w hw ha
    · intro ws1 h1 ws2 h2 hp hr
      have hku := map_preserves_key_unique
        (fun w : WorkSession => (w.providerPk, w.sessionStateRoot))
        (zeroProviderSessionOne c0.providerPk)
        (fun w => by
          have hk := zeroProviderSessionOne_keys c0.providerPk w
          exact Prod.ext hk.1 hk.2.2.1)
        s0.sessions
        (fun x hx y hy hkeq =>
          huniq_ws x hx y hy (congrArg Prod.fst hkeq) (congrArg Prod.snd hkeq))
      exact hku ws1 h1 ws2 h2 (Prod.ext hp hr)
    · intro c hc
      rcases List.mem_map.mp hc with ⟨c1, hc1, rfl⟩
      have hck := setChallengeStatusOne_keys cid AuditStatus.slashedTimeout75 c1
      have ⟨⟨w0, hw0, hp0, hr0⟩, hafter⟩ := hch_ref c1 hc1
      refine ⟨?_, ?_⟩
      · refine ⟨zeroProviderSessionOne c0.providerPk w0, List.mem_map.mpr ⟨w0, hw0, rfl⟩, ?_, ?_⟩
        · rw [(zeroProviderSessionOne_keys c0.providerPk w0).1, hck.2.1]; exact hp0
        · rw [(zeroProviderSessionOne_keys c0.providerPk w0).2.2.1, hck.2.2.2.1]; exact hr0
      · intro ws hws hp hm hr
        rcases List.mem_map.mp hws with ⟨w, hw, rfl⟩
        have hwk := zeroProviderSessionOne_keys c0.providerPk w
        rw [hwk.1, hck.2.1] at hp
        rw [hwk.2.1, hck.2.2.1] at hm
        rw [hwk.2.2.1, hck.2.2.2.1] at hr
        rw [hwk.2.2.2, hck.2.2.2.2]
        exact hafter w hw hp hm hr
    · exact map_preserves_key_unique
        (fun c : AuditChallenge => c.challengeId)
        (setChallengeStatusOne cid AuditStatus.slashedTimeout75)
        (fun c => (setChallengeStatusOne_keys cid AuditStatus.slashedTimeout75 c).1)
        s0.challenges huniq_ch

theorem protocolTrace_preserves_protocolInvariant
    {s0 sFinal : ProtocolState}
    (hinv : protocolInvariant s0)
    (htr : ProtocolTrace s0 sFinal) :
    protocolInvariant sFinal := by
  induction htr with
  | refl _ => exact hinv
  | step hstep _ ih => exact ih (protocolStep_preserves_protocolInvariant hinv hstep)

-- ============================================================================
-- 6. Theorem 11: Two-Step Commit-Then-Prove Finality (Attack 10)
-- ============================================================================

/-- Theorem 11 (Two-Step Commit-Then-Prove Finality — Attack 10):
      (1) Any `submitWork` carrying an inline proof (`inlineProofLen > 0`) is rejected;
      (2) At the exact commitment state `st` (height `H = st.height`), the post-commit beacon
          `st.beaconAt H` is strictly unavailable (`none`), AND no session committed at `H`
          can be finalized at any height `≤ H`;
      (3) Any valid finalization of `ws` strictly requires `ws.submittedHeight < st.height` AND
          verifies against `st.beaconAt ws.submittedHeight = some bcn`; furthermore, two distinct
          post-commit block closures (`advanceBlock b1` vs `advanceBlock b2`) after commitment at `H`
          bind `beaconAt H` to `b1` vs `b2`, so for any spot derivation `deriveSpot` separating
          `b1` and `b2`, the resulting audit spots strictly differ (`deriveSpot b1 cid ≠ deriveSpot b2 cid`);
      (4) Across ANY unbounded `ProtocolTrace` from an invariant-satisfying genesis state, EVERY
          audited session satisfies `ws.submittedHeight < ws.auditedHeight ≤ sFinal.height`. -/
theorem commit_then_prove_finality_and_trace_safety :
    (∀ st p m r gf burn inlineLen st',
      0 < inlineLen →
      ¬ ProtocolStep st (ProtocolAction.submitWork p m r gf burn inlineLen) st') ∧
    (∀ st ws p m r cid nul bcn st',
      protocolInvariant st →
      ws ∈ st.sessions →
      ws.providerPk = p → ws.sessionStateRoot = r →
      st.height ≤ ws.submittedHeight →
      st.beaconAt ws.submittedHeight = none ∧
      ¬ ProtocolStep st (ProtocolAction.finalizeWork p m r cid nul bcn) st') ∧
    (∀ st p m r cid nul bcn st',
      ProtocolStep st (ProtocolAction.finalizeWork p m r cid nul bcn) st' →
      ∃ ws ∈ st.sessions,
        ws.providerPk = p ∧ ws.modelId = m ∧ ws.sessionStateRoot = r ∧
        ws.submittedHeight < st.height ∧
        st.beaconAt ws.submittedHeight = some bcn) ∧
    (∀ sCommit b1 b2 s1 s2 p m r cid nul1 nul2 b1' b2' s1' s2' (deriveSpot : Nat → Nat → Nat × Nat),
      protocolInvariant sCommit →
      (∃ ws ∈ sCommit.sessions, ws.providerPk = p ∧ ws.sessionStateRoot = r ∧ ws.submittedHeight = sCommit.height) →
      ProtocolStep sCommit (ProtocolAction.advanceBlock b1) s1 →
      ProtocolStep sCommit (ProtocolAction.advanceBlock b2) s2 →
      ProtocolStep s1 (ProtocolAction.finalizeWork p m r cid nul1 b1') s1' →
      ProtocolStep s2 (ProtocolAction.finalizeWork p m r cid nul2 b2') s2' →
      sCommit.beaconAt sCommit.height = none ∧
      b1' = b1 ∧ b2' = b2 ∧
      deriveSpot b1' cid = deriveSpot b1 cid ∧
      deriveSpot b2' cid = deriveSpot b2 cid ∧
      (deriveSpot b1 cid ≠ deriveSpot b2 cid → deriveSpot b1' cid ≠ deriveSpot b2' cid)) ∧
    (∀ s0 sFinal,
      protocolInvariant s0 →
      ProtocolTrace s0 sFinal →
      ∀ ws ∈ sFinal.sessions, ws.audited = true →
        ws.submittedHeight < ws.auditedHeight ∧ ws.auditedHeight ≤ sFinal.height) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro st p m r gf burn inlineLen st' hpos hstep
    cases hstep with
    | submitWork _ _ _ _ _ _ hNoInline => omega
  · intro st ws p m r cid nul bcn st' hinv hws hp hr hle
    refine ⟨hinv.2.2.1 ws.submittedHeight hle, ?_⟩
    intro hstep
    cases hstep with
    | finalizeWork _ _ _ _ _ _ ws' hMem hMatchProv _ hMatchRoot _ _ hStrictlyAfter _ _ _ =>
      have huniq := hinv.2.2.2.1
      have heq : ws' = ws := huniq ws' hMem ws hws (hMatchProv.trans hp.symm) (hMatchRoot.trans hr.symm)
      subst heq
      omega
  · intro st p m r cid nul bcn st' hstep
    cases hstep with
    | finalizeWork _ _ _ _ _ _ ws hMem hMatchProv hMatchMod hMatchRoot _ _ hStrictlyAfter hBeacon _ _ =>
      exact ⟨ws, hMem, hMatchProv, hMatchMod, hMatchRoot, hStrictlyAfter, hBeacon⟩
  · intro sCommit b1 b2 s1 s2 p m r cid nul1 nul2 b1' b2' s1' s2' deriveSpot
      hinvC ⟨ws0, hws0, hp0, hr0, hsub0⟩ hs1 hs2 hf1 hf2
    have hnone : sCommit.beaconAt sCommit.height = none := hinvC.2.2.1 sCommit.height (Nat.le_refl _)
    cases hs1 with
    | advanceBlock =>
      cases hs2 with
      | advanceBlock =>
        cases hf1 with
        | finalizeWork _ _ _ _ _ _ ws1 hMem1 hP1 _ hR1 _ _ _ hBcn1 =>
          cases hf2 with
          | finalizeWork _ _ _ _ _ _ ws2 hMem2 hP2 _ hR2 _ _ _ hBcn2 =>
            have huniq := hinvC.2.2.2.1
            have heq1 : ws1 = ws0 := huniq ws1 hMem1 ws0 hws0 (hP1.trans hp0.symm) (hR1.trans hr0.symm)
            have heq2 : ws2 = ws0 := huniq ws2 hMem2 ws0 hws0 (hP2.trans hp0.symm) (hR2.trans hr0.symm)
            subst heq1
            subst heq2
            dsimp only at hBcn1 hBcn2
            rw [hsub0] at hBcn1 hBcn2
            simp only [↓reduceIte] at hBcn1 hBcn2
            have hb1 : b1' = b1 := (Option.some.inj hBcn1).symm
            have hb2 : b2' = b2 := (Option.some.inj hBcn2).symm
            exact ⟨hnone, hb1, hb2, congrArg (fun x => deriveSpot x cid) hb1,
              congrArg (fun x => deriveSpot x cid) hb2, fun hsep => by rw [hb1, hb2]; exact hsep⟩
  · intro s0 sFinal hinv0 htr
    exact (protocolTrace_preserves_protocolInvariant hinv0 htr).2.1

-- ============================================================================
-- 7. Theorem 12: Single-Use Client Nullifier Replay Safety (Attack 11)
-- ============================================================================

/-- Theorem 12 (Single-Use Client Nullifier Replay Safety — Attack 11):
      (1) Consuming `nul = ⟨clientPk, reqNonce⟩` in `finalizeWork` OR `answerChallengeValid`
          strictly inserts `nul` into `st'.consumedNullifiers`;
      (2) Once `nul ∈ st.consumedNullifiers`, EVERY subsequent `finalizeWork` or
          `answerChallengeValid` with the same `nul` is strictly rejected;
      (3) Consumed nullifiers are monotonic along every `ProtocolTrace`: once consumed,
          a nullifier remains consumed in every future state;
      (4) Across ANY unbounded `ProtocolTrace` starting from clean genesis, `consumedNullifiers`
          is strictly duplicate-free (`Nodup`). -/
theorem client_nullifier_single_use_and_trace_nodup :
    (∀ st p m r cid nul bcn st',
      ProtocolStep st (ProtocolAction.finalizeWork p m r cid nul bcn) st' →
      nul ∈ st'.consumedNullifiers) ∧
    (∀ st p cid nul st',
      ProtocolStep st (ProtocolAction.answerChallengeValid p cid nul) st' →
      nul ∈ st'.consumedNullifiers) ∧
    (∀ st nul, nul ∈ st.consumedNullifiers →
      (∀ p m r cid bcn st', ¬ ProtocolStep st (ProtocolAction.finalizeWork p m r cid nul bcn) st') ∧
      (∀ p cid st', ¬ ProtocolStep st (ProtocolAction.answerChallengeValid p cid nul) st')) ∧
    (∀ s0 s1 nul, ProtocolTrace s0 s1 → nul ∈ s0.consumedNullifiers → nul ∈ s1.consumedNullifiers) ∧
    (∀ s0 sFinal, protocolInvariant s0 → ProtocolTrace s0 sFinal → sFinal.consumedNullifiers.Nodup) := by
  have hmono_step : ∀ {s0 s1 : ProtocolState} {act : ProtocolAction} {nul : ClientNullifier},
      ProtocolStep s0 act s1 → nul ∈ s0.consumedNullifiers → nul ∈ s1.consumedNullifiers := by
    intro s0 s1 act nul hstep hmem
    cases hstep <;> first | exact hmem | exact List.mem_cons_of_mem _ hmem
  have hmono_trace : ∀ s0 s1 nul,
      ProtocolTrace s0 s1 → nul ∈ s0.consumedNullifiers → nul ∈ s1.consumedNullifiers := by
    intro s0 s1 nul htr
    induction htr with
    | refl _ => intro h; exact h
    | step hstep _ ih => intro h; exact ih (hmono_step hstep h)
  refine ⟨?_, ?_, ?_, hmono_trace, ?_⟩
  · intro st p m r cid nul bcn st' hstep
    cases hstep with
    | finalizeWork => exact List.mem_cons_self
  · intro st p cid nul st' hstep
    cases hstep with
    | answerChallengeValid => exact List.mem_cons_self
  · intro st nul hmem
    refine ⟨?_, ?_⟩
    · intro p m r cid bcn st' hstep
      cases hstep with
      | finalizeWork _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hNulFresh => exact hNulFresh hmem
    · intro p cid st' hstep
      cases hstep with
      | answerChallengeValid _ _ _ _ _ _ _ _ _ _ hNulFresh => exact hNulFresh hmem
  · intro s0 sFinal hinv0 htr
    exact (protocolTrace_preserves_protocolInvariant hinv0 htr).2.2.2.2.2.2

-- ============================================================================
-- 8. Theorem 13: Per-Session Weight Expiry & Spam Non-Extension (Attacks 4 & 12)
-- ============================================================================

private theorem sessionActiveFlops_expired (h window providerPk : Nat) (ws : WorkSession)
    (hexp : ws.auditedHeight + window ≤ h) :
    sessionActiveFlops h window providerPk ws = 0 := by
  unfold sessionActiveFlops
  have hnot_lt : ¬ (h < ws.auditedHeight) := by omega
  have hnot_win : ¬ (h - ws.auditedHeight < window) := by omega
  simp [hnot_lt, hnot_win]

private theorem sessionActiveBurn_expired (h window providerPk : Nat) (ws : WorkSession)
    (hexp : ws.auditedHeight + window ≤ h) :
    sessionActiveBurn h window providerPk ws = 0 := by
  unfold sessionActiveBurn
  have hnot_lt : ¬ (h < ws.auditedHeight) := by omega
  have hnot_win : ¬ (h - ws.auditedHeight < window) := by omega
  simp [hnot_lt, hnot_win]

private theorem sessionActiveFlops_unaudited (h window providerPk : Nat) (ws : WorkSession)
    (hun : ws.audited = false) :
    sessionActiveFlops h window providerPk ws = 0 := by
  unfold sessionActiveFlops
  simp [hun]

private theorem sessionActiveBurn_unaudited (h window providerPk : Nat) (ws : WorkSession)
    (hun : ws.audited = false) :
    sessionActiveBurn h window providerPk ws = 0 := by
  unfold sessionActiveBurn
  simp [hun]

private theorem providerActiveFlops_all_expired (h window providerPk : Nat) :
    ∀ sessions,
      (∀ ws ∈ sessions, ws.providerPk = providerPk → ws.audited = true → ws.auditedHeight + window ≤ h) →
      providerActiveFlops h window providerPk sessions = 0
  | [], _ => rfl
  | ws :: rest, hall => by
      have hrest := providerActiveFlops_all_expired h window providerPk rest
        (fun w hw => hall w (List.mem_cons_of_mem ws hw))
      unfold providerActiveFlops
      rw [hrest, Nat.add_zero]
      by_cases hp : ws.providerPk = providerPk
      · cases ha : ws.audited
        · exact sessionActiveFlops_unaudited h window providerPk ws ha
        · exact sessionActiveFlops_expired h window providerPk ws
            (hall ws List.mem_cons_self hp ha)
      · unfold sessionActiveFlops
        have hne : (ws.providerPk == providerPk) = false := beq_false_of_ne hp
        simp [hne]

private theorem providerActiveFlops_append_unaudited (h window providerPk : Nat) :
    ∀ (spam sessions : List WorkSession),
      (∀ ws ∈ spam, ws.audited = false) →
      providerActiveFlops h window providerPk (spam ++ sessions) =
      providerActiveFlops h window providerPk sessions
  | [], _, _ => rfl
  | ws :: rest, sessions, hspam => by
      have ih := providerActiveFlops_append_unaudited h window providerPk rest sessions
        (fun w hw => hspam w (List.mem_cons_of_mem ws hw))
      have h0 : sessionActiveFlops h window providerPk ws = 0 :=
        sessionActiveFlops_unaudited h window providerPk ws (hspam ws List.mem_cons_self)
      simp [providerActiveFlops, h0, ih]

private theorem providerActiveBurn_append_unaudited (h window providerPk : Nat) :
    ∀ (spam sessions : List WorkSession),
      (∀ ws ∈ spam, ws.audited = false) →
      providerActiveBurn h window providerPk (spam ++ sessions) =
      providerActiveBurn h window providerPk sessions
  | [], _, _ => rfl
  | ws :: rest, sessions, hspam => by
      have ih := providerActiveBurn_append_unaudited h window providerPk rest sessions
        (fun w hw => hspam w (List.mem_cons_of_mem ws hw))
      have h0 : sessionActiveBurn h window providerPk ws = 0 :=
        sessionActiveBurn_unaudited h window providerPk ws (hspam ws List.mem_cons_self)
      simp [providerActiveBurn, h0, ih]

private theorem providerActiveFlops_append (h window providerPk : Nat) :
    ∀ (xs ys : List WorkSession),
      providerActiveFlops h window providerPk (xs ++ ys) =
      providerActiveFlops h window providerPk xs + providerActiveFlops h window providerPk ys
  | [], ys => by simp [providerActiveFlops]
  | x :: xs, ys => by
      simp [providerActiveFlops, providerActiveFlops_append h window providerPk xs ys, Nat.add_assoc]

private theorem providerActiveBurn_append (h window providerPk : Nat) :
    ∀ (xs ys : List WorkSession),
      providerActiveBurn h window providerPk (xs ++ ys) =
      providerActiveBurn h window providerPk xs + providerActiveBurn h window providerPk ys
  | [], ys => by simp [providerActiveBurn]
  | x :: xs, ys => by
      simp [providerActiveBurn, providerActiveBurn_append h window providerPk xs ys, Nat.add_assoc]

/-- Theorem 13 (Per-Session Weight Expiry & Unaudited-Spam Non-Extension — Attacks 4 & 12):
      (1) Any session `ws` with `h ≥ ws.auditedHeight + window` (and in particular
          `h > ws.auditedHeight + window`) contributes strictly `0` FLOPs AND `0` burn;
      (2) If every audited session of `providerPk` is expired (`ws.auditedHeight + window ≤ h`),
          `providerInferenceWeight` is strictly `0`;
      (3) Prepending ANY list `spam` of unaudited submissions (`ws.audited = false`) NEVER
          changes `providerActiveFlops`, `providerActiveBurn`, OR `providerInferenceWeight`;
      (4) Executing ANY `ProtocolStep st (submitWork ...) st'` preserves every prior session
          (including its `auditedHeight`) in `st'.sessions` AND leaves `providerInferenceWeight`
          identically unchanged;
      (5) Even when newer audited sessions `newer` are added, an expired prior session `wsOld`
          (`wsOld.auditedHeight + window ≤ h`) still contributes strictly `0` (its expiry is
          NEVER extended by subsequent sessions!). -/
theorem per_session_weight_expiry_and_spam_non_extension
    (h window kappa minProposerBond activeBond providerPk : Nat)
    (wsOld : WorkSession) (spam newer sessions : List WorkSession)
    (hexp : wsOld.auditedHeight + window ≤ h)
    (hspam : ∀ ws ∈ spam, ws.audited = false) :
    (sessionActiveFlops h window providerPk wsOld = 0 ∧
     sessionActiveBurn h window providerPk wsOld = 0) ∧
    ((∀ ws ∈ sessions, ws.providerPk = providerPk → ws.audited = true → ws.auditedHeight + window ≤ h) →
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions = 0) ∧
    (providerActiveFlops h window providerPk (spam ++ sessions) =
      providerActiveFlops h window providerPk sessions ∧
     providerActiveBurn h window providerPk (spam ++ sessions) =
      providerActiveBurn h window providerPk sessions ∧
     providerInferenceWeight h window kappa minProposerBond activeBond providerPk (spam ++ sessions) =
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions) ∧
    (∀ st p m r gf burn inlineLen st',
      ProtocolStep st (ProtocolAction.submitWork p m r gf burn inlineLen) st' →
      (∀ ws ∈ st.sessions, ws ∈ st'.sessions) ∧
      providerInferenceWeight st'.height window st'.kappa st'.minProposerBond (st'.bondOf providerPk) providerPk st'.sessions =
        providerInferenceWeight st.height window st.kappa st.minProposerBond (st.bondOf providerPk) providerPk st.sessions) ∧
    (providerInferenceWeight h window kappa minProposerBond activeBond providerPk (newer ++ wsOld :: sessions) =
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk (newer ++ sessions)) := by
  have h1f := sessionActiveFlops_expired h window providerPk wsOld hexp
  have h1b := sessionActiveBurn_expired h window providerPk wsOld hexp
  have h2 : (∀ ws ∈ sessions, ws.providerPk = providerPk → ws.audited = true → ws.auditedHeight + window ≤ h) →
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions = 0 := by
    intro hall
    unfold providerInferenceWeight
    split
    · rfl
    · have hf0 := providerActiveFlops_all_expired h window providerPk sessions hall
      simp [hf0]
  have h3f := providerActiveFlops_append_unaudited h window providerPk spam sessions hspam
  have h3b := providerActiveBurn_append_unaudited h window providerPk spam sessions hspam
  have h3w : providerInferenceWeight h window kappa minProposerBond activeBond providerPk (spam ++ sessions) =
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions := by
    unfold providerInferenceWeight
    simp [h3f, h3b]
  have hsubmit : ∀ st p m r gf burn inlineLen st',
      ProtocolStep st (ProtocolAction.submitWork p m r gf burn inlineLen) st' →
      (∀ ws ∈ st.sessions, ws ∈ st'.sessions) ∧
      providerInferenceWeight st'.height window st'.kappa st'.minProposerBond (st'.bondOf providerPk) providerPk st'.sessions =
        providerInferenceWeight st.height window st.kappa st.minProposerBond (st.bondOf providerPk) providerPk st.sessions := by
    intro st p m r gf burn inlineLen st' hstep
    cases hstep with
    | submitWork =>
      refine ⟨fun ws hws => List.mem_cons_of_mem _ hws, ?_⟩
      let wsNew : WorkSession := {
        providerPk := p, modelId := m, sessionStateRoot := r,
        freshGflops := gf, burnAmount := burn, submittedHeight := st.height,
        audited := false, auditedHeight := 0
      }
      have hf : providerActiveFlops st.height window providerPk (wsNew :: st.sessions) =
          providerActiveFlops st.height window providerPk st.sessions := by
        have h0 : sessionActiveFlops st.height window providerPk wsNew = 0 :=
          sessionActiveFlops_unaudited st.height window providerPk wsNew rfl
        simp [providerActiveFlops, h0]
      have hb : providerActiveBurn st.height window providerPk (wsNew :: st.sessions) =
          providerActiveBurn st.height window providerPk st.sessions := by
        have h0 : sessionActiveBurn st.height window providerPk wsNew = 0 :=
          sessionActiveBurn_unaudited st.height window providerPk wsNew rfl
        simp [providerActiveBurn, h0]
      unfold providerInferenceWeight
      dsimp only
      change (if st.bondOf providerPk < st.minProposerBond then 0
        else
          let fActive := providerActiveFlops st.height window providerPk (wsNew :: st.sessions)
          let burnActive := providerActiveBurn st.height window providerPk (wsNew :: st.sessions)
          if (fActive == 0 || burnActive == 0) = true then 0
          else (st.kappa * fActive).min ((4 * burnActive).min (st.bondOf providerPk / 20))) = _
      rw [hf, hb]
  have h4f : providerActiveFlops h window providerPk (newer ++ wsOld :: sessions) =
      providerActiveFlops h window providerPk (newer ++ sessions) := by
    rw [providerActiveFlops_append, providerActiveFlops_append]
    simp [providerActiveFlops, h1f]
  have h4b : providerActiveBurn h window providerPk (newer ++ wsOld :: sessions) =
      providerActiveBurn h window providerPk (newer ++ sessions) := by
    rw [providerActiveBurn_append, providerActiveBurn_append]
    simp [providerActiveBurn, h1b]
  have h4w : providerInferenceWeight h window kappa minProposerBond activeBond providerPk (newer ++ wsOld :: sessions) =
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk (newer ++ sessions) := by
    unfold providerInferenceWeight
    simp [h4f, h4b]
  exact ⟨⟨h1f, h1b⟩, h2, ⟨h3f, h3b, h3w⟩, hsubmit, h4w⟩

-- ============================================================================
-- 9. Theorem 14: Slashing, Attack 15 Non-Rechallengeability & Supply Conservation
-- ============================================================================

/-- Total conserved coin supply across bonds, liquid UTXOs, and burned/recycled reserve. -/
def totalConservedSupply (st : ProtocolState) : Nat :=
  st.totalBondSupply + st.totalLiquidSupply + st.totalBurned

theorem protocolStep_conserves_supply {s0 s1 : ProtocolState} {act : ProtocolAction}
    (hstep : ProtocolStep s0 act s1) :
    totalConservedSupply s1 = totalConservedSupply s0 := by
  unfold totalConservedSupply
  cases hstep with
  | advanceBlock => rfl
  | submitWork _ _ _ _ burnAmount _ _ _ _ _ _ _ _ _ _ _ _ _ hLiqTot =>
    dsimp only
    omega
  | finalizeWork => rfl
  | openChallenge => rfl
  | answerChallengeValid => rfl
  | answerChallengeInvalid providerPk _ c _ _ _ _ _ _ hBondLeTot =>
    dsimp only
    have hcons := slash_split_exact_conservation (s0.bondOf providerPk) 1 1 providerPk c.challengerPk
      (by decide : 0 < 1) (Nat.le_refl 1)
    have h1 := hcons.1
    have hsum := hcons.2.2.1
    omega
  | timeoutChallenge callerPk _ c _ _ _ _ _ _ hBondLeTot =>
    dsimp only
    have hcons := slash_split_exact_conservation (s0.bondOf c.providerPk) 3 4 c.providerPk
      (if c.challengerPk ≠ 0 then c.challengerPk else callerPk)
      (by decide : 0 < 4) (by decide : 3 ≤ 4)
    have h1 := hcons.1
    have hsum := hcons.2.2.1
    omega

theorem protocolTrace_conserves_supply {s0 sFinal : ProtocolState}
    (htr : ProtocolTrace s0 sFinal) :
    totalConservedSupply sFinal = totalConservedSupply s0 := by
  induction htr with
  | refl _ => rfl
  | step hstep _ ih => exact ih.trans (protocolStep_conserves_supply hstep)

private theorem zeroProviderSessions_zeroes_activeFlops (h window providerPk : Nat) :
    ∀ sessions,
      providerActiveFlops h window providerPk (zeroProviderSessions providerPk sessions) = 0
  | [] => rfl
  | ws :: rest => by
      have ih := zeroProviderSessions_zeroes_activeFlops h window providerPk rest
      unfold zeroProviderSessions at ih ⊢
      simp only [List.map_cons, providerActiveFlops]
      rw [ih, Nat.add_zero]
      unfold zeroProviderSessionOne sessionActiveFlops
      by_cases hp : ws.providerPk = providerPk
      · have hbeq : (ws.providerPk == providerPk) = true := beq_iff_eq.mpr hp
        simp [hbeq]
      · have hbeq : (ws.providerPk == providerPk) = false := beq_false_of_ne hp
        simp [hbeq]

/-- Terminal challenge statuses (`passed`, `slashedFraud100`, `slashedTimeout75`) are permanently
    immutable across every single `ProtocolStep` and every multi-step `ProtocolTrace`. -/
theorem protocolStep_preserves_terminal_challenge
    {s0 s1 : ProtocolState} {act : ProtocolAction} {c : AuditChallenge}
    (hmem : c ∈ s0.challenges)
    (hterm : c.status ≠ AuditStatus.openChallenge)
    (hstep : ProtocolStep s0 act s1) :
    c ∈ s1.challenges := by
  have hne_beq : (c.status == AuditStatus.openChallenge) = false := beq_false_of_ne hterm
  cases hstep with
  | advanceBlock => exact hmem
  | submitWork => exact hmem
  | finalizeWork providerPk _ sessionStateRoot =>
    have hfix : closeOpenChallengeForSessionOne providerPk sessionStateRoot c = c := by
      unfold closeOpenChallengeForSessionOne
      simp [hne_beq]
    exact List.mem_map.mpr ⟨c, hmem, hfix⟩
  | openChallenge => exact List.mem_cons_of_mem _ hmem
  | answerChallengeValid _ cid =>
    have hfix : setChallengeStatusOne cid AuditStatus.passed c = c := by
      unfold setChallengeStatusOne
      simp [hne_beq]
    exact List.mem_map.mpr ⟨c, hmem, hfix⟩
  | answerChallengeInvalid _ cid =>
    have hfix : setChallengeStatusOne cid AuditStatus.slashedFraud100 c = c := by
      unfold setChallengeStatusOne
      simp [hne_beq]
    exact List.mem_map.mpr ⟨c, hmem, hfix⟩
  | timeoutChallenge _ cid =>
    have hfix : setChallengeStatusOne cid AuditStatus.slashedTimeout75 c = c := by
      unfold setChallengeStatusOne
      simp [hne_beq]
    exact List.mem_map.mpr ⟨c, hmem, hfix⟩

theorem protocolTrace_preserves_terminal_challenge
    {s0 sFinal : ProtocolState} {c : AuditChallenge}
    (hmem : c ∈ s0.challenges)
    (hterm : c.status ≠ AuditStatus.openChallenge)
    (htr : ProtocolTrace s0 sFinal) :
    c ∈ sFinal.challenges := by
  induction htr with
  | refl _ => exact hmem
  | step hstep _ ih => exact ih (protocolStep_preserves_terminal_challenge hmem hterm hstep)

/-- Theorem 14 (Slashing Semantics, Attack 15 Non-Rechallengeability, Self-Challenge Rejection,
    Terminal Slash Immutability, & Exact Supply Conservation):
      (1) Invalid proof slashes 100% of slashable bond (`slashFraction avail 1 1 = avail`),
          leaves `bondOf providerPk = 0`, zeroes `providerInferenceWeight`, and sets `slashedFraud100`;
      (2) Timeout slashes 75% of slashable bond (`slashFraction avail 3 4 = (3 * avail) / 4`),
          splits cleanly into `bounty + burned = slashed` with exact conservation
          `(avail - slashed) + bounty + burned = avail`, zeroes `providerInferenceWeight`,
          and sets `slashedTimeout75`;
      (3) Total ledger supply `totalBondSupply + totalLiquidSupply + totalBurned` is strictly
          conserved across EVERY `ProtocolStep` and EVERY multi-step `ProtocolTrace` (zero inflation!);
      (4) Self-challenge (`challengerPk = providerPk`) is strictly rejected;
      (5) Already-audited sessions (`ws.audited = true`) CANNOT be re-challenged (Attack 15!);
      (6) Already-resolved challenges (`c.status ≠ openChallenge`) CANNOT be answered or timed out again;
      (7) Terminal slash statuses (`slashedFraud100`, `slashedTimeout75`) are permanently immutable
          across EVERY `ProtocolStep` and EVERY `ProtocolTrace` (never overwritten by `finalizeWork` etc.)! -/
theorem slashing_semantics_and_supply_conservation :
    -- (1) Invalid proof: 100% slash, 0 remaining bond, 0 remaining work weight, status = slashedFraud100
    (∀ st p cid c st' window,
      protocolInvariant st →
      c ∈ st.challenges → c.challengeId = cid →
      ProtocolStep st (ProtocolAction.answerChallengeInvalid p cid) st' →
      st'.bondOf p = 0 ∧
      providerInferenceWeight st'.height window st'.kappa st'.minProposerBond (st'.bondOf p) p st'.sessions = 0 ∧
      { c with status := AuditStatus.slashedFraud100 } ∈ st'.challenges) ∧
    -- (2) Timeout: 75% slash = (3*avail)/4, 0 remaining work weight, status = slashedTimeout75
    (∀ st caller cid c st' window,
      protocolInvariant st →
      c ∈ st.challenges → c.challengeId = cid →
      ProtocolStep st (ProtocolAction.timeoutChallenge caller cid) st' →
      st'.bondOf c.providerPk = st.bondOf c.providerPk - (3 * st.bondOf c.providerPk) / 4 ∧
      providerInferenceWeight st'.height window st'.kappa st'.minProposerBond (st'.bondOf c.providerPk) c.providerPk st'.sessions = 0 ∧
      { c with status := AuditStatus.slashedTimeout75 } ∈ st'.challenges) ∧
    -- (3) Exact global supply conservation across all multi-step traces (zero inflation)
    (∀ s0 sFinal, ProtocolTrace s0 sFinal → totalConservedSupply sFinal = totalConservedSupply s0) ∧
    -- (4) Self-challenge rejected
    (∀ st p m r cid st', ¬ ProtocolStep st (ProtocolAction.openChallenge p p m r cid) st') ∧
    -- (5) Already-passed session cannot be re-challenged (Attack 15)
    (∀ st ws ch p m r cid st',
      protocolInvariant st →
      ws ∈ st.sessions → ws.providerPk = p → ws.sessionStateRoot = r → ws.audited = true →
      ¬ ProtocolStep st (ProtocolAction.openChallenge ch p m r cid) st') ∧
    -- (6) Already-resolved challenge cannot be answered or timed out again
    (∀ st c cid,
      protocolInvariant st →
      c ∈ st.challenges → c.challengeId = cid → c.status ≠ AuditStatus.openChallenge →
      (∀ p nul st', ¬ ProtocolStep st (ProtocolAction.answerChallengeValid p cid nul) st') ∧
      (∀ p st', ¬ ProtocolStep st (ProtocolAction.answerChallengeInvalid p cid) st') ∧
      (∀ caller st', ¬ ProtocolStep st (ProtocolAction.timeoutChallenge caller cid) st')) ∧
    -- (7) Terminal slash statuses are permanently immutable across all traces
    (∀ s0 sFinal c,
      c ∈ s0.challenges →
      (c.status = AuditStatus.slashedFraud100 ∨ c.status = AuditStatus.slashedTimeout75) →
      ProtocolTrace s0 sFinal →
      c ∈ sFinal.challenges) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro st p cid c st' window hinv hc hcid hstep
    cases hstep with
    | answerChallengeInvalid _ _ c' hMem hCid' hOpen _ _ _ _ =>
      dsimp only
      have hceq : c' = c := hinv.2.2.2.2.2.1 c' hMem c hc (hCid'.trans hcid.symm)
      rcases hceq with rfl
      have hbond0 : updateMap st.bondOf p (st.bondOf p - slashFraction (st.bondOf p) 1 1) p = 0 := by
        unfold updateMap
        rw [slashFraction_one_one]
        simp
      have hw0 : providerInferenceWeight st.height window st.kappa st.minProposerBond
          (updateMap st.bondOf p (st.bondOf p - slashFraction (st.bondOf p) 1 1) p)
          p (zeroProviderSessions p st.sessions) = 0 := by
        unfold providerInferenceWeight
        split
        · rfl
        · rw [zeroProviderSessions_zeroes_activeFlops]
          simp
      have hst : { c' with status := AuditStatus.slashedFraud100 } ∈
          setChallengeStatus cid AuditStatus.slashedFraud100 st.challenges := by
        unfold setChallengeStatus
        refine List.mem_map.mpr ⟨c', hMem, ?_⟩
        unfold setChallengeStatusOne
        simp [hCid', hOpen]
      exact ⟨hbond0, hw0, hst⟩
  · intro st caller cid c st' window hinv hc hcid hstep
    cases hstep with
    | timeoutChallenge _ _ c' hMem hCid' hOpen _ _ _ _ =>
      dsimp only
      have hceq : c' = c := hinv.2.2.2.2.2.1 c' hMem c hc (hCid'.trans hcid.symm)
      rcases hceq with rfl
      have hbond75 : updateMap st.bondOf c'.providerPk
          (st.bondOf c'.providerPk - slashFraction (st.bondOf c'.providerPk) 3 4) c'.providerPk =
          st.bondOf c'.providerPk - (3 * st.bondOf c'.providerPk) / 4 := by
        unfold updateMap
        rw [(slashFraction_three_four (st.bondOf c'.providerPk)).1]
        simp
      have hw0 : providerInferenceWeight st.height window st.kappa st.minProposerBond
          (updateMap st.bondOf c'.providerPk
            (st.bondOf c'.providerPk - slashFraction (st.bondOf c'.providerPk) 3 4) c'.providerPk)
          c'.providerPk (zeroProviderSessions c'.providerPk st.sessions) = 0 := by
        unfold providerInferenceWeight
        split
        · rfl
        · rw [zeroProviderSessions_zeroes_activeFlops]
          simp
      have hst : { c' with status := AuditStatus.slashedTimeout75 } ∈
          setChallengeStatus cid AuditStatus.slashedTimeout75 st.challenges := by
        unfold setChallengeStatus
        refine List.mem_map.mpr ⟨c', hMem, ?_⟩
        unfold setChallengeStatusOne
        simp [hCid', hOpen]
      exact ⟨hbond75, hw0, hst⟩
  · intro s0 sFinal htr
    exact protocolTrace_conserves_supply htr
  · intro st p m r cid st' hstep
    cases hstep with
    | openChallenge _ _ _ _ _ _ _ _ _ hNoSelf => exact hNoSelf rfl
  · intro st ws ch p m r cid st' hinv hws hp hr haud hstep
    cases hstep with
    | openChallenge _ _ _ _ _ ws' _ _ _ _ hMem hMatchProv _ hMatchRoot hNotAudited =>
      have heq : ws' = ws := hinv.2.2.2.1 ws' hMem ws hws (hMatchProv.trans hp.symm) (hMatchRoot.trans hr.symm)
      subst heq
      rw [haud] at hNotAudited
      cases hNotAudited
  · intro st c cid hinv hc hcid hnotopen
    refine ⟨?_, ?_, ?_⟩
    · intro p nul st' hstep
      cases hstep with
      | answerChallengeValid _ _ _ c' hMem hCid' hOpen =>
        have heq : c' = c := hinv.2.2.2.2.2.1 c' hMem c hc (hCid'.trans hcid.symm)
        subst heq
        exact hnotopen hOpen
    · intro p st' hstep
      cases hstep with
      | answerChallengeInvalid _ _ c' hMem hCid' hOpen =>
        have heq : c' = c := hinv.2.2.2.2.2.1 c' hMem c hc (hCid'.trans hcid.symm)
        subst heq
        exact hnotopen hOpen
    · intro caller st' hstep
      cases hstep with
      | timeoutChallenge _ _ c' hMem hCid' hOpen =>
        have heq : c' = c := hinv.2.2.2.2.2.1 c' hMem c hc (hCid'.trans hcid.symm)
        subst heq
        exact hnotopen hOpen
  · intro s0 sFinal c hmem hslash htr
    have hnotopen : c.status ≠ AuditStatus.openChallenge := by
      rcases hslash with h1 | h2
      · simp [h1]
      · simp [h2]
    exact protocolTrace_preserves_terminal_challenge hmem hnotopen htr

-- ============================================================================
-- 10. Theorem 15: Bond-Gated & Burn-Gated Work-Weight Caps
-- ============================================================================

/-- Theorem 15 (Bond-Gated & Burn-Gated Work-Weight Cap):
    Directly from `providerInferenceWeight` (matching `ledger_provider_inference_weight`)
    and `submitWork` (matching `GOV_OP_SUBMIT_INFERENCE_WORK`):
      (1) Unconditional Burn & Bond Caps:
            - `W ≤ kappa * fActive`
            - `W ≤ 4 * burnActive` (burn-derived weight cap; `burnActive = 0 → W = 0`)
            - `20 * W ≤ activeBond` (`W ≤ activeBond / 20`; `activeBond < minProposerBond → W = 0`)
      (2) Under Rule 2 Bond Solvency (`80 * kappa * fActive ≤ activeBond`, enforced on every
          accepted `submitWork`): `80 * W ≤ activeBond` (`W ≤ activeBond / 80`);
      (3) Every accepted `submitWork` enforces BOTH Rule 1 (`kappa * F_cum ≤ 4 * burn_cum`)
          AND Rule 2 (`80 * kappa * F_cum ≤ activeBond`) AND `minProposerBond ≤ activeBond`! -/
theorem bond_and_burn_gated_weight_caps
    (h window kappa minProposerBond activeBond providerPk : Nat)
    (sessions : List WorkSession) :
    let fActive := providerActiveFlops h window providerPk sessions
    let burnActive := providerActiveBurn h window providerPk sessions
    let W := providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions
    (W ≤ kappa * fActive ∧
     W ≤ 4 * burnActive ∧
     20 * W ≤ activeBond ∧
     W ≤ activeBond / 20 ∧
     (activeBond < minProposerBond → W = 0) ∧
     (burnActive = 0 → W = 0)) ∧
    (80 * kappa * fActive ≤ activeBond → 80 * W ≤ activeBond ∧ W ≤ activeBond / 80) ∧
    (∀ st m r gf burn inlineLen st',
      ProtocolStep st (ProtocolAction.submitWork providerPk m r gf burn inlineLen) st' →
      st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + gf) ≤
        4 * (submittedUnexpiredBurn st.height inferenceWorkWindow providerPk st.sessions + burn) ∧
      80 * st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + gf) ≤
        st.bondOf providerPk ∧
      st.minProposerBond ≤ st.bondOf providerPk) := by
  dsimp only
  let fActive := providerActiveFlops h window providerPk sessions
  let burnActive := providerActiveBurn h window providerPk sessions
  have hW_kf : providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
      kappa * fActive := by
    unfold providerInferenceWeight
    split
    · exact Nat.zero_le _
    · dsimp only
      split
      · exact Nat.zero_le _
      · exact Nat.min_le_left _ _
  have hW_burn : providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
      4 * burnActive := by
    unfold providerInferenceWeight
    split
    · exact Nat.zero_le _
    · dsimp only
      split
      · exact Nat.zero_le _
      · exact Nat.le_trans (Nat.min_le_right _ _) (Nat.min_le_left _ _)
  have hW_b20 : providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
      activeBond / 20 := by
    unfold providerInferenceWeight
    split
    · exact Nat.zero_le _
    · dsimp only
      split
      · exact Nat.zero_le _
      · exact Nat.le_trans (Nat.min_le_right _ _) (Nat.min_le_right _ _)
  have h20W : 20 * providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
      activeBond := by
    have hm := Nat.mul_le_mul_left 20 hW_b20
    have hdiv : 20 * (activeBond / 20) ≤ activeBond := Nat.mul_div_le activeBond 20
    exact Nat.le_trans hm hdiv
  have hmin0 : activeBond < minProposerBond →
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions = 0 := by
    intro hlt
    unfold providerInferenceWeight
    simp [hlt]
  have hburn0 : burnActive = 0 →
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions = 0 := by
    intro hb0
    unfold providerInferenceWeight
    split
    · rfl
    · simp [burnActive] at hb0
      simp [hb0]
  have hrule2 : 80 * kappa * fActive ≤ activeBond →
      80 * providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤ activeBond ∧
      providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤ activeBond / 80 := by
    intro hr2
    have h80w : 80 * providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
        activeBond := by
      calc 80 * providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions
          ≤ 80 * (kappa * fActive) := Nat.mul_le_mul_left 80 hW_kf
        _ = 80 * kappa * fActive := (Nat.mul_assoc 80 kappa fActive).symm
        _ ≤ activeBond := hr2
    have hdiv80 : providerInferenceWeight h window kappa minProposerBond activeBond providerPk sessions ≤
        activeBond / 80 := by
      exact (Nat.le_div_iff_mul_le (by decide : 0 < 80)).mpr (by rw [Nat.mul_comm]; exact h80w)
    exact ⟨h80w, hdiv80⟩
  have hsub : ∀ st m r gf burn inlineLen st',
      ProtocolStep st (ProtocolAction.submitWork providerPk m r gf burn inlineLen) st' →
      st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + gf) ≤
        4 * (submittedUnexpiredBurn st.height inferenceWorkWindow providerPk st.sessions + burn) ∧
      80 * st.kappa * (submittedUnexpiredFlops st.height inferenceWorkWindow providerPk st.sessions + gf) ≤
        st.bondOf providerPk ∧
      st.minProposerBond ≤ st.bondOf providerPk := by
    intro st m r gf burn inlineLen st' hstep
    cases hstep with
    | submitWork _ _ _ _ _ _ _ _ _ _ _ _ _ _ hRule1Cum hRule2Cum hMinBond =>
      exact ⟨hRule1Cum, hRule2Cum, hMinBond⟩
  exact ⟨⟨hW_kf, hW_burn, h20W, hW_b20, hmin0, hburn0⟩, hrule2, hsub⟩

end SpotZK.ProtocolSafety
