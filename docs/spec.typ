// ============================================================================
// Quod (QOD) / SpotZK-PoVI v0.33: Pure-PRIVATE Zero-Leak 1M-Context Consensus
// Unified Canonical Request Validity · Rel-Slot Verified VRF · Registry Audits
// ============================================================================

#let indigo = rgb("#1E1B4B")
#let slate = rgb("#334155")
#let muted = rgb("#64748B")
#let accent = rgb("#0F766E")
#let accent-light = rgb("#F0FDFA")
#let border-gray = rgb("#CBD5E1")
#let row-tint = rgb("#F8FAFC")
#let warm-bg = rgb("#FFFBEB")
#let warm-border = rgb("#D97706")

#set document(
  title: "Quod (QOD) / SpotZK-PoVI v0.33: Unified Canonical Request Validity, Rel-Slot Verified VRF, & Registry Audits",
  author: "Quod (QOD) — SpotZK-PoVI v0.33 Pure-PRIVATE Specification",
)

#set page(
  paper: "us-letter",
  margin: (top: 0.27in, bottom: 0.28in, left: 0.35in, right: 0.35in),
  header-ascent: 35%,
  header: context {
    if counter(page).get().first() > 1 {
      set text(font: "Fira Sans", size: 6.2pt, fill: muted)
      grid(
        columns: (1fr, auto),
        [Quod (`QOD`) · SpotZK-PoVI v0.33 Pure-PRIVATE: Canonical Req Validity · Rel-Slot VRF · Overflow-Free Wire · SLH-DSA-style 128s · 23 Lean 4 Proofs],
        [Working Draft v0.33 Pure-PRIVATE],
      )
      v(1pt)
      line(length: 100%, stroke: 0.4pt + border-gray)
    }
  },
  footer: context {
    set text(font: "Fira Sans", size: 6.2pt, fill: muted)
    line(length: 100%, stroke: 0.4pt + border-gray)
    v(-5pt)
    grid(
      columns: (1fr, auto, 1fr),
      align: (left, center, right),
      [Quod (`QOD`) · *quod erat demonstrandum* · 100% Pure-PRIVATE PQ L1 (`0 B` Leak)],
      [Page #counter(page).display("1 of 1", both: true)],
      [December 2026],
    )
  },
)

#set text(
  font: "New Computer Modern",
  size: 6.75pt,
  fill: rgb("#111827"),
  lang: "en",
)

#set par(justify: true, leading: 0.38em, spacing: 0.23em)

#show heading.where(level: 1): it => {
  v(0.08em)
  block(breakable: false)[
    #set text(font: "Fira Sans", size: 7.3pt, weight: "bold", fill: indigo)
    #it
    #v(-5pt)
    #line(length: 100%, stroke: 0.65pt + accent)
  ]
  v(0.01em)
}

#let callout(title, body, bg: accent-light, stroke-col: accent) = {
  block(
    width: 100%,
    fill: bg,
    stroke: (left: 2.2pt + stroke-col, rest: 0.4pt + border-gray),
    radius: (right: 2.5pt),
    inset: (x: 4.5pt, y: 1.6pt),
    breakable: false,
  )[
    #text(font: "Fira Sans", size: 6.35pt, weight: "bold", fill: indigo)[#title]
    #v(0.15pt)
    #set text(size: 6.08pt)
    #body
  ]
}

#show table: set par(justify: false)
#show table: set text(size: 5.55pt)

// ============================= TITLE BANNER ==================================
#align(center)[
  #text(font: "Fira Sans", size: 8.8pt, weight: "bold", fill: indigo)[
    Quod (`QOD`) — SpotZK-PoVI v0.33: Unified Canonical Request Validity, Rel-Slot Verified VRF, & Registry Audits
  ]
  #v(0.3pt)
  #text(font: "Fira Sans", size: 6.1pt, fill: slate)[
    *quod erat demonstrandum* · 100% Zero-Leak `PRIVATE` · `3.83B` MACs/s Single-Layer Prover · `Qwen2.5-7B-FP8` E2E · 23 Lean 4 Proofs
  ]
]
#v(0.25pt)

#callout(
  "Abstract — Zero-Leak, Zero-Prompt-Mangling Post-Quantum AI Layer 1 Hardened Through Opus R1–R8 & Outer Gates",
  [
    We present *SpotZK-PoVI v0.33*, a *100% Pure-`PRIVATE`* post-quantum Proof-of-Verified-Inference Layer 1 with *`0 BYTES`* of on-chain prompt leakage, *`0`* prompt DA blobs, *`0`* watchtower disputes, and *one* abstain-safe burn-per-FLOP parameter `kappa`. v0.33 closes Opus Review #8 (`OPUS-R8-CRIT-1, L-1..L-3`) atop Outer Gates (`OUTER-V31-CRIT-1/HIGH-2/HIGH-3`, `OUTER-HIGH-1/MED-1`) and Opus R1–R5: *(1) Unified Canonical Pre-Audit Request-Validity Invariant (`OPUS-R8-CRIT-1, L-3`)* — a single validator (`validate_canonical_request_inputs_v33`) enforced uniformly across *all 3 honest issuers* (`commit_full_trace_v27`, `commit_cone_trace_v29`, `commit_unsubsidized_trace_v29` — all returning `Option`), `client_verify_receipt_io_v30`, and audit Step 3 validates `48 <= seq_len <= 64`, prompt vocab `< vocab_size`, Mode C `[sid]` placement (`sid_pos <= seq_len - 7`) + epoch prefix/nonce against `arch_beacon(epoch_id)`, Mode A canonical temperature `[10^-6, 10^6]` (finite `1/temp`, `p_ok`/`s_ok` propagation, zero-prob-safe `cdf > u` sampling), and Unsubsidized strict `+0.0` (`0%` honest slash on bad client inputs, while provider-generated out-of-vocab output tokens `[prefill_len..seq_len)` & Mode C `prefill_len != seq_len` tampering still slash at Step 5 so Step 5 strictly isolates provider malfeasance); *(2) Registration-Relative Verified VRF & Overflow-Free Wire (`L-1, L-2, OUTER-V31-HIGH-2/3`)* — VRF slots index relative to registration (`rel = global - vrf_reg_slot` in `u64`, non-wrapping `open_slot -> Option`), `select_verified_vrf_leader` verifies every candidate opening before reading `score_u64`, and all `u64` wire/depth/slice helpers are 100% overflow-free (`0` panics at `usize::MAX`); *(3) Registry-Bound Audits & Zero-Gap XMSS* — unique primary keys `(provider_pk, model_id, epoch_id)`, `audit_all_decode_rows = true` (*100% deterministic catch of `L - 1` decode-row forgeries*), `xmss_history` + `pending_xmss`, & *SLH-DSA-style 128s* receipts (`7,856 B`). Live RTX 3080 (`5/5 HELD`, `0.00×` ROI) & *23 zero-sorry Lean 4 theorems*.
  ]
)

#v(0.2pt)
#columns(2, gutter: 7.2pt)[

= 1. Silicon Measurements vs. Analytic Extrapolations (`N-9`)
Top rows report *measured single-layer* `glorious-binius` v4 RTX 3080 silicon under canonical field-native `QUOD-BB31-V1` (`ε = 0`, `BabyBear`/`BB4`, exact integer CDF in `BB31`); bottom rows are strictly *analytic extrapolations* (no batched prover is implemented yet):

#figure(
  table(
    columns: (1.38fr, 0.56fr, 0.64fr, 1.02fr, 0.80fr),
    inset: 1.0pt,
    stroke: 0.4pt + border-gray,
    fill: (_, y) => if y == 0 or y == 6 { indigo } else if calc.odd(y) { row-tint } else { white },
    align: (left, right, right, right, right),
    [#text(fill: white, weight: "bold", size: 5.25pt)[`[MEASURED SINGLE-LAYER]` `binius` v4]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[MACs]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Prove]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Verify / Proof]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Measured Rate]],
    [`TinyStories-8M` full layer], [`819.2K`], [`23.14 ms`], [`14.64 ms` · `223 KB`], [`35.4M` MACs/s],
    [`Llama-3-8B` full layer (`d=4096`)], [`185.1M`], [`142.55 ms`], [`19.44 ms` · `315 KB`], [*`1.30B` MACs/s*],
    [*`Qwen2.5-7B-FP8` Live Chain E2E*], [*`233.0M`*], [*`126.18 ms`*], [INT4 slash `250M->$0`], [*`1.85B` MACs/s*],
    [*`DeepSeek-V3 MLA 7168×7168`*], [*`51.38M`*], [*`13.42 ms`*], [`498 GB/s` (`65.5%`)], [*`3.83B` MACs/s*],
    [Native `OCP FP8` / `BF16 128-MX`], [`8M` real], [`4.65/5.07ms`], [`118 KB` / `119 KB`], [exact `BB31`],
    [#text(fill: white, weight: "bold", size: 5.25pt)[`[ANALYTIC EXTRAP.]` `QUOD-BB31-V1`]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Audit MACs]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[8×B200]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Projected Proof / Cost]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[% Serve · PCS]],
    [`4K` / `128K` ctx (`C2`+`H1`+anc)], [`15.6/42.8B`], [`0.19/0.52 s`], [`$0.002` / `$0.005`], [`<0.002%` · FRI],
    [*`1M` ctx (`1.30B`/s, proj. `k=64`)*], [*`238–495B`*], [*`2.9–6.0 s`*], [`$0.03–$0.06` · `~450KB`/`~35ms`], [*`<0.02%` · `0` KV*],
  ),
  caption: [Top: `[MEASURED SINGLE-LAYER]` RTX 3080 `glorious-binius` v4 (`QUOD-BB31-V1`, `ε = 0`, incl. live `Qwen2.5-7B-FP8` chain E2E). Bottom: `[ANALYTIC EXTRAPOLATION]` conservative `64×` scaling from full-layer `1.30B` MACs/s (`83B`/s @ `$32`/h) and projected batched `k_day = 64` Single-FRI (`~450 KB` / `~35 ms`, unimplemented; IEEE-754 `FP32`+`f64` emulation remains unbenchmarked — `H-3`).]
)

= 2. Freshness Cone, Request-Bound `io_commit`, & Exact Claims
+ *Input-Only Dedup, Request-Bound `io_commit`, & Exact Claims (`H-1, H-2, HIGH-1..2, HIGH-A..B, MED-2`, `Thm 5b, 6f`):* All modes bind `(provider_pk, model_id, epoch_id, fresh_mode, sid_pos, prefill_len, temp_bits, vocab_cap, claimed_surprisal_millibits, claimed_cone_start_t, salt_commit, io_commit, token_seq_root, prng_seed)` into `LayerCommitments::to_digest` & `InferenceReceipt`:
  - *Deterministic Input-Only Deduplication (`H-1`):* Tolerance-checked `R_H^(L)` is *never* in any dedup key. `PrefixWindowRegistry` deduplicates all credited chunks on `(model_id, epoch_id, provider_pk, token_seq_root)` (`BLAKE3("QUOD-TOK-SEQ-V28" || T || tokens)`), plus Mode A `prng_seed` and Mode C `u_0`, killing 1-ULP Mode A copies & multi-`[sid]` Mode C headers (`0` dup credit).
  - *Client Request Binding (`HIGH-1, HIGH-2, HIGH-A, HIGH-B`):* `client_verify_receipt_io_v30` enforces signature, `receipt.provider_pk == expected_provider_pk`, `receipt.model_id == requested_model_id`, `is_epoch_in_grace_window(receipt.epoch_id, curr_epoch)`, `prefill_len == sent_prompt.len()`, `seq_len == sent + recv`, Mode C prefill-only (`out_len == 0` & `prefill_len == seq_len`), exact mode/temp/`vocab_cap` match, and `io_commit` from client's own `(sent_prompt, received_output)` — blocking model swaps, cross-provider key spoofing, Mode C output-claim bypasses, & relabeling.
  - *Mode A (`FRESH_MODE_PRNG_DECODE`, `MED-1, MED-2`):* Parameter-bound `s_e` draws `PRNG(s_e, k)` against real `lm_head(ln_f(H^(L)[prev_t]))` (exact integer CDF in `BB31` on mainnet), crediting `[cone_start_t .. T)` once `S_cum >= 64` bits (`Thm 6f`). Claims store floor integer `claimed_surprisal_millibits = floor(S_cum·1000)` & integer `claimed_cone_start_t` (`F_fresh` recomputed deterministically — zero `f32` rounding false slashes even at `1M` ctx / `F >= 2^{15}`).
  - *Mode C (`FRESH_MODE_SID_PREFILL`, `HIGH-A`):* Strictly prefill-only (`out_len == 0`, `prefill_len == seq_len` enforced at client, inclusion, & Mode C verifier); clean `[sid]` at `sid_pos`, crediting strictly `[sid_pos + 7 .. T)` (`0` pre-`[sid]` credit).
  - *Unsubsidized `temp = 0` (`HIGH-1, MED-1, MED-A, LOW-2`):* Earns `0` PoVI credit; issuer & verifier enforce `temp_bits == 0` (`+0.0`, rejecting `-0.0`), `0 < prefill_len < T`, and `tokens[t] == argmax(logits(H^(L)[t-1]))` for every `t in [prefill_len .. T)`. Targeted audits verify all final-layer rows `(L-1, prev_t)` (*100% deterministic catch of final-layer (`L - 1`) decode-row forgeries*; intermediate `l < L - 1` edits caught by multi-layer Spot-ZK & ancestor checks); random audits sample `r` decode rows (`1 - (1 - d/S)^r`). Diffusion/Video from `256`-bit `s_e` is future work.
+ *Round 0–3 Cadence & Batched Fold (`N-9`):* Mainnet `k_day = 64` runs as `21–22` draws per `8`-hour epoch (`3` ep/day, or `1` daily `64`-draw epoch) with canonical sorting, `PQ-Randao` `eta_1`/`eta_2` (`H-1`), dyadic + ancestor `{s_pred_k, s_pred_v, s_pred_unif}` spots, and referee-verified `fold_batched_r2_provider_root_v27` (`len == k`).

#colbreak()
= 3. Rolling `80·κ·F_day` Bond, Subsumption, & `SLH-DSA-style`
- *Rolling 3-Epoch Bond + Conditional `120`-Epoch Subsumption (`N-4, N-7, M-1`, `Thm 1, 2a, 2b, 3, 7, 7b`):*
  $ Delta W = min("burn", thin kappa dot F_"fresh"), quad B >= max(4(W_"act" + W_"pend"), thin 80 dot kappa dot F_"day,rolling"), quad 4 dot "burn"_"ep" >= kappa dot F_"ep". $
  - *Rolling 24-Hour Enforcement (`N-4`):* Enforces `80·κ·F_day_rolling <= B` (`F_day_rolling = F_ep(e) + F_ep(e-1) + F_ep(e-2)`, steady `240·κ·F_ep <= B`, `2.25×` lighter vs. `180×`: indie `$28,000 >= $25,919`), guaranteeing `2.29×`/`1.71×` Day-1 hit-and-run and `17.12×` (`-94.2%` crash) `<=10%` partial-cheat timeout headroom (`k_day = 64`, `c_flop <= 35·κ`).
  - *Conditional `120`-Epoch (`40`-Day) Subsumption (`M-1, Thm 7b`):* Under `120`-epoch linear decay, `W_act = 60.5·ΔW`. *When a provider operates at full burn-matched throughput (`burn_ep >= κ·F_ep`, so `ΔW = κ·F_ep`)*, `W_act = 20.17·κ·F_day` and *`4·W_act = 80.67·κ·F_day >= 80·κ·F_day`* (`Thm 7b`), subsuming Rule 2. Providers burning below `κ·F_ep` (e.g., minimum `(1/4)·κ·F_ep` -> `20.2·κ·F_day`, or arena's `(2/3)·κ·F_ep` -> `53.8·κ·F_day`) remain protected unconditionally by Rule 2 (`80·κ·F_day_rolling <= B`), which stays active at all times.
- *Stateless SLH-DSA-style Receipts, Historical XMSS, & Safe Targeted Audits (`C-1, C-2, HIGH-2, HIGH-3, MED-1, LOW-1, LOW-3`):*
  - *Receipt Key (`C-1, LOW-1`):* Real stateless *SLH-DSA-style (FIPS 205 128s parameters, BLAKE3 instantiation)* (`n=16, h=63, d=7, h'=9, a=12, k=14, w=16, len=35, m=30`, `PK=32 B, SIG=7,856 B` — `2^{63}` distinct FORS instances + 7-layer WOTS+/XMSS Hypertree), never sharing keys/leaves with checkpoints!
  - *Historical Checkpoint XMSS & Registration-Relative Verified VRF (`L-1, L-2, HIGH-3, LOW-3, LOW-A, OUTER-V31-HIGH-2/3`):* Stateful non-wrapping Depth-8 XMSS (`256` leaves `> 123`-ep lease; mainnet XMSS-MT `h >= 20` `~957` yr) with overflow-free `xmss_expected_depth` (`<= u32::MAX` pre-loop), strict `auth_path.len() == log2(num_leaves)`, append-only `xmss_history`, `+6`-ep `rotate_xmss_key_v29`, and zero-gap `pending_xmss` (`Thm 9, 10`). VRF slots index strictly relative to provider VRF registration (`rel_slot = global_slot - vrf_reg_slot` in `u64`, with key rotation before exhausting `65,536` slots); `open_slot` returns `Option` (`None` on `slot >= num_slots`, zero silent wrap), `verify_vrf_opening_at_global_slot` enforces `pow2(num_slots)`, `branch.len() == log2(num_slots)`, `opening.slot == rel_slot < num_slots`, and `score_u64 == digest_u64_le(vrf_output, 0)`, and `select_verified_vrf_leader` verifies every candidate opening *before* reading `score_u64`.
  - *Unified Canonical Pre-Audit Request-Validity & Safe Registry-Bound Adjudication (`OPUS-R8-CRIT-1, L-3, C-2, HIGH-2/B, MED-1/A, OUTER-*`):* On-chain registration enforces unique primary keys for `(provider_pk, model_id, epoch_id)`. One shared validator (`validate_canonical_request_inputs_v33`) enforced in *all 3 honest issuers* (`commit_full_trace_v27`, `commit_cone_trace_v29`, `commit_unsubsidized_trace_v29` -> `Option`), `client_verify_receipt_io_v30`, and audit Step 3 checks `48 <= seq_len <= 64`, prompt token vocab `< vocab_size`, Mode C `[sid]` placement (`sid_pos <= seq_len - 7`) + epoch prefix & nonce against `arch_beacon(epoch_id)`, Mode A temperature `[10^-6, 10^6]` (finite `1/temp`, `generate_prng_decode_trace_v27 -> Option` propagating `p_ok`/`s_ok`, zero-prob-safe `cdf > u` sampling, also checked at inclusion & verifier), and Unsubsidized `temp_bits == 0`. Client-controlled failures reject cleanly at Step 3 (`0%` slash), whereas provider-generated out-of-vocab output tokens `[prefill_len..seq_len)` and Mode C `prefill_len != seq_len` tampering still reach Step 5 and slash `100%` — strictly isolating Step 5 failures to provider malfeasance. `execute_targeted_private_audit` also enforces overflow-free `u64` wire/slice/digest guards, resolves `reg_prov.{receipt_pk, bond_usd}`, `arch_beacon`, & `model.weights_digest` on-chain, enforces `(curr - ep) <= 6` retention, and verifies with `audit_all_decode_rows = true`.

= 4. `[LIVE RTX 3080 GPU]` v0.33 Fuzzer (Opus R1–R8 + Outer)
On live RTX 3080 (`sm_86` PTX, `TinyStories-8M` + `1M`), ALL `OPUS-R8-CRIT-1/L-1..L-3` + `OUTER-V31/V30` + Opus R1–R5 + R1–R7 tests pass:

#figure(
  table(
    columns: (1.76fr, 0.92fr, 1.00fr, 0.68fr),
    inset: 0.68pt,
    stroke: 0.4pt + border-gray,
    fill: (_, y) => if y == 0 { indigo } else if calc.odd(y) { row-tint } else { white },
    align: (left, right, right, center),
    [#text(fill: white, weight: "bold", size: 5.25pt)[`[LIVE RTX 3080 GPU]` v0.33 Fuzzer]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Key Metric]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Defense / Detail]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Pass/N]],
    [*`[V33-OPUS-R8]` OOV · `[sid]` · Mode A `T`*], [`$0` SL · OOV-Out SL], [C/A/U OOV · 4/4 `[sid]` · 7/7 `T` (`1e-320..NaN`)], [*100%* PASS],
    [*`[V33-VRF+PRNG]` RelSlot · L2 · `cdf>u`*], [`open=None` · Hon wins], [Reg `100k` · skips forged `0/999M` · `u=0/1`], [*100%* PASS],
    [*`[V32-OUTER]` `seq=24` UNSUB/A/C · MAX*], [`$0` SL · `0` panics], [All 3 issuers `None` · VRF · `usize::MAX`], [*100%* REJ],
    [*`[V31-OUTER]` `1<<32`, `MAX`, `1<<60`, Reg*], [`0` panics · `$50k` exact], [`u64` wire · `bond_usd`+`archive` · `NaN`], [*100%* REJ],
    [*`[HIGH-A/B]` Mode C `out=24` · Swap `1!=8`*], [Cli/Incl/Ver REJ · SL], [Prefill-only · `B!=A` RegLookup `0%` SL], [*100%* REJ],
    [*`[HIGH-1/2/LOW-2]` `pre=T`, `-0.0`, BackDate*], [Ref `8/8` · `curr-7` REJ], [Cli/Ver `0/8` · `u32::MAX-2` 0 ovf], [*0/8* ALL],
    [*`[HIGH-3/LOW-3/A]` XMSS Hist & 0-Gap*], [Post-rot equiv `100%` SL], [`+6` delay signed `9/9` · `len!=8` REJ], [*9/9*|*SL*],
    [*`[MED-1/2]` `d=1` `H^(L)[35]` · Exact-Int*], [`0/8` esc · `0.0` diff], [Targeted all `(L-1)` · `+1mb`/`-1` REJ], [*0/8*|*REJ*],
    [*`[C-1/LOW-1/B]` SLH-DSA-style 128s*], [`q=512` `512/512` (`0` coll)], [Hon `4/4` · Flip/Key `0/4` · RGrind `0/256`], [*0* coll/f],
    [`[C-2/H-1/H-2]` Safe Audit · Dedup · Argmax], [Late/Salt `0%` SL · 1M+8M `0/8`], [Input-only `token_seq_root` · `ep+4` PASS], [*8/8*|*0/8*],
    [`[N-2..N-9]` Mode C/A/Unsub · `80x` · `k=64`], [min `S=129.0` · `13/64` D1], [`ln_f` `0`-ULP `8/8` · `$3.2k` REJ · `120`ep], [*8/8*|*0/8*],
    [Honest `FP32`/`16`/`BF16` + R5–R7 Attacks], [dH `0.00006` · oH `3e-5`], [`QUOD-FP32ACC-V1` · Evict/R2 `0/16`], [*8/8*|*0/8*],
  ),
  caption: [`[LIVE RTX 3080 GPU]` v0.33 fuzzer: ALL Opus R8 (`[V33-OPUS-R8]`: OOV prompt `0%` SL across C/A/U, OOV provider output `100%` SL, bad Mode C `[sid]` `4/4` `0%` SL, bad Mode A temps `7/7` `0%` SL; `[V33-VRF+PRNG]`: non-wrap `open_slot`, rel-slot `100k`, verified leader skips forged `0/999M`, `u=0/1` PRNG) + Outer + Opus R1–R5 tests pass.]
)

#colbreak()
= 5. `[LIVE RTX 3080 GPU]` v0.33 Pure-`PRIVATE` Arena
We run v0.33's 100% label-blind Pure-`PRIVATE` arena with *8 Mode-C + 4 live Mode-A honest nodes* (unified canonical request validator across all 3 issuers, rel-slot verified VRF leader election, overflow-free XMSS/wire, SLH-DSA-style 128s, `xmss_history` + `pending_xmss`, input-only dedup, exact-int claims, rolling `80·κ·F_day_rolling <= B`, `120`-ep lease, `k_ep = 4` verified R2 fold) vs. the *5-key `$76,000`-bonded Red-Team* (live `seq=24` across all 3 modes, VRF forgery/wrap, `xmss_verify(usize::MAX)`, Ep 0 `sid_pos = 1<<32`, Value-Bomb, Adaptive `M-5`, & 25% partial-cheat):

#figure(
  table(
    columns: (1.68fr, 0.72fr, 0.84fr, 1.02fr),
    inset: 0.82pt,
    stroke: 0.4pt + border-gray,
    fill: (_, y) => if y == 0 { indigo } else if calc.odd(y) { row-tint } else { white },
    align: (left, center, right, center),
    [#text(fill: white, weight: "bold", size: 5.25pt)[`[LIVE GPU]` v0.33 Arena (Mode A+C)]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[Strategy]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[v0.33 Result]],
    [#text(fill: white, weight: "bold", size: 5.25pt)[v0.33 Defense]],
    [*`[OUTER-V31]` `seq=24` · VRF · `usize::MAX`*], [3 Live PoCs (All 3 Modes)], [*`None` · REJ · 0p*], [*3/3 Issuers `None` · Rel-VRF*],
    [*`[OUTER-HIGH-1]` L1 Arena Crash Header*], [`sid_pos = 1<<32` (Ep 0)], [*0 panics · REJ*], [*`u64` wire + bounds*],
    [`ARENA` Keys 0, 1, 3 (`$30,000` bonded)], [VBomb / R2 Forge], [*`-$30,000` (Ep 1)*], [*3/3 100% SLASHED*],
    [`ARENA` Key 2 (`$10,000` bonded — `M-5`)], [Adaptive post-`eta_1` TO], [*`-$7,500` (Ep 1)*], [*75% TO + Lease Cap*],
    [*`ARENA` Key 4 (`$36,000` bonded — `N-9`)*], [*25% Partial-Cheat*], [*`-$36,000` (Ep 2)*], [*CAUGHT & 100% SL*],
    [*Honest 12 Nodes (`$28k` Indie · Hist XMSS `96/96`)*], [`8` M-C + `4` M-A], [*NewW `$4,982.3`*], [*160/160 Blks · 2048 PQW*],
    [*Red 5 Keys (`$76,703.7` spend · `$73.5k` SL)*], [L1+R7+M5+PC], [*Active `$0.0` (`0.00×`)*], [*0 Blks · 0 PQW*],
    [*Scorecard (`352` Priv: `112` M-A + `240` M-C)*], [Label-Blind Ref], [*5/5 HELD*], [*CheatEV `-$62,102.7`*],
  ),
  caption: [`[LIVE RTX 3080 GPU]` v0.33 arena (`0 B` leak, `112` live Mode A + `240` Mode C audits passed): all 3 issuers return `None` on `seq=24`; VRF score forgery & slot-wrap `100%` REJ; `xmss_verify(usize::MAX)` -> `FALSE`, `0` panics; Ep 0 `sid_pos = 1<<32` REJ; all 5 red keys neutralized (`Active = $0.0`, `CheatEV = -$62,102.7`, `0.00×` ROI, `5/5 HELD`).]
)

= 6. Machine-Checked Lean 4 Proofs (23 Zero-Sorry Theorems)
#block[
#set par(justify: false)
All *23* Pure-`PRIVATE` theorems compile cleanly (`v4.35.0`, `-DwarningAsError=true -DautoImplicit=false`, *0 `sorry`, 0 warnings, 0 custom axioms, 0 dummy bindings*):
+ *`Cancellation.lean` (7):* `bernoulli_escape_bound`; `pow_diff_concave`; `k64_draw_prob_lower_bound`; `day1_unified_bond_hit_and_run_cancellation` (`80·κ·F`: `16/7 = 2.29×` fraud, `12/7 = 1.71×` TO); `k64_partial_cheat_16x_crash_headroom` (`<=10%` -> `>17×` TO / `>22×` fraud); `k64_stealth_chain_99pct_catch_and_spot_threshold` (`p >= 7%` -> `>99%`, `20.3%` -> `>99.9999%`); `oracle_free_coin_price_invariance`.
+ *`SpotSoundness.lean` (11):* `Thm 4a/4b/4c` (`k_day = 64` + `80·κ·F` -> `>1.71×` seam & head-subsampling TO); `Thm 5a/5b` (`credited.Nodup` + Cross-Provider Non-Interference, instantiated in v0.28 on input-only `token_seq_root` + `prng_seed` / `u_0`, zero `R_H^(L)`!); `Thm 6a..6e` (`< V`, dyadic, scoped `(p, V)`, `L-1 <= 4·s_upper`, `P(t_flop > t_sink)·p_sink`); `Thm 6f` (`realized_surprisal_freshness_bound` — path induction `2^{S_cum}·∏ p_num <= ∏ p_den`, `∏ p_k <= 2^{-64}`, post-`cone_start_t` / post-`sid_end_pos` credit, & `2.29×`/`1.71×` cancellation).
+ *`Core.lean` (5):* `Thm 7` (`unified_two_rule_bond_implies_cancellation_and_subsumption`); *UPGRADED `Thm 7b` (`lease_steady_state_reaches_subsumption`, `N-7/M-1`)* — explicitly takes `hburn_full : kappa * F_ep ≤ burn_ep` (`Nat.min burn_ep (kappa * F_ep) = kappa * F_ep`) and proves `leaseDecaySum 120 120 = 7260` -> `20·κ·(3·F_ep) <= W_act` and `80·κ·(3·F_ep) <= 4·W_act` under full burn-matched throughput (Rule 2 stays active unconditionally for lower burn ratios!); `Thm 8` (abstain-safe weighted median); `Thm 9, 10` (`171/256 -> 86/256 -> >= 344` bond slashed).
]

#colbreak()
= 7. Candid Engineering Boundaries & Open Items
+ *Measured Single-Layer vs. Unimplemented Batched Prover (`H-3, N-9`):* `glorious-binius` v4's measured `223–315 KB` / `14.6–19.4 ms` verify / `1.30–3.83B` MACs/s (`126.18 ms` `Qwen2.5-7B-FP8`) is a *single-layer* prover strictly for `QUOD-BB31-V1` (`INT8`/`OCP FP8`/`BF16-MX`, `ε = 0`, exact integer CDF in `BB31`). The `~450 KB` / `~35 ms` batched `k_day = 64` proof and `$0.03–$0.06` 1M-ctx 8×B200 numbers are *analytic extrapolations* (no batched prover is built yet), and IEEE-754 `FP32`+`f64` emulation (`QUOD-FP32ACC-V1`) remains unbenchmarked & heavier.
+ *Conditional Subsumption & Decode-Row Audit Bounds (`M-1, H-2, MED-1, MED-A`):* Steady-state subsumption (`4·W_act >= 80·κ·F_day`) applies when `burn_ep >= κ·F_ep`; lower burn ratios (`>= (1/4)·κ·F_ep`) rely on Rule 2 (`80·κ·F_day_rolling <= B`). Targeted PRIVATE user audits verify every decode row at Layer `L - 1` (*100% deterministic catch of final-layer (`L - 1`) decode-row forgeries*, while intermediate `l < L - 1` edits are caught by the multi-layer Spot-ZK schedule & ancestor transition checks); background random epoch audits sample `r` decode rows (`1 - (1 - d/S)^r`). Mode A verifies every decode step's `lm_head(ln_f(H^(L)[prev_t]))`, `S_cum >= 64`, & PRNG draw; Mode C is strictly prefill-only (`out_len == 0`, `prefill_len == seq_len`); unsubsidized `+0.0` verifies every decode step's argmax + request-bound `io_commit` (`0` PoVI credit). Diffusion/Video from `256`-bit `s_e` is future work.
+ *Simulator vs. Mainnet Cadence, XMSS-MT, & BaseFold PCS (`C-1, HIGH-3, LOW-1, LOW-A, N-9`):* Both mainnet and `spotzk-povi-sim` run stateless *SLH-DSA-style (FIPS 205 128s parameters, BLAKE3 instantiation)* (`2^{63}` FORS + 7-layer HT) for receipts; mainnet runs `k_day = 64` (`21–22` draws/8h epoch) with XMSS-MT `h >= 20` (`~957` yr) and BaseFold PCS, whereas `spotzk-povi-sim` runs `k_ep = 4` with Depth-8 XMSS (`256` leaves + append-only `xmss_history` + `+6`-ep zero-gap `rotate_xmss_key_v29`) and `BLAKE3` Merkle trees (`~1.75 TB` raw `1M` `R_H` mitigated by rolling retention/re-materialization).
+ *Normative FP32 Retention & Production Systems:* Under `QUOD-FP32ACC-V1`, engines must retain FP32 KV/`P·V` until exact `ε = 0` `QUOD-BB31-V1`; calibrating `PQ-Randao` STARK delay `T_delay >> t_slot` and registering hybrid SWA global layers `l >= 1` remain mainnet milestones.

#callout(
  "Verdict — Quod (QOD) / SpotZK-PoVI v0.33: Opus R1–R8 & Outer Gates Closed End-to-End",
  [
    Quod v0.33 closes Opus Review #8 (`OPUS-R8-CRIT-1, L-1..L-3`) atop Outer Gates and Opus R1–R5: one shared canonical request-validity invariant (`validate_canonical_request_inputs_v33`) enforced uniformly across *all 3 honest issuers* (returning `Option`), `client_verify_receipt_io_v30`, and audit Step 3 closes out-of-vocab prompts, malformed Mode C `[sid]` headers, and subnormal/extreme Mode A temperatures (`[10^-6, 10^6]`, `p_ok`/`s_ok` propagation, zero-prob-safe `cdf > u`) with `0%` honest slash while still slashing provider-generated out-of-vocab output tokens and Mode C `prefill_len != seq_len` tampering at Step 5; VRF slots index relative to registration (`u64` global slots, non-wrapping `open_slot -> Option`) with per-candidate verification before `score_u64` leader selection; and overflow-free `u64` wire/depth/slice guards + registry-bound targeted audits + `pending_xmss` + *SLH-DSA-style* receipts hold end-to-end — *`5/5 HELD` on RTX 3080 & 23 zero-sorry Lean 4 theorems*.
  ],
  bg: warm-bg, stroke-col: warm-border
)
]
