// ============================================================================
// Quod (QOD) — Whitepaper
// A Post-Quantum, Verifiable-Inference Layer-1 Network
// ============================================================================

#let ink = rgb("#111318")
#let charcoal = rgb("#2A2F3A")
#let slate = rgb("#4A505C")
#let stone = rgb("#F6F4EF")
#let stone-deep = rgb("#ECE8DF")
#let bronze = rgb("#8C5E28")
#let bronze-tint = rgb("#FBF6EE")
#let hairline = rgb("#D6D1C7")

// Halmos Q.E.D. nested-square emblem
#let halmos-mark(size: 16pt) = box(baseline: 15%)[
  #rect(
    width: size,
    height: size,
    stroke: 1.1pt + ink,
    inset: size * 0.22,
  )[
    #rect(width: 100%, height: 100%, fill: ink)
  ]
]

#let qed-colophon = align(center)[
  #v(8pt)
  #halmos-mark(size: 10pt)
]

// Native Typst vector arrows (zero external packages)
#let arrow-right(len: 22pt, col: bronze, stroke-w: 0.9pt) = box(baseline: 18%)[
  #grid(
    columns: (auto, auto),
    align: horizon,
    line(length: len, stroke: stroke-w + col),
    polygon(fill: col, (0pt, 0pt), (4.8pt, 2.5pt), (0pt, 5pt)),
  )
]

#let arrow-left(len: 22pt, col: bronze, stroke-w: 0.9pt) = box(baseline: 18%)[
  #grid(
    columns: (auto, auto),
    align: horizon,
    polygon(fill: col, (4.8pt, 0pt), (0pt, 2.5pt), (4.8pt, 5pt)),
    line(length: len, stroke: stroke-w + col),
  )
]

#let arrow-both(len: 22pt, col: bronze, stroke-w: 0.9pt) = box(baseline: 18%)[
  #grid(
    columns: (auto, auto, auto),
    align: horizon,
    polygon(fill: col, (4.8pt, 0pt), (0pt, 2.5pt), (4.8pt, 5pt)),
    line(length: len, stroke: stroke-w + col),
    polygon(fill: col, (0pt, 0pt), (4.8pt, 2.5pt), (0pt, 5pt)),
  )
]

#let arrow-down(len: 13pt, col: bronze, stroke-w: 0.9pt) = align(center)[
  #stack(
    dir: ttb,
    align(center, line(length: len, angle: 90deg, stroke: stroke-w + col)),
    align(center, polygon(fill: col, (0pt, 0pt), (5pt, 0pt), (2.5pt, 4.8pt))),
  )
]

#set document(
  title: "Quod: A Post-Quantum, Verifiable-Inference Layer-1 Network",
  author: "Quod Protocol",
)

#set page(
  paper: "us-letter",
  margin: (top: 0.95in, bottom: 0.95in, left: 0.98in, right: 0.98in),
  header-ascent: 34%,
  header: context {
    if counter(page).get().first() > 1 {
      set text(font: "Fira Sans", size: 7.4pt, fill: slate, tracking: 0.45pt)
      grid(
        columns: (1fr, auto),
        [QUOD (QOD)],
        [A POST-QUANTUM, VERIFIABLE-INFERENCE LAYER-1 NETWORK],
      )
      v(3pt)
      line(length: 100%, stroke: 0.4pt + hairline)
    }
  },
  footer-descent: 34%,
  footer: context {
    if counter(page).get().first() > 1 {
      set text(font: "Fira Sans", size: 7.6pt, fill: slate)
      line(length: 100%, stroke: 0.4pt + hairline)
      v(-4pt)
      grid(
        columns: (1fr, auto, 1fr),
        align: (left, center, right),
        [#text(font: "New Computer Modern", style: "italic", size: 8pt)[quod erat demonstrandum]],
        [#counter(page).display("1")],
        [],
      )
    }
  },
)

#set text(
  font: "New Computer Modern",
  size: 10.0pt,
  fill: ink,
  lang: "en",
)

#set par(
  justify: true,
  leading: 0.64em,
  spacing: 0.82em,
)

#show heading: set block(sticky: true)

#show heading.where(level: 1): it => {
  v(1.15em)
  block(breakable: false, sticky: true)[
    #set text(font: "Fira Sans", size: 11.6pt, weight: "bold", fill: ink, tracking: -0.1pt)
    #it
    #v(-4.5pt)
    #line(length: 100%, stroke: 0.6pt + hairline)
  ]
  v(0.28em)
}

#show heading.where(level: 2): it => {
  v(0.78em)
  block(breakable: false, sticky: true)[
    #set text(font: "Fira Sans", size: 9.7pt, weight: "bold", fill: bronze, tracking: 0.1pt)
    #it
  ]
  v(0.16em)
}

// Framed callout for Definitions, Properties, and Theorems
#let callout-box(label, title, body) = {
  v(0.45em)
  block(
    width: 100%,
    fill: stone,
    stroke: (left: 2.2pt + bronze, rest: 0.45pt + hairline),
    inset: (x: 13pt, y: 9.5pt),
    breakable: false,
  )[
    #text(font: "Fira Sans", size: 8.0pt, weight: "bold", fill: bronze, tracking: 0.65pt)[#upper(label)]
    #h(6pt)
    #text(font: "Fira Sans", size: 8.8pt, weight: "bold", fill: ink)[#title]
    #v(4pt)
    #set text(size: 9.45pt, fill: charcoal)
    #body
  ]
  v(0.45em)
}

// Consistent monograph figure wrapper (explicit Figure kind, ragged box text)
#let diagram-figure(content, caption) = {
  v(0.45em)
  figure(
    kind: "diagram",
    supplement: [Figure],
    block(
      width: 100%,
      fill: stone,
      stroke: 0.5pt + hairline,
      inset: 10.5pt,
      breakable: false,
    )[
      #set par(justify: false, leading: 0.46em)
      #content
    ],
    caption: caption,
  )
  v(0.38em)
}

#show figure.caption: it => {
  set par(justify: false, leading: 0.52em)
  set text(size: 8.65pt, fill: slate)
  align(left)[#it]
}

#show table: set par(justify: false)
#show table: set text(font: "Fira Sans", size: 8.15pt)

// ============================= TITLE MASTHEAD ================================
#v(4pt)
#align(center)[
  #halmos-mark(size: 20pt)
  #v(9pt)
  #text(font: "Fira Sans", size: 24pt, weight: "bold", fill: ink, tracking: -0.3pt)[
    Quod
  ]
  #h(5pt)
  #text(font: "Fira Sans", size: 12pt, weight: "regular", fill: slate)[
    (QOD)
  ]
  #v(5pt)
  #text(font: "Fira Sans", size: 11.2pt, fill: charcoal)[
    A Post-Quantum, Verifiable-Inference Layer-1 Network
  ]
  #v(6pt)
  #text(size: 10.2pt, style: "italic", fill: bronze)[
    quod erat demonstrandum
  ]
  #v(7pt)
  #line(length: 34%, stroke: 0.55pt + hairline)
  #v(5pt)
  #text(font: "Fira Sans", size: 8.2pt, fill: slate, tracking: 0.4pt)[
    December 2026
  ]
]
#v(12pt)

// ============================= ABSTRACT ======================================
#block(
  width: 100%,
  inset: (x: 16pt, y: 9.5pt),
  stroke: (top: 0.6pt + hairline, bottom: 0.6pt + hairline),
)[
  #align(center)[
    #text(font: "Fira Sans", size: 8.3pt, weight: "bold", fill: bronze, tracking: 0.8pt)[ABSTRACT]
  ]
  #v(4.5pt)
  #set text(size: 9.45pt, fill: charcoal)
  #set par(leading: 0.62em)
  A peer-to-peer network for language-model inference requires a mechanism that proves a provider executed the advertised neural network at full precision without exposing user prompts to the ledger. Proof-of-Work secures open consensus by burning electricity on discarded hashes, whereas naive useful-work schemes fail under cached replay, silent quantization, and privacy loss. We propose *Quod*, a post-quantum Layer-1 network that anchors block-production weight to verified private inference paired with native coin burning. Clients converse with bonded providers over post-quantum encrypted channels and receive stateless post-quantum receipts binding exact inputs, outputs, and parameters while zero plaintext bytes touch the chain. Freshness is enforced through a causal freshness cone governed by realized token surprisal rather than prompt mangling. Instead of proving entire forward passes, providers answer sixty-four daily random-beacon spot audits over a 31-bit prime field using hash-only polynomial commitments. A unified two-rule rolling bond renders every cheating strategy strictly unprofitable at every scale, while Proof-of-Replication storage mining bootstraps open-weight availability and initial collateral from the genesis block.
]
#v(4pt)

// ============================================================================
= 1. Introduction
// ============================================================================

Open consensus networks built on Proof-of-Work solve distributed agreement by requiring participants to expend verifiable physical work before proposing a block. The mechanism is simple and permissionless, yet the underlying hash puzzles serve no external purpose: once a nonce is verified, the computation is discarded. At the same time, the world's largest deployment of parallel silicon now serves neural-network inference, where users must trust centralized or opaque operators to run the advertised model weights at full numerical precision.

Attempts to merge these two problems into "useful AI Proof-of-Work" have repeatedly failed on three structural obstacles:

1. *Precomputation and Cache Replay.* Unlike a memoryless hash function, an autoregressive Transformer reuses intermediate key-value caches across tokens. A dishonest provider can run a long prompt once, retain its cache in memory, and replay minor variations repeatedly to farm consensus weight without performing fresh computation. Conversely, prepending raw random tokens ahead of every user prompt degrades chat templates and model quality.
2. *Silent Precision Downgrades.* Because language-model sampling is stochastic and quality loss is subtle, a profit-maximizing operator can advertise a frontier model while quietly serving a heavily quantized, pruned, or distilled substitute at a fraction of the power cost. Heuristic output checks and embedding similarity thresholds cannot detect quiet downgrades reliably.
3. *The Privacy and Proving Dilemma.* Optimistic fraud-proof designs invite challengers to re-execute disputed inferences, which forces private user prompts onto a public data-availability layer and locks providers into bit-identical hardware kernels. Full-trace zero-knowledge proofs preserve privacy, yet proving an entire forward pass of a billion-parameter model over long contexts costs orders of magnitude more than serving the request itself.

What is needed is a verifiable-inference consensus protocol in which user prompts never leave the encrypted client-provider channel, freshness is proved causally without distorting user inputs, silent shortcuts carry strictly negative expected value, and cryptographic auditing adds negligible overhead to ordinary GPU serving.

We propose *Quod*, a post-quantum Layer-1 network constructed from five interlocking elements: encrypted private serving with stateless post-quantum receipts; a causal freshness cone based on realized surprisal; three-round prime-field Spot-ZK auditing with hash-only polynomial commitments; an oracle-free unified bond pairing verified computation with coin burning; and Proof-of-Replication storage mining to bootstrap open model weights and initial collateral from Block 1 without a premine.

// ============================================================================
= 2. Private Verifiable Inference
// ============================================================================

Every inference in Quod occurs privately between a client and a bonded provider. No user prompt, no generated response, and no raw activation tensor is ever written to the blockchain.

To initiate a request, a client discovers an active provider from the on-chain registry, inspects its registered model weights and active bond, and establishes an authenticated post-quantum encrypted session using ML-KEM-768 key encapsulation paired with XChaCha20-Poly1305 symmetric encryption. Inside this tunnel, the client transmits its prompt, desired sampling parameters, and a fresh secret client salt.

Before executing the forward pass, both the provider and the protocol's audit verifier apply a single *canonical request-validity rule* checking sequence-length bounds, prompt token vocabulary membership, valid temperature ranges, and mode-specific header placement. Applying the same invariant uniformly across honest serving, client verification, and audit ingress ensures that malformed client requests are rejected cleanly without ever causing false slashing of an honest provider.

During execution, the provider runs the Transformer forward pass and computes compact cryptographic commitments to each layer's hidden states and compressed key-value caches, together with a binding digest over the provider's identity, the model identifier, the epoch identifier, the serving mode, the sampling parameters, the discrete token-sequence digest, and an input-output commitment linking the exact prompt and output tokens. The provider returns the generated output to the client inside the encrypted tunnel alongside a signed *inference receipt*.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 8.0pt)
    #grid(
      columns: (1.06fr, 1.44fr, 1.12fr, 0.96fr, 1.06fr),
      gutter: 4pt,
      align: center + horizon,
      rect(width: 100%, fill: white, stroke: 0.85pt + ink, inset: 7.5pt)[
        #align(center)[
          *Client*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Private prompt\
            & secret salt.\
            Verifies receipt\
            against local I/O.
          ]
        ]
      ],
      stack(
        dir: ttb,
        spacing: 7pt,
        align(center)[
          #text(size: 7.0pt, weight: "bold", fill: bronze)[Encrypted Tunnel]\
          #v(1.5pt)
          #arrow-both(len: 72pt, col: bronze)\
          #v(1.5pt)
          #text(size: 6.7pt, fill: slate)[ML-KEM-768 + XChaCha20-Poly1305\ Prompt & Output (0 B on-chain)]
        ],
        align(center)[
          #arrow-left(len: 72pt, col: ink)\
          #v(1.5pt)
          #text(size: 6.7pt, fill: charcoal)[Stateless SLH-DSA Receipt\ (I/O & parameter binding)]
        ],
      ),
      rect(width: 100%, fill: white, stroke: 0.85pt + bronze, inset: 7.5pt)[
        #align(center)[
          *Bonded Provider*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Runs open-weight\
            model on GPU.\
            Commits layer roots.\
            Retains 48h state.
          ]
        ]
      ],
      align(center)[
        #text(size: 7.0pt, weight: "bold", fill: ink)[Commitments]\
        #v(2pt)
        #arrow-right(len: 44pt, col: ink)\
        #v(2pt)
        #text(size: 6.7pt, fill: slate)[Roots, digest,\ & coin burn\ (0 B plaintext)]
      ],
      rect(width: 100%, fill: stone-deep, stroke: 0.85pt + ink, inset: 7.5pt)[
        #align(center)[
          *Quod Chain*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Enforces rolling\
            bond & canonical\
            rules. Settles spot\
            & targeted audits.
          ]
        ]
      ],
    )
  ],
  [End-to-end private verifiable inference flow. User prompts and generated tokens remain strictly inside the post-quantum encrypted client-provider channel; only compact cryptographic commitments and coin-burn proofs reach the ledger.]
)

Receipts are signed using a dedicated *stateless* hash-based signature key (SLH-DSA, FIPS 205 128s parameters instantiated with BLAKE3, yielding 32-byte public keys and 7,856-byte signatures). Upon receiving the response, the client verifies the signature and recomputes the input-output commitment directly from the prompt it sent and the output it received, confirming the provider's identity, the requested model, the active epoch grace window, and exact parameter equality.

If a client suspects silent model substitution or degraded precision, the client may submit the signed receipt with a modest anti-griefing audit fee at any point within a 48-hour (6-epoch) retention window to compel a *targeted private audit* of that exact request. The on-chain verifier resolves the provider's registered receipt key, live collateral balance, model weight digest, and archived epoch beacon strictly from chain state. Client-controlled evidence is checked before provider adjudication so malformed filings are rejected without penalizing honest operators, whereas provider-side malfeasance — such as silent quantization, prompt substitution, out-of-vocabulary output emission, or forging even a single final-layer decode row — is caught deterministically and slashes the provider's bond while compensating the client. Throughout adjudication, zero prompt plaintext is posted on-chain.

// ============================================================================
= 3. Causal Freshness
// ============================================================================

Before auditing whether a neural-network execution was numerically honest, the protocol must establish that the work was performed *after* the latest epoch beacon rather than replayed from a precomputed cache. Modifying every prompt with random prefix tokens would satisfy cryptographic freshness, yet it corrupts conversational templates and wastes context budget.

Quod resolves this tension through the *Causal Freshness Cone*. Every request derives a parameter-bound pseudorandom seed inside the encrypted session by hashing the archived epoch beacon together with the provider's public key, the client's secret salt, the serving mode, the temperature, the vocabulary cap, and the prefill length:

$ s_e = "BLAKE3"("QUOD-FRESH" || "beacon"_e || "pk" || "salt" || "mode" || T_"temp" || V_"cap" || P). $

Rather than forcing every workload into a single convention, Quod accounts for fresh floating-point operations across three cleanly separated serving modes under one unified commitment structure:

1. *Stochastic Decode (Mode A — Unmodified Prompts).* The client's prompt passes to the model completely untouched, preserving the start-of-sequence token and chat formatting. At each autoregressive decode step $k$, token sampling draws from a pseudorandom stream seeded by $s_e$ against the model's exact probability distribution $p_k$ produced by the final normalization layer and language-model head. Instead of measuring expected Shannon entropy — which an adversary could exploit on peaked distributions where one top token holds half the probability mass — the protocol tracks *realized surprisal*:
   $ S_"cum" = sum_(j <= k) -log_2 p_j ("tok"_j). $
   Reproducing a precomputed token trajectory under a fresh epoch seed succeeds with probability $product_j p_j ("tok"_j) = 2^(-S_"cum")$. Once cumulative realized surprisal reaches 64 bits at an exact integer token index $t_"cone"$, every subsequent floating-point operation enters the causal freshness cone and earns verified consensus credit. Claims are recorded in exact integer millibits and exact integer token positions so large-context accounting never suffers floating-point rounding discrepancies.

2. *Opt-In Prefill Freshness Headers (Mode C — Prefill-Only Workloads).* Long-context prefill workloads that seek consensus subsidy may opt into a compact 7-token session header placed anywhere inside the system prompt: three tokens derived from the epoch beacon (binding freshness to the two-epoch grace window) followed by four client-salted nonce tokens. Mode C is strictly prefill-only — zero generated output tokens are permitted under a Mode C receipt — and consensus credit begins strictly at the first token *after* the 7-token header, ensuring precomputed system prompts or retrieval prefixes ahead of the header earn zero weight.

3. *Unsubsidized Greedy Decoding ($T = 0$).* Deterministic greedy decoding without a freshness header receives zero consensus subsidy and is priced purely by market fees. Even without consensus credit, greedy requests remain bound by stateless receipts enforcing exact positive-zero temperature, strictly positive decode length, and per-step argmax verification under targeted private audits.

#callout-box(
  "Definition 1",
  "Causal Freshness Cone & Input-Only Deduplication",
  [
    A token position $t$ in a sequence of length $N$ lies inside the *causal freshness cone* if $t >= t_"cone"$ (where cumulative realized surprisal first satisfies $S_"cum" >= 64$ bits under $s_e$) in Mode A, or if $t >= "pos" + 7$ in opt-in prefill Mode C. Consensus weight credits strictly operations $F_"fresh"$ executed at positions within the cone. Within an epoch, all credited requests are deduplicated solely on the discrete token-sequence digest (paired with $s_e$ in Mode A or the 7-token header digest in Mode C) — never on tolerance-checked hidden states — preventing both one-ULP cloning and duplicate header farming.
  ]
)

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #stack(
      dir: ttb,
      spacing: 8pt,
      // Track 1: Mode A
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Mode A · Stochastic Decode ($T > 0$, Unmodified Prompt)]
        #v(3pt)
        #grid(
          columns: (1.5fr, 1.15fr, 1.6pt, 2.35fr),
          align: center + horizon,
          rect(width: 100%, height: 25pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Unmodified Prompt $[0 .. P)$\ 0 consensus credit]
          ],
          rect(width: 100%, height: 25pt, fill: stone-deep, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: charcoal)[Early Decode\ $S_"cum" < 64$ bits (0 credit)]
          ],
          rect(width: 1.6pt, height: 29pt, fill: bronze),
          rect(width: 100%, height: 25pt, fill: bronze-tint, stroke: 0.9pt + bronze, inset: 3pt)[
            #text(size: 7.2pt, weight: "bold", fill: bronze)[Causal Freshness Cone $[t_"cone" .. N)$]\
            #text(size: 6.8pt, fill: charcoal)[$S_"cum" >= 64$ bits · Credited fresh FLOPs $F_"fresh"$]
          ],
        )
      ],
      // Track 2: Mode C
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Mode C · Opt-In Prefill Header (Strictly Prefill-Only, 0 Output Tokens)]
        #v(3pt)
        #grid(
          columns: (1.05fr, 1.35fr, 2.6fr),
          align: center + horizon,
          rect(width: 100%, height: 24pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Pre-Header Context\ 0 credit]
          ],
          rect(width: 100%, height: 24pt, fill: ink, stroke: 0.65pt + ink, inset: 3pt)[
            #text(size: 7.0pt, weight: "bold", fill: white)[7-Token Session Header]\
            #text(size: 6.5pt, fill: stone)[3 epoch + 4 nonce]
          ],
          rect(width: 100%, height: 24pt, fill: bronze-tint, stroke: 0.9pt + bronze, inset: 3pt)[
            #text(size: 7.2pt, weight: "bold", fill: bronze)[Post-Header Prefill $["pos" + 7 .. N)$]\
            #text(size: 6.8pt, fill: charcoal)[Credited fresh prefill FLOPs $F_"fresh"$]
          ],
        )
      ],
      // Track 3: Greedy T = 0
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Unsubsidized Greedy Decode ($T = 0$, Market Fees Only)]
        #v(3pt)
        #grid(
          columns: (1.5fr, 3.5fr),
          align: center + horizon,
          rect(width: 100%, height: 21pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Unmodified Prompt]
          ],
          rect(width: 100%, height: 21pt, fill: stone-deep, stroke: 0.65pt + slate, inset: 3pt)[
            #text(size: 7.1pt, fill: charcoal)[Exact-Argmax Decode · 0 consensus credit · Full targeted-audit integrity]
          ],
        )
      ],
    )
  ],
  [The Causal Freshness Cone across serving modes. Stochastic decode preserves user prompts untouched and begins crediting computation once realized surprisal crosses 64 bits; opt-in prefill headers credit strictly post-header context; greedy decoding earns market fees alone while retaining full cryptographic receipt integrity.]
)

// ============================================================================
= 4. Spot-ZK Auditing
// ============================================================================

Proving every floating-point operation in a billion-parameter Transformer forward pass inside a zero-knowledge circuit is prohibitively expensive. At one million tokens of context, naive verification would require tens of trillions of arithmetic operations and gigabytes of in-circuit hashing per request.

Quod avoids full-trace proving by observing that a provider who commits to all intermediate hidden states and key-value caches *before* knowing which positions will be inspected cannot predict where an audit will land. Auditing therefore reduces to verifying a small random sample of single-layer, single-token transitions in zero knowledge.

== Three-Round Random-Beacon Protocol

Each audit cycle unfolds across three ungrindable rounds following serving:

- *Round 0 (Serving and Commitment).* While serving requests during an epoch, the provider commits each layer's hidden-state matrix and compressed key-value cache alongside the canonical parameter digest. No user prompt or activation value is revealed.
- *Round 1 (Beacon $eta_1$ and Spot Selection).* Once the epoch closes, all included commitments are sorted canonically by digest so neither proposers nor late committers can exploit ordering entropy. The active committee runs a post-quantum commit-reveal beacon passed through a hash delay ($T_"delay" >> t_"slot"$) to derive beacon $eta_1$. From $eta_1$, the protocol draws $k = 64$ FLOP-weighted audit spots per provider per day (21 to 22 draws per 8-hour epoch). Each draw selects Layer 0 (verifying exact embeddings), at least one-quarter of all upper layers, a log-uniform dyadic ladder of token positions (defeating long-context splice replay at logarithmic cost), ancestor transitions (exposing upper-layer forged hidden states), and decode rows.
- *Round 2 (Folded Head Commitment).* Within a 6-hour response window, the provider computes the attention-head outputs for every drawn spot and folds the entire batch of $k$ spot commitments into a single verified 32-byte Merkle root. Because every head output is locked before the next beacon, the provider cannot adaptively alter attention outputs afterward.
- *Round 3 (Beacon $eta_2$ and Prime-Field Single-FRI Proof).* After the Round-2 deadline closes, a second delayed committee beacon $eta_2$ selects a random subset of attention heads $r_h = max(min(H_q, 16), ceil(H_q \/ 8))$ together with dual prefix samples drawn proportionally to both key attention weight and value-weighted magnitude. Dual sampling closes both zero-value key sinks and tiny-mass value bombs simultaneously. The provider proves the output projection and feed-forward network in $O(1)$ time with respect to context length, verifies full causal attention only on the $r_h$ sampled heads, and checks consistency against the Round-2 folded root.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #stack(
      dir: ttb,
      spacing: 6pt,
      grid(
        columns: (1fr, auto, 1fr, auto, 1fr),
        gutter: 4pt,
        align: center + horizon,
        rect(width: 100%, height: 52pt, fill: white, stroke: 0.8pt + ink, inset: 6pt)[
          *Round 0 · Commit*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[Serve privately on GPU.\ Commit layer roots & KV.\ Issue stateless receipt.]
        ],
        arrow-right(len: 14pt, col: bronze),
        rect(width: 100%, height: 52pt, fill: white, stroke: 0.8pt + bronze, inset: 6pt)[
          *Round 1 · Beacon $eta_1$*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[Canonical digest sort.\ Delayed PQ beacon draws\ $k = 64$/day FLOP spots.]
        ],
        arrow-right(len: 14pt, col: bronze),
        rect(width: 100%, height: 52pt, fill: white, stroke: 0.8pt + ink, inset: 6pt)[
          *Round 2 · Fold Root*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[6-hour commit window.\ Fold all $k$ head outputs\ into one 32-byte root.]
        ],
      ),
      align(center)[
        #grid(
          columns: (auto, auto),
          gutter: 7pt,
          align: horizon,
          arrow-down(len: 11pt, col: bronze),
          text(size: 6.9pt, fill: bronze, weight: "bold")[6-hour Round-2 deadline closes $->$ post-deadline beacon $eta_2$ revealed],
        )
      ],
      grid(
        columns: (1.58fr, auto, 1.02fr),
        gutter: 6pt,
        align: center + horizon,
        rect(width: 100%, height: 54pt, fill: white, stroke: 0.8pt + bronze, inset: 7pt)[
          *Round 3 · Beacon $eta_2$ & Single-FRI GPU Proof*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[Draws $r_h$ random attention heads and dual key/value-mass prefix samples. Provider proves exact layer transitions over the BabyBear prime field via 1-gate Sumcheck and BaseFold Single-FRI with zero prompt leakage.]
        ],
        arrow-right(len: 18pt, col: ink),
        rect(width: 100%, height: 54pt, fill: stone-deep, stroke: 0.85pt + ink, inset: 7pt)[
          *Chain Settlement*\
          #v(2pt)
          #text(size: 7.0pt, fill: ink)[Verify proof in ms.\ Pass $->$ credit $F_"fresh"$.\ Timeout $->$ 75% slash.\ Fraud $->$ 100% slash.]
        ],
      ),
    )
  ],
  [Three-round private Spot-ZK audit lifecycle. Decoupled attention-head commitments and native multilinear polynomial commitments eliminate in-circuit key-value hashing and bound proof generation to seconds even at one-million-token contexts.]
)

== Prime-Field Proving and Million-Token Scaling

To keep verification post-quantum and free of trusted setups or elliptic curves, Quod executes its prover natively over the 31-bit BabyBear prime field ($p = 15 dot 2^(27) + 1$) with a 124-bit quartic extension and BLAKE3 Fiat-Shamir transcripts. Matrix-vector products $Y = W dot x$ with public model weights $W$ and private activation vectors $x, Y$ are verified via a single-gate direct Sumcheck kernel that streams weights once at near memory-bandwidth saturation without committing intermediate products.

Activations and compressed key-value matrices are committed using Radix-4 BaseFold Single-FRI polynomial commitments with random blinding polynomials so queried evaluations reveal zero witness information. Committing key-value caches directly as multilinear polynomials removes all in-circuit key-value Merkle hashing, while decoupled head subsampling reduces attention work by an order of magnitude on wide multi-head architectures. Because external challengers never re-execute private prompts, providers remain free to run heterogeneous GPU architectures under the canonical field-native numeric profile (INT8, OCP FP8, and BF16 block-scaled arithmetic proved with zero tolerance margin, eliminating NaN, infinity, and floating-point absorption exploits altogether).

// ============================================================================
= 5. Incentives and the Unified Bond
// ============================================================================

Cryptographic verification alone does not make useful work safe for consensus. On modern accelerators, prompt prefill saturates compute units near peak throughput, whereas autoregressive decoding is bottlenecked by memory bandwidth. If verified floating-point operations alone minted consensus weight, an adversary could bypass real users entirely and operate a synthetic prefill warehouse to out-mine honest inference providers.

== The Cancellation Principle

Quod closes this asymmetry by pairing verified fresh inference with *Proof-of-Burn*. The consensus weight $Delta W$ earned by a provider in an epoch equals the minimum of native coins burned and verified fresh computation scaled by a protocol conversion parameter $kappa$:

$ Delta W = min("burn", thin kappa dot F_"fresh"). $

Here $kappa$ represents the active-stake-weighted median burn per floating-point operation across all active consensus weight, clamped to adjust by at most $plus.minus 5%$ per epoch inside governance-registered model-relative bounds. Abstaining stake anchors at the current rate inside the median denominator so no coalition controlling strictly less than half of active stake can push $kappa$ outside honest bounds. Every epoch also enforces a minimum burn coupling ($4 dot "burn"_"ep" >= kappa dot F_"ep"$) to prevent zero-burn commitment floods.

== The Unified Two-Rule Rolling Bond

A provider's slashable collateral $B$ is denominated in native QOD coins, whereas the GPU electricity saved by cheating is denominated in fiat currency. Rather than introducing fragile external price oracles or requiring separate staking and serving deposits, Quod collapses all provider collateral into a *single unified bond $B$* governed by two simultaneous rules:

$ B >= max(4(W_"act" + W_"pend"), thin 80 dot kappa dot F_"day"), quad F_"day" = F_"ep" (e) + F_"ep" (e - 1) + F_"ep" (e - 2). $

*Rule 1 (Consensus and Finality Stake)* requires the bond to cover four times the sum of active and pending consensus weight, securing committee finality against equivocation. Consensus weight leases warm up over 3 epochs and decay linearly over 120 epochs (40 days).

*Rule 2 (Rolling 24-Hour Inference Cap)* requires the bond to cover eighty times the coin-equivalent value of the provider's rolling 3-epoch (24-hour) fresh inference volume. Rule 2 remains active unconditionally on Day 1 and at every burn ratio.

#callout-box(
  "Property 1",
  "Steady-State Subsumption & Price-Oracle Invariance",
  [
    Under the 120-epoch linear lease schedule, a provider operating at full burn-matched throughput ($"burn"_"ep" >= kappa F_"ep"$) accumulates steady-state active weight $W_"act" = sum_(a=0)^(119) (1 - a \/ 120) kappa F_"ep" = 60.5 thin kappa F_"ep" = 20.17 thin kappa F_"day"$. Consequently, $4 W_"act" = 80.67 thin kappa F_"day" >= 80 thin kappa F_"day"$: mature, full-throughput providers post *zero extra inference collateral* beyond their ordinary consensus stake. Furthermore, scaling the coin's fiat exchange rate by any positive factor $p$ scales $B, W, "burn",$ and $kappa$ identically, preserving every economic bound without an external price oracle.
  ]
)

Batching $k = 64$ daily spot audits against this unified bond ensures that honest serving strictly dominates every cheating strategy. Slashing is disciplined and unambiguous: verified cryptographic fraud or signed checkpoint equivocation slashes 100% of $B$; missing an audit deadline triggers a flat 75% bond slash and rescales active leases to maintain solvency; and invalid or stale-epoch transaction headers are rejected cleanly at block inclusion with 0% slash, preventing proposer-hold griefing.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #stack(
      dir: ttb,
      spacing: 6pt,
      grid(
        columns: (1fr, 1fr),
        gutter: 10pt,
        rect(width: 100%, fill: white, stroke: 0.75pt + ink, inset: 7pt)[
          *Rule 1 · Consensus & Finality Stake*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[$4(W_"act" + W_"pend") <= B$ (120-epoch linear lease)\ Subsumes Rule 2 at full burn-matched throughput.]
        ],
        rect(width: 100%, fill: white, stroke: 0.75pt + bronze, inset: 7pt)[
          *Rule 2 · Rolling 24-Hour Inference Cap*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[$80 dot kappa dot F_"day" <= B$ (3-epoch rolling window)\ Active unconditionally on Day 1 and lower burn ratios.]
        ],
      ),
      grid(
        columns: (1fr, 1fr),
        gutter: 10pt,
        align(center, arrow-down(len: 8pt, col: ink)),
        align(center, arrow-down(len: 8pt, col: bronze)),
      ),
      rect(width: 100%, fill: stone-deep, stroke: 1.0pt + ink, inset: 7.5pt)[
        #align(center)[
          *Single Unified Native-Coin Bond $B$*
          #h(10pt)
          #text(size: 7.4pt, fill: bronze, weight: "bold")[$Delta W = min("burn", thin kappa dot F_"fresh")$]
        ]
      ],
      align(center, arrow-down(len: 9pt, col: bronze)),
      rect(width: 100%, fill: white, stroke: 0.8pt + bronze, inset: 5.5pt)[
        #align(center)[
          *Daily Spot-ZK & Targeted Audit Gate ($k = 64$ FLOP-Weighted Draws / Day)*
        ]
      ],
      grid(
        columns: (1fr, 1fr, 1fr),
        gutter: 8pt,
        align(center, arrow-down(len: 8pt, col: ink)),
        align(center, arrow-down(len: 8pt, col: bronze)),
        align(center, arrow-down(len: 8pt, col: ink)),
      ),
      grid(
        columns: (1fr, 1fr, 1fr),
        gutter: 8pt,
        rect(width: 100%, fill: white, stroke: 0.7pt + hairline, inset: 6pt)[
          #align(center)[
            *Honest Pass*\
            #v(2pt)
            #text(size: 7.0pt, fill: charcoal)[Accrue $Delta W$ linearly\ over 120-epoch lease.]
          ]
        ],
        rect(width: 100%, fill: bronze-tint, stroke: 0.75pt + bronze, inset: 6pt)[
          #align(center)[
            *Audit Timeout*\
            #v(2pt)
            #text(size: 7.0pt, fill: charcoal)[Flat 75% bond slash.\ Leases rescaled safely.]
          ]
        ],
        rect(width: 100%, fill: ink, stroke: 0.75pt + ink, inset: 6pt)[
          #align(center)[
            #text(fill: white, weight: "bold")[Fraud / Equivocation]\
            #v(2pt)
            #text(size: 7.0pt, fill: stone)[100% bond slash.\ Negative EV for all $alpha$.]
          ]
        ],
      ),
    )
  ],
  [Unified two-rule rolling bond and economic cancellation. A single native-coin collateral balance simultaneously secures consensus finality and caps rolling daily inference exposure, making honest serving strictly more profitable than any cheating fraction $alpha$.]
)

// ============================================================================
= 6. Model Storage, Post-Quantum Security, and Genesis Bootstrap
// ============================================================================

A decentralized inference network faces two foundational infrastructure problems at launch: open-weight model files spanning hundreds of gigabytes must remain persistently available without central hosting, and new operators require native collateral before they can bond and serve inference — creating a bootstrap deadlock if no premine exists.

== Proof-of-Replication and Block-1 Zero-Capital Bootstrap

Quod solves both problems together through *Proof-of-Replication (PoR) storage mining*. Registered open-weight checkpoints are partitioned into canonical 4 KiB BLAKE3 Merkle trees and sealed uniquely per storage operator using a 4-layer Depth-Robust Graph combined with a Feistel-Expander sequential construction ($L = 4$). Because sequential sealing cannot be recomputed on the fly inside an audit response window, answering sub-millisecond storage challenges proves that the operator dedicates genuine physical storage to a distinct replica of the model weights.

From Block 1, any participant with commodity NVMe storage and zero upfront capital can seal open model weights, respond to storage challenges, and vest block rewards directly into timelocked bond outputs. Once vested, that collateral immediately backs inference serving and consensus participation — bootstrapping both decentralized model distribution and initial bond liquidity fairly without a premine.

== Post-Quantum Key Separation and Verified Leader Election

All consensus, receipt, transport, and state primitives in Quod are strictly post-quantum and hash- or lattice-based, with zero elliptic curves or trusted setups. Each operator derives three strictly separated keys from OS entropy and registers their public roots alongside its bond:

1. *Stateless Receipt and Account Keys (SLH-DSA).* Inference receipts and long-lived accounts use stateless hash-based signatures (SLH-DSA, FIPS 205 128s parameters instantiated with BLAKE3, 32-byte public keys, 7,856-byte signatures). Randomized message hashing selects from $2^(63)$ distinct few-time signature instances authenticated by a 7-layer hypertree, allowing providers to issue millions of receipts without leaf exhaustion or any overlap with consensus keys.
2. *Stateful Epoch-Indexed Consensus Checkpoints (XMSS).* The active Top-256 weighted committee signs fork-binding epoch checkpoints under a non-wrapping stateful Merkle signature tree (XMSS-MT, height $h >= 20$ on mainnet, spanning roughly 957 years of epochs). Every provider maintains an append-only *epoch-indexed checkpoint history* on-chain. Key rotation enforces non-overlapping intervals with at least a 6-epoch activation delay while keeping the prior signer active through a pending-key handoff for zero signing downtime. Equivocation slashing verifies both full checkpoint preimages against the historical key covering that epoch, ensuring key rotation can never erase past double-signing.
3. *Registration-Relative Verified Leader Election (Merkle-VRF).* Block proposers are elected via a slot-bound Merkle verifiable random function indexed strictly relative to each provider's registration slot, rejecting out-of-range slots without silent wraparound and rotating before exhaustion. During leader selection, nodes verify every candidate opening cryptographically *before* comparing scores, guaranteeing that forged openings can never hijack or disrupt a slot.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #grid(
      columns: (1.06fr, auto, 1.14fr),
      gutter: 6pt,
      align: horizon,
      rect(width: 100%, fill: white, stroke: 0.8pt + ink, inset: 7.5pt)[
        #text(weight: "bold", fill: bronze)[Phase I · Block-1 Zero-Capital Bootstrap]\
        #v(4pt)
        #stack(
          dir: ttb,
          spacing: 3.5pt,
          rect(width: 100%, fill: stone, stroke: 0.5pt + hairline, inset: 4.5pt)[
            #align(center)[Open Model Weights $->$ 4 KiB BLAKE3 Shards]
          ],
          align(center, arrow-down(len: 6.5pt, col: bronze)),
          rect(width: 100%, fill: stone, stroke: 0.5pt + hairline, inset: 4.5pt)[
            #align(center)[4-Layer DRG + Expander Sequential Seal ($L = 4$)]
          ],
          align(center, arrow-down(len: 6.5pt, col: bronze)),
          rect(width: 100%, fill: stone-deep, stroke: 0.6pt + ink, inset: 4.5pt)[
            #align(center)[Sub-ms PoR Audit $->$ Timelocked Bond Vesting]
          ],
        )
      ],
      align(center)[
        #text(size: 6.9pt, weight: "bold", fill: bronze)[Vested\ Bond $B$]\
        #v(2pt)
        #arrow-right(len: 20pt, col: bronze)
      ],
      rect(width: 100%, fill: white, stroke: 0.8pt + bronze, inset: 7.5pt)[
        #text(weight: "bold", fill: ink)[Phase II · Separated Post-Quantum Keys]\
        #v(4pt)
        #stack(
          dir: ttb,
          spacing: 4.5pt,
          rect(width: 100%, fill: bronze-tint, stroke: 0.6pt + bronze, inset: 5pt)[
            *Stateless SLH-DSA*\
            #text(size: 6.9pt, fill: charcoal)[Client receipts & UTXO accounts ($2^(63)$ FORS)]
          ],
          rect(width: 100%, fill: stone, stroke: 0.6pt + ink, inset: 5pt)[
            *Historical XMSS Checkpoints*\
            #text(size: 6.9pt, fill: charcoal)[Epoch-indexed history · +6-ep zero-gap rotation]
          ],
          rect(width: 100%, fill: stone, stroke: 0.6pt + ink, inset: 5pt)[
            *Relative-Slot Merkle-VRF*\
            #text(size: 6.9pt, fill: charcoal)[Non-wrapping slots · Verify before score compare]
          ],
        )
      ],
    )
  ],
  [Proof-of-Replication storage mining and Block-1 bootstrap. Commodity storage operators seal open model weights with zero upfront capital to vest initial bond collateral, which then anchors three strictly separated post-quantum keys for private serving, finality, and leader election.]
)

// ============================================================================
= 7. Network Operation
// ============================================================================

The steps to run the network across each 8-hour epoch are as follows:

1. *Epoch Beacon Reveal.* At the start of each epoch, active committee members reveal their threshold commitments and compute the delayed post-quantum epoch beacon, anchoring both causal freshness seeds and upcoming audit randomness.
2. *Encrypted Private Serving.* Clients discover bonded providers, open ML-KEM-768 + XChaCha20-Poly1305 encrypted sessions, receive model outputs privately, and verify stateless SLH-DSA inference receipts locally against their exact prompts, outputs, and parameters.
3. *Commitment Gossip.* Providers broadcast compact state-root commitments, parameter digests, coin-burn transactions, and storage proofs over authenticated UDP QUIC transport. Nodes verify the canonical request-validity rule, input-only deduplication, minimum burn coupling, and rolling 24-hour bond caps prior to block inclusion.
4. *Batched Spot-ZK Auditing.* After canonical sorting of all epoch commitments, committee beacon $eta_1$ draws 21 to 22 FLOP-weighted spots per provider (64 daily). Providers submit a single 32-byte folded Round-2 root within 6 hours, then answer post-deadline beacon $eta_2$ with a BabyBear Sumcheck and BaseFold Single-FRI proof verified in milliseconds on CPU.
5. *Leader Election and Block Assembly.* In each slot, bonded providers evaluate their registration-relative Merkle-VRF. Nodes verify candidate openings before comparing leader scores; the lowest verified score assembles and broadcasts the next block.
6. *Checkpointing, Fork Choice, and Settlement.* The weighted Top-256 committee signs fork-binding epoch checkpoints using stateful epoch-indexed XMSS keys. Nodes follow the heaviest valid chain rooted at finalized checkpoints, accruing verified inference weight linearly over 120 epochs while atomically slashing proven audit fraud, audit timeouts, or historical checkpoint equivocation.

// ============================================================================
= 8. Calculations
// ============================================================================

We analyze the expected return of a dishonest provider who attempts to skip computation across any fraction $alpha in (0, 1]$ of its daily credited inference volume — whether by silently serving a quantized model on a subset of requests, corrupting selected layers, or subsampling attention heads.

Let $F_"day"$ denote the provider's rolling 24-hour fresh inference volume backed by unified bond $B >= 80 thin kappa F_"day"$. Let $c_"flop"$ denote the maximum compute cost saved per skipped floating-point operation, conservatively bounded above by $c_"flop" <= 35 thin kappa$. Cheating on a fraction $alpha$ of daily volume yields a dishonest saving of at most

$ G_"bad" = c_"flop" dot alpha F_"day" <= 35 thin alpha thin kappa F_"day". $

Across $k = 64$ independent FLOP-weighted audit draws with replacement per day, the probability that a cheated fraction $alpha$ escapes every draw is $(1 - alpha)^(64)$. The exact daily detection probability is therefore

$ P_"catch" (alpha) = 1 - (1 - alpha)^(64). $

Let $s in {1, 3 \/ 4}$ denote the slashing fraction — $s = 1$ for verified cryptographic fraud (100% slash) and $s = 3 \/ 4$ for refusing to prove or timing out (75% slash). The expected bond slashed in a single day satisfies

$ bb(E)["Slash"] = s dot P_"catch" (alpha) dot B >= 80 thin s thin (1 - (1 - alpha)^(64)) thin kappa F_"day". $

Dividing the expected penalty by the maximum possible dishonest saving eliminates both provider scale $F_"day"$ and conversion rate $kappa$ identically:

$ frac(bb(E)["Slash"], G_"bad") >= frac(80 thin s, 35) dot frac(1 - (1 - alpha)^(64), alpha) = frac(16 thin s, 7) dot frac(1 - (1 - alpha)^(64), alpha). $

#callout-box(
  "Theorem 1",
  "Scale-Invariant Deterrence & Causal Grinding Bound",
  [
    Because $g(alpha) = 1 - (1 - alpha)^(64)$ is strictly concave on $(0, 1]$ with $g(0) = 0$, the secant slope $g(alpha) \/ alpha$ is strictly decreasing in $alpha$ and achieves its global minimum at $alpha = 1$. Hence for *every* cheating fraction $alpha in (0, 1]$ and *every* provider size from a single GPU to an industrial cluster:
    $ frac(bb(E)["Slash"], G_"bad") >= frac(16, 7) approx 2.29"×" quad ("fraud"), quad quad frac(bb(E)["Slash"], G_"bad") >= frac(12, 7) approx 1.71"×" quad ("75% timeout"). $
    Separately, for any precomputed token path with realized surprisal $S_"cum" = sum_(j=1)^m -log_2 p_j >= 64$ bits, the probability of matching that path under a fresh epoch seed is $product_(j=1)^m p_j = 2^(-S_"cum") <= 2^(-64)$, defeating cross-epoch salt grinding.
  ]
)

The concavity of $1 - (1 - alpha)^(64)$ yields an important structural consequence: fractional or stealth cheating is *penalized far more harshly per dollar saved* than blatant 100% hit-and-run cheating. As $alpha -> 0^+$, the deterrence multiple approaches $(16 \/ 7) dot 64 approx 146.3"×"$ on fraud ($109.7"×"$ on timeout). Even at $alpha = 0.10$, timeout deterrence exceeds $17.1"×"$, remaining strictly negative-EV even through an instantaneous $-94.2%$ collapse in coin price.

#v(3pt)
#figure(
  table(
    columns: (1.15fr, 1.15fr, 1.10fr, 1.05fr, 1.15fr),
    inset: 5.2pt,
    stroke: (x: none, y: 0.45pt + hairline),
    fill: (_, y) => if y == 0 { ink } else if calc.odd(y) { stone } else { white },
    align: (left, right, right, right, right),
    [#text(fill: white, weight: "bold")[Cheat Fraction $alpha$]],
    [#text(fill: white, weight: "bold")[Detection $P_"catch" (alpha)$]],
    [#text(fill: white, weight: "bold")[Fraud Deterrence]],
    [#text(fill: white, weight: "bold")[Timeout (75%)]],
    [#text(fill: white, weight: "bold")[Net EV / \$1 Saved]],
    [0.01 (1%)], [47.44%], [108.44×], [81.33×], [-\$107.44],
    [0.05 (5%)], [96.25%], [44.00×], [33.00×], [-\$43.00],
    [0.07 (7%)], [99.04%], [32.34×], [24.25×], [-\$31.34],
    [0.10 (10%)], [99.88%], [22.83×], [17.12×], [-\$21.83],
    [0.25 (25%)], [>99.9999%], [9.14×], [6.86×], [-\$8.14],
    [0.50 (50%)], [>99.9999%], [4.57×], [3.43×], [-\$3.57],
    [*1.00 (100%)*], [*100.00%*], [*2.29×*], [*1.71×*], [*-\$1.29*],
  ),
  caption: [Daily detection probability, expected slash-to-gain ratios, and expected net return per dollar of skipped compute across cheating fractions $alpha$ under $k = 64$ daily audits and rolling bond $B = 80 thin kappa F_"day"$. Net EV shown under fraud slashing (strictly negative under 75% timeout slashing as well, from -\$80.33 at $alpha = 0.01$ to -\$0.71 at $alpha = 1.00$).]
)

// ============================================================================
= 9. Empirical Measurements
// ============================================================================

To evaluate practical viability on commodity hardware, we executed the reference post-quantum prover, encrypted transport, storage miner, and chain consensus engine live on a single NVIDIA RTX 3080 (Ampere, SM 8.6). In a live end-to-end execution serving real Qwen2.5-7B-Instruct-FP8-dynamic weights over an encrypted tunnel, the prover verified *233.05 million active multiply-accumulate operations (MACs)* across *43 overflow-free Single-FRI blocks ($K <= 1024$)* in *422.8 ms* of GPU time with *+22 MiB* peak VRAM overhead and *0 plaintext wire bytes*. In the same live network run, a dishonest provider silently downgrading to INT4 precision suffered *100% rejection* and an atomic on-chain bond slash synchronized across peers over live UDP QUIC in *208 ms*.

Table 2 reports measured single-GPU timings alongside clearly separated analytic extrapolations for an 8×B200 cluster running a batched 64-draw field-native prover. Measured cryptographic and storage primitives confirm low overhead across the full stack: ML-KEM-768 + XChaCha20-Poly1305 tunnels seal in 0.18 ms and open in 0.24 ms; stateless SLH-DSA 128s receipts verify in 0.76 ms; and 4-layer Proof-of-Replication seals at 7.5 MB/s with 0.09 ms proving and 0.27 ms verification.

#v(3pt)
#figure(
  table(
    columns: (1.92fr, 0.70fr, 0.78fr, 1.18fr, 0.96fr),
    inset: 4.8pt,
    stroke: (x: none, y: 0.45pt + hairline),
    fill: (_, y) => if y == 0 or y == 7 { ink } else if calc.odd(y) { stone } else { white },
    align: (left, right, right, right, right),
    [#text(fill: white, weight: "bold")[Measured · Single RTX 3080 (SM 8.6)]],
    [#text(fill: white, weight: "bold")[Active MACs]],
    [#text(fill: white, weight: "bold")[GPU Prove]],
    [#text(fill: white, weight: "bold")[Verify / Detail]],
    [#text(fill: white, weight: "bold")[Observed Rate]],
    [*Qwen2.5-7B-FP8 Live E2E*], [*233.05M*], [*422.8 ms*], [43 blocks · +22 MiB], [208 ms QUIC slash],
    [TinyStories-8M full layer], [819.2K], [23.14 ms], [14.64 ms · 223 KB], [35.4M MACs/s],
    [Llama-3-8B full layer ($d = 4096$)], [185.1M], [142.55 ms], [19.44 ms · 315 KB], [*1.30B MACs/s*],
    [DeepSeek-V3 MLA ($7168 times 7168$)], [51.38M], [13.42 ms], [498 GB/s (65.5% BW)], [*3.83B MACs/s*],
    [Native OCP FP8 / BF16-MX (real weights)], [8M layer], [4.65 / 5.07 ms], [118 KB / 119 KB], [exact BabyBear],
    [PQ Tunnel · SLH-DSA · PoR ($L = 4$)], [—], [0.18 / 0.09 ms], [0.76 ms / 0.27 ms], [0 B wire leak],
    [#text(fill: white, weight: "bold")[Analytic Extrapolation · 8×B200 Cluster]],
    [#text(fill: white, weight: "bold")[Audit MACs]],
    [#text(fill: white, weight: "bold")[Est. Prove]],
    [#text(fill: white, weight: "bold")[Est. Cost / Proof]],
    [#text(fill: white, weight: "bold")[% of Serving]],
    [4K context (field-native, $k = 64$)], [15.6B], [0.19 s], [\$0.002 · 0 KV hash], [< 0.001%],
    [128K context (field-native, $k = 64$)], [42.8B], [0.52 s], [\$0.005 · 0 KV hash], [< 0.002%],
    [*1M context (field-native, $k = 64$)*], [*238–495B*], [*2.9–6.0 s*], [\$0.03–\$0.06 · \~450 KB], [*< 0.02%*],
  ),
  caption: [Top section reports live single-GPU RTX 3080 (SM 8.6) measurements under the field-native BabyBear contract, including the end-to-end Qwen2.5-7B-Instruct-FP8-dynamic network run (43 overflow-free $K <= 1024$ Single-FRI blocks, 0 plaintext wire bytes, 100% INT4-cheat rejection and QUIC bond slash in 208 ms). Bottom section reports conservative analytic extrapolations (scaling 64× from the measured full-layer 1.30B MACs/s rate; batched multi-draw Single-FRI proving at \~450 KB / \~35 ms verify is projected rather than yet implemented).]
)

In addition to live hardware testing, the protocol's 23 core economic, causal-freshness, spot-soundness, lease-subsumption, and quorum-intersection theorems have been machine-checked in Lean 4 with zero unproved obligations (_sorry_) and standard axioms only.

// ============================================================================
= 10. Conclusion
// ============================================================================

We have proposed a post-quantum Layer-1 network for private, verifiable neural-network inference. By keeping prompts strictly inside encrypted client-provider tunnels, anchoring freshness to realized token surprisal without modifying user inputs, verifying computation through three-round prime-field spot audits, binding verified work to coin burning under a unified rolling bond, and bootstrapping open-weight storage from Block 1 via Proof-of-Replication, Quod replaces discarded hash puzzles with economically sound, privacy-preserving AI computation — free of trusted setups, external price oracles, and on-chain prompt exposure.

#qed-colophon

// ============================================================================
= References
// ============================================================================

#set text(size: 9.0pt, fill: charcoal)
#set par(leading: 0.56em, spacing: 0.48em)

#enum(
  numbering: "[1]",
  [S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," 2008.],
  [B. E. Diamond and J. Posen, "Succinct Arguments over Towers of Binary Fields," IACR Cryptology ePrint Archive, Report 2023/1784, 2023.],
  [H. Zeilberger, B. Chen, and B. Fisch, "BaseFold: Efficient Field-Agnostic Polynomial Commitment Schemes from Foldable Codes," in *Advances in Cryptology — CRYPTO 2024*, Springer, 2024.],
  [National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)," Federal Information Processing Standards Publication 203 (FIPS 203), August 2024.],
  [National Institute of Standards and Technology, "Stateless Hash-Based Digital Signature Standard (SLH-DSA)," Federal Information Processing Standards Publication 205 (FIPS 205), August 2024.],
  [B. Fisch, "Tight Proofs of Space and Replication," in *Advances in Cryptology — EUROCRYPT 2019*, Springer, 2019.],
  [J. Buchmann, E. Dahmen, and A. Hülsing, "XMSS — A Practical Forward Secure Signature Scheme Based on Minimal Security Assumptions," in *PQCrypto 2011* (RFC 8391), 2011.],
)
