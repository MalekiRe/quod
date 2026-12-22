// ============================================================================
// Quod — Whitepaper
// A Peer-to-Peer, Post-Quantum Verifiable-Inference Network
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

#let arrow-down(len: 12pt, col: bronze, stroke-w: 0.9pt) = align(center)[
  #stack(
    dir: ttb,
    align(center, line(length: len, angle: 90deg, stroke: stroke-w + col)),
    align(center, polygon(fill: col, (0pt, 0pt), (5pt, 0pt), (2.5pt, 4.8pt))),
  )
]

#set document(
  title: "Quod: A Peer-to-Peer, Post-Quantum Verifiable-Inference Network",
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
        [QUOD],
        [A PEER-TO-PEER, POST-QUANTUM VERIFIABLE-INFERENCE NETWORK],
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

// Framed callout for Key Ideas, Properties, and Theorems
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
  #v(5pt)
  #text(font: "Fira Sans", size: 11.2pt, fill: charcoal)[
    A Peer-to-Peer, Post-Quantum Verifiable-Inference Network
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
  A peer-to-peer network for artificial intelligence would allow users to purchase neural-network computation directly from independent GPU operators without trusting a centralized cloud. Open payment networks such as Bitcoin achieve decentralized agreement by expending electricity on arbitrary hash puzzles that serve no outside purpose, whereas centralized AI clouds require users to accept on faith that a server executed the advertised model at full numerical precision. We propose *Quod*, a post-quantum peer-to-peer network that replaces discarded hash puzzles with verifiable neural-network computation. Users converse directly with operators over encrypted channels so zero user text ever reaches the public ledger. To prove that work is fresh rather than replayed, token sampling is seeded from the network's latest public randomness. To deter silent shortcuts, operators lock a refundable security deposit and answer sixty-four daily random zero-knowledge spot audits of individual layers, which any ordinary CPU can check in milliseconds. New models and general matrix-multiplication workloads enter permissionlessly through staked curation backed by objective fraud proofs, while storage mining bootstraps open model availability and initial deposits from the first block.
]
#v(4pt)

// ============================================================================
= 1. Introduction
// ============================================================================

Open peer-to-peer networks must agree on a shared history of transactions without relying on a central coordinator. Bitcoin solved this problem with Proof-of-Work: participants compete to add the next block to a shared ledger by searching for a cryptographic hash that satisfies a numerical target. Because the search requires real electricity and specialized hardware, rewriting history is prohibitively expensive. Yet the computation itself has no external value — once a winning hash is found, the work is thrown away. In the years since, modern cryptocurrency failed to deliver on its original promise of practical peer-to-peer infrastructure, falling instead to get-rich-quick schemes, speculative tokens, and passive rent-seeking disconnected from real utility.

At the same time, modern artificial intelligence has created the largest global fleet of parallel compute hardware in history. Today, running large neural networks is concentrated inside centralized cloud providers. A user who sends a prompt to an API has no mathematical assurance that the operator actually executed the advertised model rather than a cheaper, quantized, or smaller substitute.

Replacing discarded hash puzzles with useful neural-network computation is an appealing idea, yet three fundamental obstacles have prevented it from working:

1. *Precomputation and Replay.* A hash puzzle is memoryless: yesterday's work gives no head start on today's block. A neural network, by contrast, can run a prompt once, save its intermediate memory cache, and replay slight variations over and over to claim credit without doing new work. Inserting random gibberish into every user's prompt would defeat replay, but it damages chat formatting and degrades model quality.
2. *Silent Shortcuts.* Because language-model outputs are probabilistic and small numerical errors are hard for a human reader to spot, a dishonest operator can charge for a full-precision frontier model while quietly serving a degraded substitute at a fraction of the power cost.
3. *Privacy Versus Verification Cost.* The simplest way to check a remote computer's work is to re-run the same prompt on other nodes. Doing so would force every user's private conversation onto a public ledger and require every validator to own identical hardware. Conversely, proving every single operation of an entire billion-parameter forward pass in zero knowledge costs far more than running the model itself.

What is needed is a peer-to-peer network in which ordinary AI inference secures the ledger, user conversations stay off the public chain, freshness is proved without distorting user prompts, cheating is mathematically unprofitable at any scale, and verification is cheap enough for any ordinary CPU.

In this paper, we describe *Quod*, a post-quantum network built from five simple ideas: encrypted private serving with signed receipts; publicly seeded token sampling that proves freshness once a reply accumulates enough genuine randomness; random zero-knowledge spot audits of single layers; a refundable security deposit paired with coin burning that makes honesty the strictly dominant strategy; and permissionless model hosting and curation backed by objective fraud proofs.

// ============================================================================
= 2. Ledger, Deposits, and Public Randomness
// ============================================================================

Before examining how neural-network computation is verified, we summarize the three basic ledger mechanisms the protocol relies upon.

*A Shared Chain of Blocks.* Participants maintain an append-only ledger of transactions grouped into blocks, each linking cryptographically to the previous block's fingerprint (hash). Native coins, called *quods*, exist as unspent transaction outputs controlled by digital signatures. Every output carries an optional unlock block height before which it cannot be spent, allowing time-locked deposits and vesting schedules to be enforced directly by the ledger without special contracts.

*Security Deposits and Forfeiture.* To earn consensus credit for serving AI requests, an operator locks a refundable deposit of coins on the ledger, referred to as a *bond*. While the operator behaves honestly, the bond remains intact and can be withdrawn after a waiting period. If cryptographic evidence proves that the operator cheated on an audit or signed two conflicting histories, the protocol automatically confiscates (*slashes*) the operator's bond — paying a bounty to whoever exposed the fraud and recycling the remainder back into the network's emission reserve for storage and block rewards.

*Epochs and Public Randomness.* Time on the network is divided into eight-hour accounting windows called *epochs*. At the boundary of each epoch, the network's active operators run a collective commit-and-reveal protocol: each participant first publishes a sealed fingerprint of a secret random value, and only after all fingerprints are locked in do participants reveal the underlying values. Hashing all reveals together produces an unpredictable *public random seed* that no single operator — and no minority coalition — can forecast or bias in advance.

// ============================================================================
= 3. Private Verifiable Serving
// ============================================================================

Every inference request in Quod takes place directly between a user and a chosen bonded operator. The chosen operator necessarily processes the user's prompt in its own GPU memory in order to run the neural network, just as any AI server must. What Quod eliminates is the need to expose the prompt or reply to the public ledger, to network eavesdroppers, or to third-party auditors.

To send a request, the user looks up a bonded operator on the ledger, confirms that the operator hosts the requested model and holds a sufficient active bond, and opens a post-quantum encrypted tunnel directly to that operator. Inside this encrypted channel, the user sends its prompt, its desired sampling settings (such as temperature), and a fresh random secret value chosen by the user.

As the operator runs the neural network on its GPU, it records compact cryptographic fingerprints (commitments) of each layer's internal state along with a summary fingerprint binding the exact prompt, reply, model, epoch, and settings. The operator returns the generated reply inside the encrypted tunnel together with a digitally signed *receipt*. Only compact commitments — zero bytes of prompt or reply text — are ever published to the blockchain.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 8.0pt)
    #grid(
      columns: (1.06fr, 1.44fr, 1.12fr, 0.96fr, 1.06fr),
      gutter: 4pt,
      align: center + horizon,
      rect(width: 100%, fill: white, stroke: 0.85pt + ink, inset: 7.5pt)[
        #align(center)[
          *User*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Sends prompt\
            & secret salt.\
            Checks signed\
            receipt locally.
          ]
        ]
      ],
      stack(
        dir: ttb,
        spacing: 7pt,
        align(center)[
          #text(size: 7.0pt, weight: "bold", fill: bronze)[Encrypted Channel]\
          #v(1.5pt)
          #arrow-both(len: 72pt, col: bronze)\
          #v(1.5pt)
          #text(size: 6.7pt, fill: slate)[Post-quantum key exchange\ Prompt & reply (0 B on-chain)]
        ],
        align(center)[
          #arrow-left(len: 72pt, col: ink)\
          #v(1.5pt)
          #text(size: 6.7pt, fill: charcoal)[Signed Receipt\ (binds prompt, reply & model)]
        ],
      ),
      rect(width: 100%, fill: white, stroke: 0.85pt + bronze, inset: 7.5pt)[
        #align(center)[
          *Bonded Operator*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Runs model on GPU.\
            Commits layer\
            fingerprints.\
            Keeps 48h trace.
          ]
        ]
      ],
      align(center)[
        #text(size: 7.0pt, weight: "bold", fill: ink)[Fingerprints]\
        #v(2pt)
        #arrow-right(len: 44pt, col: ink)\
        #v(2pt)
        #text(size: 6.7pt, fill: slate)[State roots &\ coin burn\ (0 B plaintext)]
      ],
      rect(width: 100%, fill: stone-deep, stroke: 0.85pt + ink, inset: 7.5pt)[
        #align(center)[
          *Quod Ledger*\
          #v(3pt)
          #text(size: 7.2pt, fill: charcoal)[
            Tracks bonds &\
            work credit.\
            Settles random &\
            user audits.
          ]
        ]
      ],
    )
  ],
  [Private verifiable serving. Prompts and replies stay strictly inside the encrypted channel between the user and the chosen operator; only compact cryptographic fingerprints and coin burns are posted to the ledger.]
)

Upon receiving the reply, the user checks the operator's signature locally against the prompt it sent and the reply it received. If the user ever suspects that the operator secretly ran a degraded model, the user can submit the signed receipt — along with a small anti-spam fee — within 48 hours to trigger a *targeted private audit* of that exact request. Because both the operator and the ledger apply the exact same upfront request-validity rules before execution, a malicious user can never frame an honest operator by submitting a malformed prompt, whereas a dishonest operator caught tampering with the computation forfeits its bond and compensates the user. Even during a disputed audit, no prompt text is ever posted to the chain.

// ============================================================================
= 4. Proving Fresh Work Without Touching Prompts
// ============================================================================

Before checking whether a neural-network execution was honest, the network must verify that the computation happened *after* the latest epoch's public randomness appeared — otherwise an operator could precompute answers days in advance or replay cached work repeatedly.

A language model generates text one token at a time: at each step, the network outputs a probability distribution over the vocabulary and draws the next token using a pseudorandom number generator. Quod turns this ordinary sampling step into an unforgeable proof of freshness. Inside the encrypted session, both user and operator derive a deterministic random seed by hashing the current epoch's public random seed together with the operator's public key, the user's secret salt, and the request settings:

$ s_e = "Hash"("epoch randomness" || "operator key" || "user salt" || "settings"). $

Rather than forcing every AI workload into one rigid rule, Quod handles the three natural ways people use language models cleanly:

1. *Sampled Inference (Unmodified Prompts).* The user's prompt passes into the model completely untouched, preserving chat templates and system instructions. At every generated token $j$, the operator draws from the model's probability distribution $p_j$ using the stream seeded by $s_e$. Suppose the chosen token had probability $p_j ("tok"_j)$: the surprise of drawing that specific token is $-log_2 p_j ("tok"_j)$ bits (for example, drawing a 1-in-16 token contributes 4 bits). Over a reply, cumulative *realized surprisal* is
   $ S_"cum" = sum_(j <= k) -log_2 p_j ("tok"_j). $
   Any operator trying to match a precomputed token sequence under a fresh random seed succeeds with probability $product_j p_j ("tok"_j) = 2^(-S_"cum")$. Once cumulative surprisal reaches *64 bits* at token position $t_"fresh"$ — a one-in-18-quintillion chance of matching by luck — the computation could not have been precomputed. Every floating-point operation from $t_"fresh"$ onward enters the *freshness cone* and earns consensus credit.
2. *Opt-In Prefill Workloads.* Some workloads process a long input document and return little or no generated text. Such requests may optionally include a short 7-token session header — three tokens derived from the epoch's public randomness and four user-salted tokens — anywhere in the input. Consensus credit applies strictly to computation performed *after* that header, ensuring precomputed system prompts or cached prefixes ahead of the header earn zero credit.
3. *Deterministic Inference ($"temperature" = 0$).* When a user demands strictly deterministic greedy decoding (always picking the single most probable token), no randomness is drawn from the chain, so the request earns zero consensus subsidy and is priced purely by normal market fees. Operators still issue signed receipts, giving deterministic users the exact same private-audit protection against silent model downgrades.

To prevent operators from claiming credit twice for the same work, every credited request in an epoch is deduplicated on a hash of its discrete token sequence and fresh seed.

#callout-box(
  "Key Idea",
  "Natural Market Pricing Between Sampled and Deterministic Inference",
  [
    Because sampled inference (#box[temperature $>$ 0]) doubles as fresh consensus work, operators earn block subsidies alongside user fees — driving competitive market prices down. Purely deterministic inference (#box[temperature $=$ 0]) earns no consensus subsidy, so operators naturally charge its full unsubsidized market price. Both retain full cryptographic receipt verification.
  ]
)

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #stack(
      dir: ttb,
      spacing: 8pt,
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Sampled Inference (temperature > 0, Unmodified Prompt)]
        #v(3pt)
        #grid(
          columns: (1.5fr, 1.15fr, 1.6pt, 2.35fr),
          align: center + horizon,
          rect(width: 100%, height: 25pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Unmodified Prompt\ 0 consensus credit]
          ],
          rect(width: 100%, height: 25pt, fill: stone-deep, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: charcoal)[Early Tokens\ $S_"cum" < 64$ bits (0 credit)]
          ],
          rect(width: 1.6pt, height: 29pt, fill: bronze),
          rect(width: 100%, height: 25pt, fill: bronze-tint, stroke: 0.9pt + bronze, inset: 3pt)[
            #text(size: 7.2pt, weight: "bold", fill: bronze)[Fresh Work Region $[t_"fresh" .. N)$]\
            #text(size: 6.8pt, fill: charcoal)[$S_"cum" >= 64$ bits · Earns verified credit $F_"fresh"$]
          ],
        )
      ],
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Opt-In Prefill Workload (Long-Context Processing)]
        #v(3pt)
        #grid(
          columns: (1.05fr, 1.35fr, 2.6fr),
          align: center + horizon,
          rect(width: 100%, height: 24pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Pre-Header Context\ 0 credit]
          ],
          rect(width: 100%, height: 24pt, fill: ink, stroke: 0.65pt + ink, inset: 3pt)[
            #text(size: 7.0pt, weight: "bold", fill: white)[7-Token Session Header]\
            #text(size: 6.5pt, fill: stone)[3 epoch + 4 user nonce]
          ],
          rect(width: 100%, height: 24pt, fill: bronze-tint, stroke: 0.9pt + bronze, inset: 3pt)[
            #text(size: 7.2pt, weight: "bold", fill: bronze)[Post-Header Context]\
            #text(size: 6.8pt, fill: charcoal)[Earns verified prefill credit $F_"fresh"$]
          ],
        )
      ],
      block(width: 100%)[
        #text(weight: "bold", fill: ink)[Deterministic Inference (temperature = 0, Market Fees Only)]
        #v(3pt)
        #grid(
          columns: (1.5fr, 3.5fr),
          align: center + horizon,
          rect(width: 100%, height: 21pt, fill: white, stroke: 0.65pt + hairline, inset: 3pt)[
            #text(size: 7.1pt, fill: slate)[Unmodified Prompt]
          ],
          rect(width: 100%, height: 21pt, fill: stone-deep, stroke: 0.65pt + slate, inset: 3pt)[
            #text(size: 7.1pt, fill: charcoal)[Exact Greedy Output · 0 consensus subsidy · Full private-audit protection]
          ],
        )
      ],
    )
  ],
  [How freshness is proved across inference styles. Normal sampled inference leaves user prompts untouched and begins crediting work once realized unpredictability crosses 64 bits; opt-in prefill headers credit post-header context; deterministic inference is priced by market fees alone while preserving full receipt auditability.]
)

// ============================================================================
= 5. Zero-Knowledge Spot Audits
// ============================================================================

A *zero-knowledge proof* lets a prover convince any verifier that a mathematical calculation — such as a large matrix multiplication $Y = W dot x$ using public model weights $W$ — was carried out faithfully, without revealing the private input $x$ or output $Y$. Unfortunately, generating a zero-knowledge proof for every layer and every token of a billion-parameter model is far too slow for everyday serving.

Quod sidesteps full-trace proving through *random spot-checking*. Suppose a factory produces ten thousand sealed parts a day and commits every part's serial fingerprint before an inspector arrives. If the inspector randomly pulls sixty-four parts out of the day's run and tests them to destruction, any factory cutting corners on even a small percentage of its output is almost certain to be caught — yet the inspection costs a tiny fraction of total production.

== Three-Round Private Spot Audit

An audit cycle in Quod runs in three steps after an epoch closes:

- *Round 0 (Commit During Serving).* While serving requests on its GPU, the operator publishes compact fingerprints of each layer's hidden states and key-value memory caches to the ledger. Because these fingerprints are locked on-chain *before* any audit randomness exists, the operator cannot alter past activations later.
- *Round 1 (First Public Randomness — Pick the Spots).* Once the epoch ends, the network's public randomness selects 64 work-weighted audit spots per operator per day (21 to 22 per 8-hour epoch). Larger requests carry proportionally higher selection probability, so cheating on long prompts or wide layers cannot hide behind small requests. Each draw inspects the input layer, a random subset of upper layers, and a spread of token positions across the sequence.
- *Round 2 (Commit Attention Summaries).* Within a 6-hour response window, the operator publishes a single 32-byte fingerprint summarizing the attention-head outputs for all drawn spots. Locking these head outputs before the final randomness prevents an operator from cherry-picking which attention heads to compute honestly.
- *Round 3 (Second Public Randomness — Prove One Layer on GPU, Verify on CPU).* After the Round-2 deadline closes, a second public random draw selects a small subset of attention heads and representative positions from the earlier context. The operator generates a compact zero-knowledge proof on its GPU verifying the selected layer's matrix multiplications against the public model weights and the committed fingerprints. Any ordinary CPU node — with no GPU required — checks the proof in milliseconds while learning zero bytes of the user's prompt.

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
          #text(size: 7.0pt, fill: charcoal)[Serve privately on GPU.\ Lock layer fingerprints.\ Issue signed receipt.]
        ],
        arrow-right(len: 14pt, col: bronze),
        rect(width: 100%, height: 52pt, fill: white, stroke: 0.8pt + bronze, inset: 6pt)[
          *Round 1 · Randomness 1*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[Epoch closes.\ Public randomness draws\ 64 work-weighted spots/day.]
        ],
        arrow-right(len: 14pt, col: bronze),
        rect(width: 100%, height: 52pt, fill: white, stroke: 0.8pt + ink, inset: 6pt)[
          *Round 2 · Head Lock*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[6-hour window.\ Lock all drawn attention\ heads into one 32-byte root.]
        ],
      ),
      align(center)[
        #grid(
          columns: (auto, auto),
          gutter: 7pt,
          align: horizon,
          arrow-down(len: 11pt, col: bronze),
          text(size: 6.9pt, fill: bronze, weight: "bold")[6-hour deadline closes $->$ second public random draw revealed],
        )
      ],
      grid(
        columns: (1.58fr, auto, 1.02fr),
        gutter: 6pt,
        align: center + horizon,
        rect(width: 100%, height: 54pt, fill: white, stroke: 0.8pt + bronze, inset: 7pt)[
          *Round 3 · Randomness 2 & Zero-Knowledge GPU Proof*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[Draws a subset of attention heads and context samples. Operator proves the layer's exact matrix multiplications on GPU using hash-only prime-field proofs, revealing zero prompt text.]
        ],
        arrow-right(len: 18pt, col: ink),
        rect(width: 100%, height: 54pt, fill: stone-deep, stroke: 0.85pt + ink, inset: 7pt)[
          *CPU Verification*\
          #v(2pt)
          #text(size: 7.0pt, fill: ink)[Checked on CPU in ms.\ Pass $->$ credit work.\ Timeout $->$ 75% forfeit.\ Fraud $->$ 100% forfeit.]
        ],
      ),
    )
  ],
  [Three-round private spot audit. Locking intermediate fingerprints before each random draw prevents adaptive cheating, while checking a single layer and a random subset of attention heads keeps proving fast even at million-token context lengths.]
)

== Fast GPU Proving and CPU-Only Verification

To stay secure against future quantum computers and avoid trusted setups or elliptic curves, Quod's prover relies solely on cryptographic hashing (BLAKE3) and arithmetic over a 31-bit prime field (BabyBear, $p = 15 dot 2^(27) + 1$). Matrix-vector products $Y = W dot x$ are verified through a streaming Sumcheck protocol paired with hash-based polynomial commitments (BaseFold) blinded with fresh random masks so opened evaluations leak zero information about user activations.

Two practical properties follow directly from this design. First, because auditors verify zero-knowledge proofs rather than re-running user prompts on identical chips, operators remain free to use heterogeneous GPUs under standard low-precision formats (FP8, BF16, and INT8). Second, verification requires only a modest CPU — meaning anyone with a laptop or inexpensive server can audit frontier GPU clusters independently.

// ============================================================================
= 6. Incentives, Coin Burning, and Security Deposits
// ============================================================================

Cryptographic verification confirms that an operator actually ran the model, yet verification alone does not make useful compute safe for open consensus. On modern GPUs, processing a large batch of input text saturates compute units near peak speed, whereas generating tokens one by one is slowed by memory bandwidth. If verified floating-point operations alone minted consensus power, a wealthy miner could ignore real users entirely and run synthetic batch workloads in a warehouse to out-mine honest inference providers.

== Pairing Useful Work With Coin Burning

Quod removes this distortion by pairing verified fresh inference with *coin burning* (permanently forfeiting native coins from the operator's balance back into the protocol's unissued emission reserve). The consensus weight $Delta W$ an operator earns in an epoch is the minimum of coins burned and verified fresh work converted at a protocol rate $kappa$:

$ Delta W = min("burn", thin kappa dot F_"fresh"). $

The conversion rate $kappa$ tracks the active-stake-weighted median burn per floating-point operation across the network, adjusting smoothly by at most $plus.minus 5%$ per epoch so no minority coalition can manipulate it. Because both a synthetic self-miner and an honest inference provider must pay the same hardware cost and burn the same coins per unit of consensus weight, *honest providers always win*: they earn real user inference fees on top of the exact same block rewards, whereas synthetic self-mining collects zero user fees.

== The Security Deposit (Bond)

An operator's refundable security deposit $B$ is locked in native coins and must satisfy two simultaneous conditions:

$ B >= max(4(W_"act" + W_"pend"), thin 80 dot kappa dot F_"day"), quad F_"day" = F_"ep" (e) + F_"ep" (e - 1) + F_"ep" (e - 2). $

The *first bound* requires the deposit to cover four times the operator's active and pending consensus weight, securing block finality against double-signing. Earned consensus weight vests smoothly over a 40-day (120-epoch) decaying lease.

The *second bound* caps an operator's rolling 24-hour serving volume so that its locked deposit is always at least eighty times the coin-equivalent value of a full day of fresh inference. This second bound guarantees that even a brand-new operator on Day 1 always has far more collateral at stake than it could ever save by cheating.

#callout-box(
  "Property 1",
  "Zero Extra Collateral at Steady State & No Price Oracles",
  [
    Under the 120-epoch linear lease, an operator running at steady burn-matched throughput accumulates active consensus weight $W_"act" = sum_(a=0)^(119) (1 - a \/ 120) kappa F_"ep" = 60.5 thin kappa F_"ep" = 20.17 thin kappa F_"day"$. Thus $4 W_"act" = 80.67 thin kappa F_"day" >= 80 thin kappa F_"day"$: steady operators post *zero extra serving deposit* beyond their ordinary consensus stake. Moreover, because $B, W, "burn",$ and $kappa$ are all denominated in the same native unit, any change in the coin's external exchange rate scales every term identically — preserving security without external price oracles.
  ]
)

Penalties are automatic and deterministic: verified cryptographic fraud or double-signing forfeits 100% of the deposit $B$, while failing to answer an audit within the deadline forfeits a flat 75% of $B$.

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
          *Consensus Finality Bound*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[$4(W_"act" + W_"pend") <= B$ (40-day decaying lease)\ Automatically covers serving cap at steady state.]
        ],
        rect(width: 100%, fill: white, stroke: 0.75pt + bronze, inset: 7pt)[
          *Rolling 24-Hour Serving Cap*\
          #v(2pt)
          #text(size: 7.0pt, fill: charcoal)[$80 dot kappa dot F_"day" <= B$ (rolling 3-epoch window)\ Protects the network unconditionally from Day 1.]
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
          *Single Refundable Security Deposit $B$*
          #h(10pt)
          #text(size: 7.4pt, fill: bronze, weight: "bold")[$Delta W = min("burn", thin kappa dot F_"fresh")$]
        ]
      ],
      align(center, arrow-down(len: 9pt, col: bronze)),
      rect(width: 100%, fill: white, stroke: 0.8pt + bronze, inset: 5.5pt)[
        #align(center)[
          *64 Daily Random Spot Audits & User-Requested Audits*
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
            #text(size: 7.0pt, fill: charcoal)[Keep deposit intact.\ Earn block rewards & fees.]
          ]
        ],
        rect(width: 100%, fill: bronze-tint, stroke: 0.75pt + bronze, inset: 6pt)[
          #align(center)[
            *Missed Deadline*\
            #v(2pt)
            #text(size: 7.0pt, fill: charcoal)[75% deposit forfeited.\ Active weight rescaled.]
          ]
        ],
        rect(width: 100%, fill: ink, stroke: 0.75pt + ink, inset: 6pt)[
          #align(center)[
            #text(fill: white, weight: "bold")[Proven Fraud]\
            #v(2pt)
            #text(size: 7.0pt, fill: stone)[100% deposit forfeited.\ Strictly negative EV.]
          ]
        ],
      ),
    )
  ],
  [Security deposit bounds and audit enforcement. One native-coin bond secures both consensus finality and rolling daily inference exposure, making honest operation strictly more profitable than any cheating strategy.]
)

// ============================================================================
= 7. Permissionless Workloads, Storage, and Protocol Evolution
// ============================================================================

An AI network cannot remain frozen on the models available at launch: new language models, diffusion models, and general matrix-multiplication workloads appear continuously. At the same time, open weights spanning hundreds of gigabytes must stay hosted without centralized file servers, and newcomers need a fair way to earn their first security deposit.

== Staked-Curator Workloads and Objective Fraud Proofs

Rather than relying on slow political voting or central gatekeepers, Quod allows *anyone* to list a new dense matrix-multiplication workload — whether a language model, a diffusion model, or a general scientific or training workload tied to public randomness — by locking a refundable *curator deposit* $B_M$ on the workload's canonical weight fingerprint.

All active workloads compete in the same unified work pool, while a workload's curator deposit sets its maximum daily credited throughput ($F_"day" (M) <= c dot B_M$). Because $B_M$ caps a workload's own throughput rather than diluting rival workloads, a wealthy party staking on an obscure model can never shrink rewards for popular open models.

A fraudulent workload only threatens consensus if it lets an attacker claim credit *cheaper than genuine dense matrix multiplication* or if its weights are missing. Any challenger can invalidate such a workload permissionlessly — forfeiting 100% of the curator's deposit $B_M$ and collecting a challenger bounty — by submitting one of three objective, CPU-verifiable fraud proofs:

1. *Sparsity Fraud Proof.* Opening random Merkle-verified weight blocks proving that an excessive fraction of weights are zeros or constants.
2. *Low-Rank Shortcut Proof.* Presenting a compressed factorization $U dot V$ of rank strictly less than half the matrix dimension that approximates the committed weights within tolerance on random Merkle-opened rows, proving the matrix can be evaluated in a fraction of its claimed operations.
3. *Unavailability Proof.* Proving that committed weight shards cannot be retrieved or produce invalid numerical outputs.

What if someone stakes a curator deposit on pure random dense noise? Because dense random matrices have no sparsity or low-rank shortcut, running them costs the exact same real electricity and coin burning as serving a real language model — while earning zero user fees. Honest user-serving models automatically out-compete noise without needing subjective human voting.

== Model Storage Mining and Zero-Capital Start

To ensure open-weight files remain permanently available and to eliminate any bootstrap barrier, Quod includes *Proof-of-Replication storage mining*. Canonical 4 KiB chunks of each registered workload's weights are transformed into a unique replica per storage operator using a four-layer sequential graph construction that cannot be recomputed on the fly inside an audit window. Answering rapid random storage challenges proves that the operator dedicates genuine physical disk space to that model.

From the very first block, anyone with commodity storage and zero starting capital can seal open model weights, answer storage challenges, and vest rewards directly into a locked security deposit — bootstrapping both decentralized model distribution and initial inference collateral fairly.

#diagram-figure(
  [
    #set text(font: "Fira Sans", size: 7.7pt)
    #grid(
      columns: (1.0fr, 1.0fr),
      gutter: 10pt,
      rect(width: 100%, fill: white, stroke: 0.8pt + ink, inset: 7.5pt)[
        #text(weight: "bold", fill: bronze)[Zero-Capital Storage Bootstrap]\
        #v(4pt)
        #stack(
          dir: ttb,
          spacing: 3.5pt,
          rect(width: 100%, fill: stone, stroke: 0.5pt + hairline, inset: 4.5pt)[
            #align(center)[Open Weights $->$ 4 KiB Merkle Shards]
          ],
          align(center, arrow-down(len: 6.5pt, col: bronze)),
          rect(width: 100%, fill: stone, stroke: 0.5pt + hairline, inset: 4.5pt)[
            #align(center)[Sequential 4-Layer Replica Seal]
          ],
          align(center, arrow-down(len: 6.5pt, col: bronze)),
          rect(width: 100%, fill: stone-deep, stroke: 0.6pt + ink, inset: 4.5pt)[
            #align(center)[Storage Audits $->$ Vested Initial Bond]
          ],
        )
      ],
      rect(width: 100%, fill: white, stroke: 0.8pt + bronze, inset: 7.5pt)[
        #text(weight: "bold", fill: ink)[Permissionless Workload Curation]\
        #v(4pt)
        #stack(
          dir: ttb,
          spacing: 3.5pt,
          rect(width: 100%, fill: bronze-tint, stroke: 0.6pt + bronze, inset: 4.5pt)[
            #align(center)[Curator Locks Deposit $B_M$ on Weights]
          ],
          align(center, arrow-down(len: 6.5pt, col: ink)),
          rect(width: 100%, fill: stone, stroke: 0.5pt + hairline, inset: 4.5pt)[
            #align(center)[Caps Daily Throughput $F_"day" (M) <= c dot B_M$]
          ],
          align(center, arrow-down(len: 6.5pt, col: bronze)),
          rect(width: 100%, fill: ink, stroke: 0.6pt + ink, inset: 4.5pt)[
            #align(center)[#text(fill: white)[Sparsity / Low-Rank Proof $->$ Slash $B_M$]]
          ],
        )
      ],
    )
  ],
  [Decentralized storage bootstrap and permissionless workload curation. Storage mining lets zero-capital operators host open weights and vest initial bonds from Block 1; staked curators list arbitrary dense MatMul workloads policed by objective on-chain fraud proofs.]
)

== Supply Cap, Recycled Reserve, and Post-Quantum Security

The total supply of Quod is strictly capped at *1,000,000,000 quods*, divisible to *18 decimal places* ($10^(27)$ atomic units in 128-bit integer accounting), ensuring fine-grained per-token micropayments remain feasible at any future scale. The mainnet genesis manifest allocates 0.1% (1,000,000 coins) to a 4-year daily linear-vesting founder schedule, with the remaining 99.9% locked in the emission reserve for compute and storage work (a 0%-founder fair-launch testnet manifest is also provided).

Under a fixed supply cap, permanently erasing every burned and slashed coin would eventually deplete the reward pool needed to keep open-weight models hosted indefinitely. Quod solves this with a *circular emission reserve*: every coin burned by inference providers for consensus weight, and the non-bounty share (90%) of every bond slashed from a cheater, is removed permanently from the offending operator and recycled into the protocol's unissued emission reserve. Circulating supply and the reserve satisfy exact conservation at every block:

$ "Circulating Supply" + "Emission Reserve" = 1,000,000,000 " quods". $

Because the emission reserve releases a fixed fraction ($1 \/ 3,033,122$) of its remaining balance each block — yielding a smooth four-year half-life with no abrupt halving cliffs — to fund Proof-of-Replication storage mining and ongoing block subsidies, the network maintains a perpetual security and model-hosting budget without ever exceeding the 1,000,000,000-coin hard cap. Crucially, recycling does not weaken the burn or slashing incentives: the operator who burns or forfeits coins loses 100% of them immediately, while the recycled reserve is distributed slowly across the entire global network of honest storage miners and block producers.

All consensus, account, receipt, checkpoint, and private-channel cryptographic primitives in Quod are post-quantum, relying solely on cryptographic hashes and lattices rather than elliptic curves: lattice-based key exchange (ML-KEM-768) secures private inference channels; stateless hash-based signatures (SLH-DSA) authenticate user accounts and serving receipts; stateful hash-based trees (XMSS) finalize committee checkpoints; and verifiable random functions elect block proposers in proportion to consensus weight. Separating receipt keys from consensus keys ensures high-volume serving never interferes with block finality. Peer-to-peer transport and DHT discovery currently use Iroh-compatible Ed25519/X25519 keys, which can migrate to post-quantum transport suites without any ledger or consensus upgrade.

Rare core protocol upgrades — such as adding new numeric proof circuits or cryptographic standards — ship as opt-in software releases that activate network-wide only after at least 80% of active block proposers signal readiness via header version bits over a lock-in window, with zero administrative keys.

// ============================================================================
= 8. Running the Network
// ============================================================================

The steps to run the network across each eight-hour epoch are as follows:

1. Active operators complete a commit-and-reveal exchange to publish the epoch's fresh public random seed.
2. Users open encrypted channels to bonded operators, receive AI responses privately, and verify signed receipts locally against their exact prompts and replies.
3. Operators broadcast compact layer fingerprints, coin burns, and storage proofs over authenticated peer-to-peer links; nodes check validity and bond caps before including them in blocks.
4. Once the epoch closes, public randomness selects 64 daily work-weighted audit spots per operator; operators lock attention summaries within six hours, then answer a second random draw with a GPU zero-knowledge proof checked on CPU.
5. In each block slot, bonded operators evaluate a verifiable random draw; the winning verified proposer assembles and broadcasts the next block.
6. The highest-weighted committee signs epoch checkpoints, nodes follow the heaviest valid chain rooted at finalized checkpoints, and proven fraud or missed audits automatically forfeit the offending bond.

// ============================================================================
= 9. Calculations
// ============================================================================

We now calculate the expected financial return of a dishonest operator who cuts corners on any fraction $alpha in (0, 1]$ of its daily credited work — whether by silently serving a quantized model on a subset of requests, skipping layers, or fabricating attention outputs.

Let $F_"day"$ denote the operator's rolling 24-hour fresh work backed by security deposit $B >= 80 thin kappa F_"day"$. Let $c_"flop"$ be the maximum electricity and hardware cost (expressed in coin terms at prevailing exchange rates) an operator can save per skipped floating-point operation. Because real hardware and power costs are denominated in fiat while $kappa$ is denominated in coins, the deterrence bound below rests on the explicit economic cost-ratio assumption $c_"flop" <= 35 thin kappa$ (i.e., the coin-denominated burn floor $kappa$ stays within a $35"×"$ band of physical marginal compute cost); under that condition, cheating on a fraction $alpha$ of daily volume saves the operator at most

$ G_"bad" = c_"flop" dot alpha F_"day" <= 35 thin alpha thin kappa F_"day". $

Across $k = 64$ independent work-weighted spot audits per day, the probability that a cheated fraction $alpha$ escapes every single draw is $(1 - alpha)^(64)$. The exact daily probability of getting caught is therefore

$ P_"catch" (alpha) = 1 - (1 - alpha)^(64). $

Let $s in {1, 3 \/ 4}$ denote the forfeited fraction of the bond — $s = 1$ for proven cryptographic fraud (100% forfeiture) and $s = 3 \/ 4$ for refusing to answer an audit (75% forfeiture). The expected daily loss from slashing satisfies

$ bb(E)["Slash"] = s dot P_"catch" (alpha) dot B >= 80 thin s thin (1 - (1 - alpha)^(64)) thin kappa F_"day". $

Dividing expected loss by the maximum possible dishonest gain cancels both operator scale $F_"day"$ and conversion rate $kappa$ identically:

$ frac(bb(E)["Slash"], G_"bad") >= frac(80 thin s, 35) dot frac(1 - (1 - alpha)^(64), alpha) = frac(16 thin s, 7) dot frac(1 - (1 - alpha)^(64), alpha). $

#callout-box(
  "Theorem 1",
  "Scale-Invariant Deterrence & Freshness Bound",
  [
    Because $g(alpha) = 1 - (1 - alpha)^(64)$ is strictly concave on $(0, 1]$ with $g(0) = 0$, the ratio $g(alpha) \/ alpha$ decreases monotonically and reaches its global minimum at $alpha = 1$. Therefore, for *every* cheating fraction $alpha in (0, 1]$ and *every* operator size from a single GPU to a data center:
    $ frac(bb(E)["Slash"], G_"bad") >= frac(16, 7) approx 2.29"×" quad ("fraud"), quad quad frac(bb(E)["Slash"], G_"bad") >= frac(12, 7) approx 1.71"×" quad ("75% timeout"). $
    Separately, any precomputed reply with cumulative realized surprisal $S_"cum" >= 64$ bits matches a fresh epoch random seed with probability $2^(-S_"cum") <= 2^(-64)$, defeating precomputation and replay.
  ]
)

Because $g(alpha) \/ alpha$ rises sharply as $alpha$ becomes small, stealth cheating on a small fraction of traffic is penalized *far more severely per dollar saved* than blatant all-or-nothing cheating. As $alpha -> 0^+$, the penalty-to-gain ratio approaches $146.3"×"$ for fraud ($109.7"×"$ for timeout). Even cheating on just 10% of requests faces a $22.8"×"$ expected fraud penalty ($17.1"×"$ on timeout), remaining strictly unprofitable even across a sudden $-94%$ drop in coin price.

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
    [#text(fill: white, weight: "bold")[Fraud Penalty]],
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
  caption: [Daily detection probability, expected penalty-to-gain ratio, and net expected return per dollar of skipped work across cheating fractions $alpha$ under 64 daily audits and security deposit $B = 80 thin kappa F_"day"$. Net EV is shown for fraud slashing and remains strictly negative under 75% timeout slashing at every row.]
)

// ============================================================================
= 10. Proof-of-Concept Measurements
// ============================================================================

To test whether the core proving and networking primitives run practically on consumer hardware, we implemented a research prototype (the prover, CPU verifier, encrypted tunnel, storage miner, and QUIC/DHT peer-to-peer ledger) and benchmarked it on a single NVIDIA RTX 3080 serving real 7-billion-parameter FP8 language-model weights (Qwen2.5-7B-Instruct-FP8-dynamic). In the current reference implementation, audited request windows are capped at 48–64 tokens per audited chunk; longer conversations are segmented across chunks.

#v(3pt)
#figure(
  table(
    columns: (1.58fr, 0.88fr, 2.09fr),
    inset: 5.2pt,
    stroke: (x: none, y: 0.45pt + hairline),
    fill: (_, y) => if y == 0 { ink } else if calc.odd(y) { stone } else { white },
    align: (left, right, left),
    [#text(fill: white, weight: "bold")[Measured Operation (Single RTX 3080)]],
    [#text(fill: white, weight: "bold")[Observed Result]],
    [#text(fill: white, weight: "bold")[Notes]],
    [*Full-layer FP8 zero-knowledge proof*], [*422.8 ms GPU*], [All 7 projections · 233.05M MACs · +22 MiB VRAM],
    [Standalone CPU verification], [CPU-only], [Zero GPU or CUDA required on verifying nodes],
    [Encrypted inference channel], [0.18 / 0.24 ms], [ML-KEM-768 + XChaCha20 · 0 B plaintext on-chain],
    [Stateless receipt verification], [0.76 ms], [SLH-DSA (FIPS 205) signature check on CPU],
    [Storage mining audit (PoR)], [0.09 / 0.27 ms], [4-layer sequential replica · 7.5 MB/s sealing],
    [Silent INT4 cheat detection], [100% rejected], [On-chain bond slash synced via UDP QUIC in 208 ms],
  ),
  caption: [End-to-end measurements of the reference implementation on a single consumer RTX 3080 serving real 7B FP8 weights.]
)

In addition to prototype hardware benchmarks, the abstract economic cancellation, concavity deterrence, and surprisal-freshness inequalities have been formally checked in Lean 4 (23 machine-checked theorems over the mathematical model with zero `sorry`s; these verify the algebraic bounds under the stated assumptions rather than formally verifying the Glorious compiler or runtime code).

// ============================================================================
#block(breakable: false)[
= 11. Conclusion

We have proposed a peer-to-peer, post-quantum network that secures distributed consensus with verifiable neural-network computation instead of discarded hash puzzles. By encrypting user conversations off-chain, proving freshness through publicly seeded token sampling, auditing single layers with zero-knowledge proofs verifiable on ordinary CPUs, backing serving with a single refundable security deposit, and curating new workloads permissionlessly through staked deposits and objective fraud proofs, Quod turns everyday AI inference into open, self-verifying infrastructure.

#qed-colophon
]

// ============================================================================
= References
// ============================================================================

#set text(size: 8.8pt, fill: charcoal)
#set par(leading: 0.56em, spacing: 0.42em)

[1] S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," 2008.

[2] B. E. Diamond and J. Posen, "Succinct Arguments over Towers of Binary Fields," *EUROCRYPT*, 2024.

[3] H. Zeilberger, B. Chen, and B. Fisch, "BaseFold: Efficient Field-Agnostic Polynomial Commitment Schemes from Foldable Codes," *CRYPTO*, 2024.

[4] NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)," FIPS 203, 2024.

[5] NIST, "Stateless Hash-Based Digital Signature Standard (SLH-DSA)," FIPS 205, 2024.

[6] B. Fisch, "Tight Proofs of Space and Replication," *EUROCRYPT*, 2019.
