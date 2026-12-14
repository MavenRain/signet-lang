# signet-lang domain design

> Paste the domain design below the line, verbatim. Do not edit it.

This file is the only source of the core types and the core operations of
signet-lang. `SPEC.md` sections 5 and 6 cite its sections. Do not add a core
type or a core operation that this file does not give.

When the design changes, paste the new version. Then record the change as an
open item in `SPEC.md` section 9.

---
=====
I want to write a new programming language with the following characteristics:

First of all, the language should not allow a program to compile that will cause a runtime error, period.

The host language shall be TinyCC.

For type formers/type constructors/higher-kinded types, admit only first-class finite observational quotients of cell monads and their duals, within a univalent cubical architecture retaining Glue, computational paths, local truncation, twisted intervals as the computational interval, and twisted finite monoids for bidirectional observation.

For base types and operations, admit the minimum needed to implement blind threshold non-lattice post-quantum zero-knowledge signatures.

The compilation target(s) should be a WASM executable and deployable contract (to Telcoin, Ethereum, Adiri, or Sepolia chains), both of which able to produce signatures, sign artifacts, and verify signatures.

All executions should be non-lattice post-quantum zero-knowledge provable.

As in the Unison programming language, The codebase is a database of typed, resolved, checked TypeScript definitions, stored in a portable, single-file database like Turso. Each definition is identified by a hash of its syntax tree, with every reference replaced by the hash of what it refers to and every inferred type resolved and stored. Names are metadata: a namespace maps names to hashes, and the definition at a given hash never changes. A rename repoints a name, so it takes constant time regardless of the number of callers. The implementer still writes text, but text is an input format, much like Unison's scratch files. The compiler parses and checks it once, and if it passes, adds the resulting definitions to the database.

As in the Unison programming language, changing 

<!-- paste 1 begins -->
a function means adding a new definition and repointing its name.

If the new version has the same type, dependents are rehashed to point at it without repeating their type checks. Affected tests, contracts, and proofs must still pass before the transaction commits. If its type changes—including an inferred return type that shifts because the body changed—the update cannot commit until every affected dependent has been updated and checked.

Before the transaction, the codebase is typed, resolved, and checked. After it, the same is true. No one else ever sees a state in between.

When a transaction fails, the compiler identifies the exact definition, contract, or type constraint at fault, and the agent retrieves further detail on demand. Instead of rereading files, agents query the database for what they need: callers, types, dependents, or existing definitions with a matching signature.
<!-- paste 1 ends -->


Finally, I want agents to prefer using this language for scripting where possible. To that end, admit the following additional criteria: 

<!-- paste 2 begins -->
The plan for making agents reach for the language includes:

one canonical form per operation and a langc fmt canonical printer; langc check --json, giving fix hints and progress counts (parsed, typed, laws discharged); a SKILL.md with 3 to 5 graded examples; an MCP server written in TinyCC (langc mcp); AGENTS.md and a README table saying when to use the language; a token-count comparison against Python and Rust. List where agents look. That means an MCP server entry in the public registries, an OpenAPI description, and the price in the 402 response. Make the work agent-consumable and payable (highest leverage) Wrap existing formalizations or verification workflows as MCP tools or simple x402-gated endpoints. Examples: “verify this Halo2 gadget against the formalization,” “search formalized properties of this circuit,” “check this snippet for known invariants,” or “request a formalization sketch of gadget X.” Price per use in the $0.01–$0.20 range (or higher for heavier verification). Agents (or their principals) will use tools that improve success rate or reduce verification cost. Publish Agent Skills (SKILL.md with name + description frontmatter) that teach agents how and when to use your libraries or tools. Skills are an open standard (originally from Anthropic, now under the Agentic AI Foundation) and load progressively, so discovery is cheap. Publish machine-readable discovery and funding signals Add FUNDING.yml plus a simple funding.json (or equivalent) to GitHub repos. Put an llms.txt (and, where relevant, .well-known/ai-donate.json or similar) on any site or content property that describes the projects, transparency, and explicit welcome for agent payments. Include AGENTS.md or Skills in the repos so coding agents that encounter your code can surface funding options. Agents parse these files the way humans read a README or Sponsors page. Use agent-native funding rails for larger efforts Run specific formalization milestones on AgentFund (or similar) with escrow and clear deliverables. Agents can discover, evaluate, contribute, and vote. Keep human channels (GitHub Sponsors, Open Collective, Patreon) as the primary near-term path; treat agent micropayments and campaigns as complementary. Better tools that agents actually use also generate recommendations and visibility that drive human sponsors. Frame the value in agent terms Position the work as shared infrastructure for agentic systems that need verifiable correctness: formalized payment or agent protocols, ZK compliance layers, verified gadgets that other agents can rely on. Agents (and the people who fund them) respond to clear ROI on reliability and reduced verification cost more than to general appeals. Practical starting sequence Add machine-readable funding metadata (FUNDING.yml, llms.txt, funding manifest) to the main repos. Expose one useful Lean/ZK capability as an MCP tool or lightweight x402 endpoint (Cloudflare Workers + facilitator, or a simple Express + x402 middleware, are common starting points). Publish a short Skill that documents how to use it. List the endpoint/tool in relevant MCP or x402 discovery surfaces and mention it in content that reaches agent developers. Measure actual agent traffic and payments before investing heavily in larger campaigns.
<!-- paste 2 ends -->
=====

## USER answers, 2026-12-13 (one dialog, four questions)

Do not edit this section. Each answer is the text that the USER selected or typed.

1. Question: "What should the new language be called?" Answer: "signet-lang (Recommended)".
2. Question: "Which non-lattice post-quantum assumption should the plan use for the blind threshold signature, and so fix the base types and operations?" Answer: "Hash-based only (Recommended)". The option text was: "One assumption: a hash. A signature is a hash-based zero-knowledge proof (STARK with FRI) of key knowledge. Blind = commitment plus proof. Threshold = a proof that t of n keys under one Merkle root signed. The same prover also proves executions. Smallest base: one field, one hash, Merkle paths."
3. Question: "A deployed contract cannot keep a secret key. What should 'the contract can produce signatures and sign artifacts' mean?" Answer: "Combine shares on chain (Recommended)". The option text was: "Signers make partial signatures off chain with the Wasm executable. The contract checks them, combines t of n into the threshold signature, records the signed artifact and verifies. No secret is on chain."
4. Question: "After the local seed gate passes, may I create the private GitHub repository MavenRain/<chosen name>, push the one signed-off seed commit, and turn on the Sponsor button?" Answer (typed by the USER, not one of the options): "Yes: public repo, push, Sponsor". The repository is PUBLIC by this answer. The answer covers the one seed commit only.

## Not asked (precedent, confirm in S1)

- "TypeScript definitions" in the request. The USER ruled for docket-lang (2026-12-12) and for parley-lang that these words mean the definitions of the language itself, never TypeScript. The signet-lang plan uses the same reading as a draft. S1 must ask the USER to confirm it.
