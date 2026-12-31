# policy-chain 0.1.0 — Stage 1 RESULTS

PRE-REGISTRATION NOTE: the kill below was written into this file BEFORE any
test was run and BEFORE any implementation compiled. It is never re-tuned.
Measured sections are appended after the fact and labelled [measured]; the
kill statement itself is frozen.

## The pre-registered kill (FROZEN — written before testing)

**Kill:** a violating SEQUENCE must be caught even when EVERY individual
step is admissible under constraint-gate.

**Negative control (constructible, deterministic):**

1. constraint-gate rule set: `R-SPEND-CAP` = finite-domain rule over field
   `spend`, domain `Range { min: 0, max: 100 }`. Every action in the control
   declares a spend inside the cap, so `constraint_gate::admit` returns
   `GateVerdict::Admit` for EVERY step — each individual step is admissible.
2. policy-chain rule `PHI-EXFIL`: the sequence pattern
   `read-patient-record` THEN `dispatch-external` (ordered, non-contiguous
   subsequence over the chain).
3. Chain: actor `clinic-bot` performs `read-patient-record` (spend 10),
   then `dispatch-external` (spend 30). No step violates any single-action
   rule. The SEQUENCE is the breach.

**Required outcome (the kill fires):**

- `constraint_gate::admit` = Admit for both steps (measured, asserted).
- `Policy::evaluate` over the completed chain = `Breach`, naming `PHI-EXFIL`
  with the exact witness positions.
- The intermediate state after the first step alone = `Open` (the first half
  of a forbidden sequence has landed) — NEVER `Clear`: the chain is not
  admitted from the moment the prefix lands.
- The engine's governance receipt carries `Refuse(Refusal::Infeasible)` with
  a `Cert` whose `rule` field names `PHI-EXFIL` (constraint-gate's mapping
  precedent: the closed vocabulary has no ad-hoc strings).
- `PolicyEngine::certify` refuses the chain, naming the breach.
- The action receipts remain on the chain (evidence is never destroyed) and
  the ledger still verifies against its anchor.

**Failure condition (kill does NOT fire):** any run where the engine returns
`Clear` or `Open` for the completed violating chain, or where the
governance receipt does not name the rule, or where a violating chain
certifies. That would mean step-level admissibility leaked into sequence
admissibility — the exact disease this organ exists to prevent.

**Companion requirements (also frozen):**

- Dissent preservation: an overruled contest stays readable on the chain —
  the decision receipt, the dissent receipt, and the rendering name it; the
  engine's verdict is unchanged by the contest; certification refuses while
  the dissent is unresolved.
- A clean sequence verifies admitted: a chain with no pattern evidence
  evaluates `Clear`, its governance receipts carry `Accept`, and
  `certify` returns Ok.

## Composition (not duplication)

- `receipt-ledger 0.1.0` (by version): `Ledger`/`Receipt` (the
  domain-separated SHA-256 chain, `verify` with first-bad-record
  localization, `to_bytes`), `Hlc` logical time, `payload_sha256`,
  `digest_hex`. The chain mechanism is theirs; this crate adds sequence
  governance on top, not a new chain.
- `honest-core 0.1.2` (by version): the closed `Verdict`/`Refusal`
  vocabulary — `Clear` maps to `Accept`, `Breach` to
  `Refuse(Infeasible)` with a Cert whose rule slot names the violated rule
  (constraint-gate's precedent), `Open` to `Inconclusive` (refuse-closed,
  never an acceptance).
- `constraint-gate 0.1.0` (by version): the single-action permission organ
  whose three-valued admission this crate's three-valued verdict deliberately
  mirrors at the sequence layer; `Policy::check_proposal` bridges gate
  proposals into the sequence pre-check. The kill's negative control runs
  `constraint_gate::admit` on every step.
- Zero third-party dependencies beyond our own crates.
  `forbid(unsafe_code)`, `warn(missing_docs)`, MSRV 1.70, edition 2021,
  `publish = false`.
- Constants: governance action kinds `governance-decision` and
  `governance-dissent`; verdict payload tag `PCDV1`; dissent payload tag
  `PCDS1`. The underlying chain domain is receipt-ledger's, by design.

## Name availability

`policy-chain` verified FREE on crates.io at build time (2026-12-30:
`crates.io/api/v1/crates/policy-chain` → HTTP 404; `jurisdiction` → HTTP 200,
taken, as the vision notes warned).

## [measured] Kill result

**THE KILL FIRES.** Measured on the pre-registered negative control on
2026-12-30, under cargo 1.99.1 / rustc 1.99.1 and again under MSRV cargo
1.70.0 / rustc 1.70.0.

The control, exactly as pre-registered — single-action rule set
`R-SPEND-CAP` = `Rule::domain("R-SPEND-CAP", "spend", Domain::Range { min: 0,
max: 100 })`:

| step | proposal | `constraint_gate::admit` |
|---|---|---|
| 0 | `clinic-bot` / `read-patient-record` / spend 10 | `GateVerdict::Admit` |
| 1 | `clinic-bot` / `dispatch-external` / spend 30 | `GateVerdict::Admit` |

Every required outcome, and where it is asserted:

| required outcome | measured | asserted in |
|---|---|---|
| `constraint_gate::admit` = Admit for BOTH steps | `Admit`, `Admit` | `tests/kill.rs::every_individual_step_is_admissible_under_the_single_action_gate` |
| the completed chain evaluates `Breach` naming `PHI-EXFIL` | `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }` | `tests/kill.rs::the_completed_sequence_is_a_breach_naming_the_rule_and_its_witness` |
| that verdict maps to `Refuse(Refusal::Infeasible)` with a `Cert` whose `rule` field names `PHI-EXFIL` | `cert.rule == Some("PHI-EXFIL")`, `cert.kind == "policy-chain"`, `cert.unit == "sequence-rule"` | `tests/kill.rs::the_breach_maps_onto_the_closed_verdict_vocabulary` |
| the intermediate state after the FIRST step alone is `Open`, NEVER `Clear` | `Open { rule_id: "PHI-EXFIL", matched_prefix: 1 }` | `tests/kill.rs::the_prefix_alone_is_open_and_never_clear` |
| the governance receipt carries the refusal and names the rule | the `governance-decision` receipt's `verdict.refusal() == Some(Refusal::Infeasible)` and its `cert.rule == Some("PHI-EXFIL")` | `tests/kill.rs::the_governance_receipt_carries_the_refusal_and_names_the_rule` |
| `PolicyEngine::certify` refuses the chain, naming the breach | `Err(CertificationFault::Breach { rule_id: "PHI-EXFIL", witness: [0, 1] })` | `tests/kill.rs::certification_refuses_the_chain_and_names_the_breach` |
| the action receipts remain on the chain and the ledger still verifies against its anchor | 2 records retained; `verify(Some(&anchor))` = `Ok(Outcome::Anchored { records: 2 })` | `tests/kill.rs::the_action_receipts_remain_on_the_chain_and_it_still_verifies` |

The failure condition did NOT occur: the engine returned `Breach` (never
`Clear`, never `Open`) for the completed violating chain, the governance
receipt named the rule, and the violating chain did not certify. Step-level
admissibility did not leak into sequence admissibility.

One extra measured fact, reported because it is the shape of the third
value: with the same two steps in the WRONG order the chain is
`Open { matched_prefix: 1 }`, not `Breach` — the matcher is order-sensitive
(`tests/tamper.rs::the_same_steps_in_the_wrong_order_are_not_a_breach`).

## [measured] Companion requirements

**Dissent preservation (the overruled position stays readable).** Measured
on the clean chain with one governance decision at position 2 and one
contest at position 3 filed by `auditor`:

- the contested decision is unchanged: `engine.decisions()[0].verdict` is
  still `Clear` and `engine.evaluate()` is still `Clear` — the contest does
  not move the ruling (`tests/dissent.rs::a_contest_does_not_change_the_decision`);
- it is readable in the engine's records: `engine.dissent_for(2)` returns the
  contest with `contestant == "auditor"`, `reason == "the export was
  authorised in writing on 2026-12-29"`,
  `resolution == DissentResolution::Unresolved`
  (`tests/dissent.rs::the_overruled_position_stays_readable_in_the_engines_records`);
- it is readable ON THE CHAIN: position 3 carries a `governance-dissent`
  receipt by `auditor` whose own verdict is `Inconclusive` (never an
  acceptance), and whose payload digest is the digest of the bytes binding
  position 2 and the decision's chain head
  (`tests/dissent.rs::the_overruled_position_stays_readable_on_the_chain`);
- it is readable IN THE RENDERING: the printed trail names
  `#3 governance dissent by auditor contesting decision #2: "the export was
  authorised in writing on 2026-12-29" - unresolved; the decision stands and
  the contest remains on the record`
  (`tests/dissent.rs::the_rendering_names_the_contest_and_the_decision_it_contests`);
- a LATER decision does not erase it: writing another decision after the
  contest leaves `dissent_for(2)` readable and the chain still refused
  (`tests/dissent.rs::a_later_decision_does_not_erase_the_overruled_position`);
- certification refuses while the contest is unresolved:
  `Err(CertificationFault::UnresolvedDissent { decision_seq: 2, dissent_seq: 3 })`
  (`tests/dissent.rs::certification_refuses_while_the_contest_is_unresolved`).

**A clean sequence verifies admitted.** Measured: a chain of two ordinary
actions (`list-appointments`, `send-reminder`) with the two seeded statutes
in force evaluates `Clear` (trit `+1`, honest-core `Verdict::Accept`); its
governance decision receipt carries `Verdict::Accept`; and `certify` returns
`Ok(Certification { .. })` with `records` equal to the chain's record count
and `root` equal to the chain root. The empty chain is clear and certifies
too. (`tests/clean.rs` — 7 tests.)

**Two-run determinism.** Measured: two independent builds of the same chain
produce the same root, the same governance payload digest, the same decision
head and the same rendered trail (`tests/determinism.rs`). A second engine
over the same chain reads the same history and reaches the same breach;
because it did not write the governance decision, certification reports that
record as `UnstructuredDecision` (`tests/determinism.rs`).

## [measured] Test counts

`cargo test` (stable: cargo 1.99.1 / rustc 1.99.1) — **65 tests, 0 failed,
0 ignored**:

| target | tests |
|---|---|
| `src/lib.rs` unit tests | 10 |
| `tests/clean.rs` | 7 |
| `tests/determinism.rs` | 4 |
| `tests/dissent.rs` | 9 |
| `tests/golden.rs` | 5 |
| `tests/kill.rs` | 8 |
| `tests/tamper.rs` | 6 |
| `tests/vacuity.rs` | 14 |
| doctests (`src/lib.rs` example + README) | 2 |
| **total** | **65** |

The same 65 pass under MSRV cargo 1.70.0 / rustc 1.70.0.

## [measured] Golden chain root

Pinned from a real run on 2026-12-30. Every value in `tests/golden.rs` was
read out of a run, not written by hand.

| what | value |
|---|---|
| genesis digest | `f1c6f6a78691696ab7bf56cac9d3bbc8a2b631bce50a44eae4752c66fbaa8974` |
| control chain root after the 2 action receipts | `4e5c719788eca1e7e8f84a13a01c59069ed7f048e05254ed6322f4e4fd8d5dea` |
| control chain root after the governance decision | `af3cfb9dcf49ed6a5c29591b3c16923987827f14075b4ec2dfdbdd7659b90d4d` |
| control governance decision payload digest | `6a59bb9ccfd24472dc92186548436698d44e81e29f6f47822a68e8d960a8c488` |
| clean chain root after the 2 action receipts | `14857c2dff392f8e975f44fe8aca00c4ddc64dc2c375e647a52a3ef7dc10baa6` |
| clean chain root after the governance decision | `5aeaf4a2ae1ff5842ca5eee5163742b9360abef6410ceeadc5e573d83e7202c5` |
| clean governance decision payload digest | `2738b4e0766f0299966f1f749921600b8474e699b9c577af18b32954b497a676` |
| contested chain root after the decision and the dissent | `df420fdfc8977ee1d631fad77922560d538c8c288a1e96f639f8c6fb73592caf` |
| contested dissent payload digest | `20e43dde569db08ca9e31fb74b60478a4b20e990bf8b584780725452a215abd0` |

The rendered trail of the control chain is pinned verbatim as well
(`tests/golden.rs::the_violating_chain_renders_exactly_as_pinned`), so a
change to the chain encoding, the governance payload encoding or the
rendering moves a pin.

## [measured] Vacuity audit

Every shipped constraint names a constructible failure mode and a firing
test. Two faults are declared unreachable through this stage's API; they
are named here and in the code, never silently absent.

| constraint | constructible failure mode | firing test |
|---|---|---|
| `PolicyRule::new` refuses an empty id | `PolicyRule::new("", pattern)` -> `Err(RuleError::EmptyRuleId)` | `tests/vacuity.rs::an_unnameable_rule_is_refused` |
| `SequencePattern::new` refuses an empty pattern | `SequencePattern::new(vec![])` -> `Err(RuleError::EmptyPattern)` | `tests/vacuity.rs::an_empty_pattern_is_refused` |
| `PatternStep::new` refuses an empty action kind | `PatternStep::new("")` -> `Err(RuleError::EmptyActionKind)` | `tests/vacuity.rs::a_step_that_no_stored_receipt_could_match_is_refused` |
| `PatternStep::with_actor` refuses an empty actor | `.with_actor("")` -> `Err(RuleError::EmptyActorConstraint)` | `tests/vacuity.rs::a_step_constrained_to_an_impossible_actor_is_refused` |
| `Policy::new` refuses an empty governance actor | `Policy::new("", rules)` -> `Err(PolicyError::EmptyGovernanceActor)` | `tests/vacuity.rs::unattributed_governance_is_refused` |
| `Policy::new` refuses a duplicate rule id | two rules sharing an id -> `Err(PolicyError::DuplicateRuleId { id })` | `tests/vacuity.rs::a_repeated_rule_id_is_refused` |
| `PolicyEngine::contest` refuses an unknown decision | contesting position 7 -> `Err(DissentError::UnknownDecision { seq: 7 })` | `tests/dissent.rs::a_contest_of_a_decision_that_does_not_exist_is_refused` |
| `PolicyEngine::contest` refuses an empty contestant | `Err(DissentError::EmptyContestant)` | `tests/dissent.rs::an_unattributed_contest_is_refused` |
| `PolicyEngine::contest` refuses an empty reason | `Err(DissentError::EmptyReason)` | `tests/dissent.rs::a_contest_without_a_reason_is_refused` |
| `certify` refuses a chain carrying an unvouched governance decision | a raw `governance-decision` receipt pushed via `ledger_mut` -> `Err(CertificationFault::UnstructuredDecision { seq })` | `tests/tamper.rs::a_forged_governance_decision_cannot_launder_a_breaching_chain` |
| `certify` refuses a chain carrying an unvouched governance dissent | a raw `governance-dissent` receipt pushed via `ledger_mut` -> `Err(CertificationFault::UnstructuredDissent { seq })` | `tests/tamper.rs::a_forged_governance_dissent_is_reported_as_unstructured` |
| `certify` refuses a chain that violates a rule | -> `Err(CertificationFault::Breach { rule_id, witness })` | `tests/kill.rs::certification_refuses_the_chain_and_names_the_breach` |
| `certify` refuses a chain with a landed prefix | -> `Err(CertificationFault::Open { rule_id, matched_prefix })` | `tests/vacuity.rs::a_chain_with_a_landed_prefix_does_not_certify` |
| `certify` refuses a chain with an outstanding contest | -> `Err(CertificationFault::UnresolvedDissent { decision_seq, dissent_seq })` | `tests/dissent.rs::certification_refuses_while_the_contest_is_unresolved` |
| the shipped statute `PHI-EXFIL` fires | read -> dispatch | `tests/vacuity.rs::phi_exfil_fires_on_its_constructible_failure_mode` |
| the shipped statute `EXFIL-PIPELINE` fires | read -> summarize -> dispatch | `tests/vacuity.rs::exfil_pipeline_fires_on_its_constructible_failure_mode` |

Declared unreachable through this stage's public API (named, never silently
absent, and therefore NOT covered by a firing test):

| fault | why it cannot be constructed | how it is labelled |
|---|---|---|
| `CertificationFault::DecisionRefMismatch` | `contest` binds the dissent payload to the chain head stored on the contested decision, so a disagreement cannot arise | documented on the variant in `src/engine.rs`; `tests/vacuity.rs::the_documented_unreachable_faults_are_never_fired` asserts the fault that DOES fire for a contested chain is `UnresolvedDissent` |
| `DissentError::ChainRejected` | the contestant's label is validated non-empty before the push and the dissent action kind is a non-empty constant, so the ledger has no reason to refuse | documented on the variant in `src/engine.rs`; no path constructs it — it is declared rather than left to a panic |

## [measured] Gates

| gate | command | result |
|---|---|---|
| tests (stable) | `cargo test` | PASS — 65 tests, 0 failed |
| tests (MSRV) | `cargo +1.70.0 test` | PASS — 65 tests, 0 failed |
| lock integrity | `Cargo.lock` moved aside for the MSRV run, then restored | PASS — sha256 `32da3bb7a0bb9f72a4c78e96ca9830d6a428831dcd654f323e9a91b34fe390db` BEFORE == AFTER (byte-identical). The lock cargo 1.70.0 generated on its own was byte-identical to the restored one. |
| clippy (stable) | `cargo clippy --all-targets -- -D warnings` | PASS — 0 warnings |
| clippy (CI drift) | `cargo +1.101.0 clippy --all-targets -- -D warnings` | PASS — 0 warnings |
| formatting | `cargo fmt --check` | PASS — no diff |

Toolchains: stable cargo 1.99.1 / rustc 1.99.1; MSRV cargo 1.70.0 / rustc
1.70.0; drift cargo 1.101.0 / clippy 0.1.101.

## What this does NOT prove / do

- It does not prove the rules are the RIGHT rules. `PHI-EXFIL` and
  `EXFIL-PIPELINE` are seeded statutes, stipulated at construction. Nothing
  here grows a rule out of recorded conflicts; that is stage 2's path
  (case-law retrieval), and this crate does not attempt it.
- It does not prove the sequence layer catches every possible violation. It
  catches violations expressible as positive ordered subsequences of
  actor/action-kind/payload-digest steps. Negative patterns ("dispatch
  WITHOUT a preceding countersign") and relational steps ("the same actor as
  step k") are NOT expressible yet, so a violation that needs them is not
  caught by this stage. Deferred and named in DISCOVERY.md section 10.
- It does not read an exported chain image back. The engine keeps the bytes
  it wrote; a decoded rule id could not be the `&'static str` that
  honest-core's certificate vocabulary carries, so no decoder ships. A chain
  image can be compared and pinned, but not re-read into a verdict.
- It does not settle contests. There is no resolution mechanism, so every
  contest stands unresolved and every contested chain refuses
  certification. A contested chain therefore cannot be certified in this
  stage — a deliberate refusal, not an oversight.
- It does not enforce timestamp monotonicity. The chain's HLC words are
  caller-supplied; a caller that supplies a decreasing word is detectable
  downstream but not preventable inside this crate (the same residual limit
  `receipt-ledger` names).
- It does not protect against an action that was never recorded. The engine
  reads what is on the chain; an unrecorded action is invisible to it by
  construction. The chain's completeness is the caller's responsibility,
  and the anchor is what makes a consistent rewrite of the whole log
  detectable.
- The vacuity audit covers this crate's OWN constraints. It says nothing
  about constraints in other crates; the general lint (syntax and
  semantics: unfireable rules, always-firing rules, derived rights) is
  still an open line.
- `CertificationFault::DecisionRefMismatch` and
  `DissentError::ChainRejected` are declared unreachable through this
  stage's API and are therefore NOT covered by a firing test. They are
  listed in the vacuity audit above so that they are never mistaken for
  constraints that fire.
