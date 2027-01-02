# policy-chain 0.2.1 — RESULTS

## 0.2.1 pre-registration

PRE-REGISTRATION-0.2.1.md sha256 `49c42e03206a27929b196335cc11544d5e38e0e54a75ad2257f93b7f0438db6d`, frozen 2027-01-01T03:48:29Z **before** the first `cargo test` of this candidate. Hash re-checked after the runs: unchanged. The kills were not re-tuned.

The 0.2.0 file PRE-REGISTRATION.md stayed byte-identical, sha256 `259d606c5245d99204804eaed2db446f16845a23c5e61ebb8ee030d803830bab`.

0.2.0 and 0.1.0 results below stay as measured. 0.2.1 measurements are in this section.

## [measured] 0.2.1 kills

**K0 — existing 92/92 re-fire identically.** The ten published integration test files, `tests/common/mod.rs`, `src/rule.rs`, `src/policy.rs`, and `src/verdict.rs` stayed byte-identical to the published 0.2.0 extract. The pre-existing suite passed **92/92** on stable 1.99.1 and **92/92** on MSRV 1.70.0. Golden roots did not move.

**K1 — PHI-EXFIL fires identically on a decoded chain.** constraint-gate admitted both steps. The decoded completed chain was `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. The decoded prefix was `Open { matched_prefix: 1 }`, never Clear. Printed `1/1`.

**K2 — an overruled breach never becomes Clear after decode.** The decoded chain stayed `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. Positions 0 and 1 still held the action receipts. The dissent receipt stayed on the chain. `certify` refused `UnstructuredDecision` at the decision position. Printed `1/1`.

**K3 — tampered image refused at the exact record index.** Seed `0xC0DEC0DE02100D21`, 64 trials, one bit flipped inside a record body.

**refused-at-exact-index / 64 = 64/64**

Header faults with no record index: bad magic, short header, one trailing byte. **3/3**.

**K4 — a consistently rewritten image fails WITH the anchor and is OK-UNANCHORED without.**

| arm | measured |
|---|---|
| rewritten image decode | **1/1** |
| `verify(Some(&original_anchor))` refused | **1/1** |
| `verify(None)` reported `OK-UNANCHORED` | **1/1** |

The honest decoded image verified against the original anchor.

## [measured] 0.2.1 capabilities

- `PolicyEngine::from_image` decodes through receipt-ledger 0.2.0 `Ledger::from_bytes` and resumes `evaluate`.
- `ImageError::record_index` forwards the receipt-ledger record index.
- A decoded prefix can `record` the missing dispatch and then evaluate to Breach.
- `contest` of a decoded decision returns `UnknownDecision`. `resolve` of a decoded dissent returns `UnknownDissent`.
- A payload-field rule on a decoded chain, with no decoder hook, stayed `Open` and never `Clear`.
- An honest image round-trips: decoded `to_bytes` equals the exported image.

## [measured] 0.2.1 test counts

`cargo test --locked` (stable cargo 1.99.1 / rustc 1.99.1) — **102 tests, 0 failed, 0 ignored**:

| target | tests |
|---|---|
| `src/lib.rs` unit tests | 11 |
| `tests/clean.rs` | 7 |
| `tests/decode.rs` | 9 |
| `tests/determinism.rs` | 4 |
| `tests/dissent.rs` | 9 |
| `tests/golden.rs` | 6 |
| `tests/kill.rs` | 8 |
| `tests/negative.rs` | 4 |
| `tests/relational.rs` | 6 |
| `tests/resolution.rs` | 10 |
| `tests/tamper.rs` | 7 |
| `tests/vacuity.rs` | 18 |
| doctests | 3 |
| **total** | **102** |

The pre-existing 92 are included in that 102. The rise is 9 decode tests and 1 README doctest. The same 102 pass under `cargo +1.70.0 test --locked`.

## [measured] 0.2.1 gates

| gate | command | result |
|---|---|---|
| tests (stable) | `cargo test --locked` | PASS — 102/102 |
| tests (MSRV) | `cargo +1.70.0 test --locked` | PASS — 102/102 |
| lock integrity | Cargo.lock sha256 `228cfb944fbfeed8b745468b423fbc610ee62eb9e6eca23247f3ca258bcd3458`, lock version 3 | honest-core stays 0.1.2; policy-chain resolves receipt-ledger 0.2.0 |
| clippy | `cargo +1.101.0 clippy --all-targets --locked -- -D warnings` | PASS |
| formatting | `cargo fmt --check` | PASS |

An unlocked MSRV resolve picked honest-core 0.1.4. The lock was then pinned back to honest-core 0.1.2 before the locked gates. `[measured]`

The lock also contains receipt-ledger 0.1.0, because constraint-gate 0.1.0 still depends on it. policy-chain's own API uses receipt-ledger 0.2.0. `[measured]`

## [measured] Blast radius — niche-lineage

Published niche-lineage 0.1.0 pins `policy-chain = "=0.1.0"`. That pin was not edited.

- Scratch copy, pin left at `=0.1.0`, `[patch.crates-io]` of this candidate: cargo reported the patch unused. `cargo tree -i policy-chain` showed registry `policy-chain v0.1.0`. The suite stayed **14/14**. That run does **not** re-gate the candidate.
- Scratch copy, policy-chain pin lifted to `0.2.1`, receipt-ledger pin left at `=0.1.0`: compile failed. `PolicyEngine::record` expected receipt-ledger 0.2.0 `Receipt`; the consumer still held a receipt-ledger 0.1.0 `Receipt`.
- Scratch copy, policy-chain pin lifted to `0.2.1`, and the receipt-ledger requirement widened to `0.2.0` only in scratch copies of niche-lineage and the sibling crates that carry receipt-ledger types: `cargo tree -i policy-chain` showed this candidate. `cargo test` **14/14** on stable and **14/14** on 1.70.0. K-LOW and K-HIGH held.

Published niche-lineage keeps resolving policy-chain 0.1.0 until its pin moves. Moving that pin also requires the receipt-ledger types on the consumer side to be the same receipt-ledger version policy-chain 0.2.1 uses. `[measured]`

## [design] What 0.2.1 does not do

- Governance payload bytes are not in the exported image. A decoded engine does not reconstruct decisions, dissents, or resolutions. `contest` and `resolve` of that history stay refused.
- A successful decode is not an anchor check. Without an anchor, verify is `OK-UNANCHORED`.
- `DecisionRefMismatch` stays unreachable: this stage still does not read an externally supplied dissent payload.
- Case-law retrieval, timestamp-monotonicity enforcement, and verdict-matching steps stay deferred.
- constraint-gate stays published 0.1.0. This candidate does not bump it.

---

# policy-chain 0.2.0 — RESULTS

## 0.2.0 pre-registration

PRE-REGISTRATION.md sha256 `259d606c5245d99204804eaed2db446f16845a23c5e61ebb8ee030d803830bab`, frozen 2027-01-01T01:37:46Z **before** the first `cargo test` of this candidate. Hash re-checked after the runs: unchanged. The kills were not re-tuned.

0.1.0 results below stay as measured on 2026-12-30. 0.2.0 measurements are in this section.

## [measured] 0.2.0 kills

**K1 — PHI-EXFIL fires identically.** Re-fired on the 0.1.0 control. Completed chain `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. Prefix alone `Open { matched_prefix: 1 }`. `tests/kill.rs` 8/8 and `tests/resolution.rs::k1_phi_exfil_still_fires_identically`. 0.1.0 golden roots and `VIOLATING_RENDER` did not move.

**K2 — an overruled breach NEVER becomes Clear.** Violating chain, Breach decision, contest, Overrule-with-reason, resolution receipt present. `evaluate()` stayed `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. Original decision stayed Breach. Positions 0 and 1 still hold the action receipts. Dissent and resolution receipts stayed on the chain. `certify` refused `CertificationFault::Breach`. `tests/resolution.rs::k2_an_overruled_breach_never_becomes_clear`.

**K3 — a resolved-contest fixture certifies ONLY with the resolution receipt present.**

| arm | measured |
|---|---|
| K3-WITH Uphold, receipt present | `certify` Ok |
| K3-WITHOUT Uphold, then resolution `action_kind` overwritten | `MissingResolutionReceipt` |
| unresolved contest, no resolution | `UnresolvedDissent` |

## [measured] Contest two-number

Planted contest fixtures: **6**. Resolved, as frozen: resolve succeeded, contest reports resolved, matching `governance-resolution` receipt still present.

**resolved / planted = 3/6**

| id | fixture | resolved? | certify |
|---|---|---|---|
| C1 | clean contest, no resolution | no | `UnresolvedDissent` |
| C2 | clean contest, Uphold, receipt present | yes | Ok |
| C3 | clean contest, Overrule, receipt present | yes | Ok |
| C4 | breach contest, Overrule, receipt present | yes | `Breach` (never Clear) |
| C5 | C2, resolution `action_kind` overwritten | no | `MissingResolutionReceipt` |
| C6 | C3, resolution `action_kind` overwritten | no | `MissingResolutionReceipt` |

Printed by `tests/resolution.rs::contest_fixtures_resolved_over_planted`: `contest fixtures resolved/planted: 3/6`.

## [measured] New capabilities

- `PolicyEngine::resolve` writes `governance-resolution` (payload tag `PCRS1`). Uphold and Overrule both require a non-empty reason. Both receipts carry `Verdict::Inconclusive`. The original decision stands.
- `DissentResolution` gained `Upheld` and `Overruled`. `Unresolved` is unchanged. The enum stays `Copy`. Reasons live on `GovernanceResolution`.
- Relational constructors: `PatternStep::with_same_actor_as`, `PatternStep::with_same_payload_field_as`. Existing `PatternStep::new` / `SequencePattern::new` unchanged.
- Negative constructor: `NegativePattern::new` and `PolicyRule::negative`. Window of 0 refused.
- Caller-supplied hooks: `set_payload_decoder`, `set_payload_field_reader`. Without them, a payload-field rule whose action-kind prefix has landed is `Open`, never `Clear`.
- Same-actor rule: confederate pair (`clinic-bot` read, `auditor` dispatch) is Open, not Breach. Same actor pair Breaches. Actor-free PHI-EXFIL still Breaches the confederate pair.
- Negative rule `dispatch-external` must NOT follow `countersign` within 2 steps: dispatch on the next record Breaches; two unrelated records then dispatch is Clear; countersign alone is Open.

## [measured] 0.2.0 goldens

Pinned from a real run on 2027-01-01. 0.1.0 pins did not move.

| what | value |
|---|---|
| resolved contested chain root after Uphold | `7b4f5bf22685ebed1c72d75fec1c4f3fcd2189e9b1e6f5028920d61188e01abc` |
| Uphold resolution payload digest | `43296100808e2bbfc73395f9b0d97d1d3b6e1552711de153711cea126c694be4` |

The contested unresolved root `df420fdfc8977ee1d631fad77922560d538c8c288a1e96f639f8c6fb73592caf` and dissent digest `20e43dde569db08ca9e31fb74b60478a4b20e990bf8b584780725452a215abd0` are unchanged: the unresolved fixture still stops before any resolution receipt.

## [measured] 0.2.0 test counts

`cargo test --locked` (stable cargo 1.99.1 / rustc 1.99.1) — **92 tests, 0 failed, 0 ignored**:

| target | tests |
|---|---|
| `src/lib.rs` unit tests | 11 |
| `tests/clean.rs` | 7 |
| `tests/determinism.rs` | 4 |
| `tests/dissent.rs` | 9 |
| `tests/golden.rs` | 6 |
| `tests/kill.rs` | 8 |
| `tests/negative.rs` | 4 |
| `tests/relational.rs` | 6 |
| `tests/resolution.rs` | 10 |
| `tests/tamper.rs` | 7 |
| `tests/vacuity.rs` | 18 |
| doctests | 2 |
| **total** | **92** |

The same 92 pass under `cargo +1.70.0 test --locked`.

0.1.0 was 65/65. The rise is additive tests plus one new unit test and one new golden. No 0.1.0 test was removed or retuned.

## [measured] 0.2.0 gates

| gate | command | result |
|---|---|---|
| tests (stable) | `cargo test --locked` | PASS — 92/92 |
| tests (MSRV) | `cargo +1.70.0 test --locked` | PASS — 92/92 |
| lock integrity | Cargo.lock sha256 `350ec5f743917f2c962886212da80dcbe5dfeb3b60e9eb999093bc538addcb3b` | honest-core stays 0.1.2 under `--locked` |
| clippy (stable) | `cargo clippy --all-targets --locked -- -D warnings` | PASS |
| clippy (CI drift) | `cargo +1.101.0 clippy --all-targets --locked -- -D warnings` | PASS |
| formatting | `cargo fmt --check` | PASS |

An unlocked `cargo +1.70.0 test` (lockfile moved aside) also passed 92/92, but resolved honest-core 0.1.3. The locked gate is the one that keeps the published composition. `[measured]`

## [measured] Blast radius — niche-lineage

niche-lineage 0.1.0 pins `policy-chain = "=0.1.0"`.

- `[patch.crates-io] policy-chain = { path = candidate }` with the pin left at `=0.1.0`: cargo reported the patch unused. The suite stayed 14/14 against registry policy-chain 0.1.0. That run does **not** re-gate the candidate.
- Measurement copy: pin lifted to `0.2.0`, same patch, `cargo tree -i policy-chain` showed `policy-chain v0.2.0` at the candidate path. `cargo test` **14/14** on stable and **14/14** on 1.70.0. K-LOW and K-HIGH held. Consumer manifests were restored to `=0.1.0` after the measurement. niche-lineage was not published and its kill was not re-tuned.

Published niche-lineage will keep resolving policy-chain 0.1.0 until its pin moves. `[measured]`

## [design] What 0.2.0 does not do

- Decode of exported chain images stays [design]. receipt-ledger stays published 0.1.0. A sibling lane has receipt-ledger 0.2.0 in flight; this candidate does not depend on it.
- The decoder hook reads caller-held payload bytes. It does not reconstruct a chain image.
- Case-law retrieval, timestamp-monotonicity enforcement, and verdict-matching steps stay deferred.
- `CertificationFault` gained `UnstructuredResolution` and `MissingResolutionReceipt`. Existing fault variants kept their meaning. An external exhaustive match on the 0.1.0 enum would need those new arms; that is the additive 0.2.0 surface.
- An unlocked MSRV resolve can pick honest-core 0.1.3. Locked builds stay on 0.1.2.

---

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
  `publish = false` at the build session; subsequently published on crates.io (max 0.2.1 at this prose correction).
- Constants: governance action kinds `governance-decision` and
  `governance-dissent`; verdict payload tag `PCDV1`; dissent payload tag
  `PCDS1`. The underlying chain domain is receipt-ledger's, by design.

## Name availability

`policy-chain` verified FREE on crates.io at build time (2026-12-30:
`crates.io/api/v1/crates/policy-chain` → HTTP 404; `jurisdiction` → HTTP 200,
taken, as the vision notes warned). Subsequently published on crates.io (max 0.2.1 at this prose correction).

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
