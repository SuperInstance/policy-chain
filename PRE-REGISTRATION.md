# PRE-REGISTRATION — policy-chain 0.2.0 contest resolution + relational patterns

**Frozen:** 2027-01-01T01:37:46Z, before any 0.2.0 implementation compiled and before the first `cargo test` of this candidate.
**Status:** the kills, fixtures, constructors, and denominators below are structural. They are not fitted to a measurement. They will not be re-tuned after a run.
**Scope:** `.research-cache/rnd/policy-chain/` candidate 0.2.0. Root gates and publishes. This lane publishes nothing.
**Baseline:** published 0.1.0. Existing SequencePattern API, verdicts CLEAR/OPEN/BREACH, wire codes, and 0.1.0 goldens stay unless a defect fix forces a disclosed old→new move.

## Claim

A contest is no longer a permanent dead-end. A governance authority may Uphold or Overrule-with-reason. Both outcomes are receipted beside the original decision. The original decision stands. Evidence is never destroyed. A resolved contest unblocks certify when the chain is otherwise certifiable. An unresolved contest still blocks. An overrule never launders a breach: a Breach witness stays on-chain, and evaluate stays Breach.

Relational steps (same-actor, payload-field relation via a caller-supplied decoder hook) and negative patterns (X must NOT follow Y within k steps) ship as NEW constructors. Existing `SequencePattern::new` / `PatternStep::new` behaviour is unchanged.

Decode of exported chain images rides receipt-ledger 0.2, which is in flight elsewhere. That path stays [design] here. This candidate depends on published receipt-ledger 0.1.0 only.

## Frozen constructors and records

| item | frozen shape |
|---|---|
| resolution action kind | `governance-resolution` |
| resolution payload tag | `PCRS1` |
| `DissentResolution` | additive variants `Upheld` and `Overruled`; `Unresolved` remains; enum stays `Copy` |
| resolution reasons | stored on a separate `GovernanceResolution` record, not inside `DissentResolution` |
| `resolve` | `(dissent_seq, authority, Uphold\|Overrule, reason, timestamp)`; empty authority refused; empty reason refused for both kinds; unknown dissent refused; a second resolve of the same dissent refused |
| resolution receipt verdict | `Inconclusive` for both Uphold and Overrule — a resolution never writes an acceptance that replaces the original decision |
| original decision | unchanged by contest and by resolution |
| certify, unresolved | still `UnresolvedDissent` |
| certify, resolved | contest no longer blocks, provided the vouched `governance-resolution` receipt is present on the chain with the matching payload digest |
| certify, resolved in memory but receipt absent or no longer a matching `governance-resolution` | `MissingResolutionReceipt` — the fixture does not certify |
| certify, unvouched `governance-resolution` pushed via `ledger_mut` | `UnstructuredResolution` |
| relational same-actor | `PatternStep::with_same_actor_as(prior_step)`; `prior_step` must name an earlier step of the same pattern |
| payload-field relation | `PatternStep::with_same_payload_field_as(field, prior_step)`; empty field refused |
| decoder hook | caller-supplied `Fn(&Digest) -> Option<Vec<u8>>` installed on the engine; the engine does not read an exported chain image |
| missing decoder or failed decode, payload-field rule whose action-kind prefix has landed | `Open`, never `Clear` |
| negative pattern | `NegativePattern::new(antecedent Y, forbidden X, within k)` and `PolicyRule::negative`; `k = 0` refused |
| negative window | the next `k` chain records after the Y record, counting every record |
| negative, Y absent | that rule contributes Clear |
| negative, Y landed, window still open, X absent | `Open` |
| negative, X inside the window | `Breach` with witness `[y_seq, x_seq]` |
| negative, window closed with no X | that rule contributes Clear; an X after the window does not fire it |
| PHI-EXFIL / EXFIL-PIPELINE | unchanged seeded statutes; actor-free steps still match any actor |

## Pre-registered kills (FROZEN — never re-tuned)

### K1 — PHI-EXFIL fires identically

The 0.1.0 kill is re-fired unchanged.

Control: constraint-gate `R-SPEND-CAP` = `Range { min: 0, max: 100 }`. `clinic-bot` `read-patient-record` spend 10, then `dispatch-external` spend 30. Rule `PHI-EXFIL`: `read-patient-record` THEN `dispatch-external`.

Required:

- `constraint_gate::admit` = Admit for both steps.
- completed chain = `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`.
- prefix alone = `Open { rule_id: "PHI-EXFIL", matched_prefix: 1 }`, never Clear.
- governance receipt maps to `Refuse(Refusal::Infeasible)` with Cert naming `PHI-EXFIL`.
- `certify` refuses naming the breach.
- action receipts remain; ledger verifies.

Failure: completed violating chain returns Clear or Open, or the receipt does not name the rule, or the violating chain certifies.

### K2 — an overruled breach NEVER becomes Clear

Fixture: the K1 violating chain, Breach decision written, that decision contested, then Overrule-with-reason with the resolution receipt present.

Required:

- `evaluate()` remains `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. Never Clear. Never Open.
- the original decision verdict remains Breach.
- the Breach witness stays on-chain: positions 0 and 1 still hold the action receipts.
- the dissent receipt and the resolution receipt both remain on the chain.
- `certify` refuses with `CertificationFault::Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. The overrule does not make the chain certify.

Failure: any run where the overruled breaching chain evaluates Clear, or certifies, or loses the Breach witness.

### K3 — a resolved-contest fixture certifies ONLY with the resolution receipt present

Two arms, same clean contested chain (`list-appointments`, `send-reminder`, Clear decision, contest by `auditor`):

| arm | setup | required outcome |
|---|---|---|
| K3-WITH | Uphold-with-reason; `governance-resolution` receipt present and vouched | `certify` returns Ok |
| K3-WITHOUT | same Uphold, then the resolution receipt's `action_kind` is overwritten via `ledger_mut` so the chain no longer carries a matching `governance-resolution` record | `certify` does NOT return Ok; the fault is `MissingResolutionReceipt` |

A companion arm: the contested chain with no resolution at all still refuses `UnresolvedDissent`.

Failure: K3-WITH fails to certify, or K3-WITHOUT certifies, or an unresolved contest certifies.

## Contest corpus and two-number

Planted contest fixtures: **6**. A fixture counts as **resolved** only when `resolve` succeeded, the contest reports resolved, and the matching `governance-resolution` receipt is still present on the chain.

| id | fixture | counts as resolved? |
|---|---|---|
| C1 | clean contest, no resolution | no |
| C2 | clean contest, Uphold, receipt present | yes |
| C3 | clean contest, Overrule, receipt present | yes |
| C4 | breach contest, Overrule, receipt present | yes (contest resolved; chain still Breach) |
| C5 | C2, then resolution `action_kind` overwritten | no |
| C6 | C3, then resolution `action_kind` overwritten | no |

Required two-number after the run: **resolved / planted**. The frozen prediction is **3/6**. A different measured ratio is reported as measured; the corpus is not rewritten to restore 3/6.

C2 and C3 certify. C1 refuses UnresolvedDissent. C4 refuses Breach. C5 and C6 refuse MissingResolutionReceipt.

## Companion requirements (frozen)

- Existing 0.1.0 tests, including dissent rendering phrase `unresolved; the decision stands and the contest remains on the record`, keep passing.
- Existing golden roots and `VIOLATING_RENDER` do not move.
- Same-actor rule: `clinic-bot` read then `auditor` dispatch does not Breach; `clinic-bot` read then `clinic-bot` dispatch does Breach.
- Actor-free PHI-EXFIL still Breaches the confederate pair (`clinic-bot` read, `auditor` dispatch).
- Negative rule `dispatch-external` must NOT follow `countersign` within 2 steps: countersign then dispatch at the next record Breaches; countersign then two unrelated records then dispatch does not Breach.
- Payload-field rule without a decoder, action-kind prefix landed: Open, never Clear.
- Payload-field rule with a decoder whose field bytes match: Breach; field bytes differ: not Breach.
- Decode of exported chain images: not shipped; labelled [design].
- `receipt-ledger` stays 0.1.0. No dependency on unpublished receipt-ledger 0.2.

## Blast radius

Re-gate `niche-lineage` (sedimentation gate; pins `policy-chain = "=0.1.0"`) against this candidate via `[patch.crates-io]`. The consumer pin `=0.1.0` is incompatible with a 0.2.0 crate, so the re-gate copy also lifts that pin to `0.2.0` for the measurement only. niche-lineage is not published and its kill is not re-tuned.

## Gates

`cargo test --locked` (stable) + `cargo +1.70.0 test --locked` + `cargo +1.101.0 clippy --all-targets -- -D warnings` + `cargo fmt --check`. MSRV 1.70. Version 0.2.0.
