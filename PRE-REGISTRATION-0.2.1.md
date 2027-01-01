# PRE-REGISTRATION — policy-chain 0.2.1 exported-image decode

**Frozen:** 2027-01-01T03:48:29Z, before any 0.2.1 implementation compiled and before the first `cargo test` of this candidate.
**Status:** the kills, fixtures, constructors, seed, and denominators below are structural. They are not fitted to a measurement. They will not be re-tuned after a run.
**Scope:** `.research-cache/rnd/policy-chain/` candidate 0.2.1. Root gates and publishes. This lane publishes nothing.
**Baseline:** published policy-chain 0.2.0 tarball sha256 `c77771647f33d83f9f100467b8da2853c7fd203d7a2a497b107f183542967f6d`. The 0.2.0 file `PRE-REGISTRATION.md` stays byte-identical, sha256 `259d606c5245d99204804eaed2db446f16845a23c5e61ebb8ee030d803830bab`. Existing in-memory API, verdicts Clear/Open/Breach, wire codes CLEAR/OPEN/BREACH, and 0.2.0 goldens stay unchanged.

## Claim

An exported chain image can be decoded and the sequence verdict resumed. Decode is `receipt_ledger::Ledger::from_bytes` from published receipt-ledger 0.2.0. This crate does not write a second chain decoder.

A successful decode is internal consistency of the image. It is not an anchor check and it is not a plain OK. With the original anchor read out of band, `Ledger::verify` checks the chain. Without an anchor, verify is reported `OK-UNANCHORED`, never as a plain OK.

The image stores receipts and payload digests. It does not store governance payload bytes (`PCDV1`, `PCDS1`, `PCRS1`). Those bytes stay in the memory of the engine that wrote them. A decoded engine therefore starts with empty in-memory decision, dissent, and resolution lists, the same way `with_ledger` does. `evaluate` folds action receipts and does not need those payload bytes. `contest` and `resolve` of a decision this engine did not write stay refused by the existing `UnknownDecision` and `UnknownDissent` errors. Reconstructing governance records from the image, or from the caller payload hook, stays [design].

Rule ids on `SequenceVerdict` stay the caller-supplied `PolicyRule` ids. Decoded receipt labels are not turned into rule ids.

## Frozen constructors and records

| item | frozen shape |
|---|---|
| decode entry | `PolicyEngine::from_image(actor, rules, image) -> Result<PolicyEngine, ImageError>` |
| decode mechanism | `Ledger::from_bytes(image)` only; default genesis; no second parser |
| engine after decode | decoded ledger; empty `decisions`, `dissents`, `resolutions`; no payload hook installed |
| policy faults | empty actor and duplicate rule id still refused, after a successful decode |
| `ImageError` | `Policy(PolicyError)` or `Decode(DecodeError)`; `record_index()` forwards `DecodeError::record_index` |
| record-tied decode faults | `InvalidRecord`, `BrokenChain`, and `Truncated { index: Some(i) }` name index `i` |
| header decode faults | `ShortHeader`, `BadMagic`, `BadVersion`, `TrailingBytes`, `RootMismatch`, and `Truncated { index: None }` name no record index |
| resume | `evaluate` on the decoded engine; `record` may append |
| anchor | caller passes the out-of-band anchor to `ledger().verify`; `from_image` does not take an anchor and does not call verify |
| unanchored report | `verify(None)` success is `OK-UNANCHORED` |
| contest/resolve on decoded history | existing `UnknownDecision` / `UnknownDissent`; error enums unchanged |
| certify on decoded governance receipts | `UnstructuredDecision` / `UnstructuredDissent` / `UnstructuredResolution`, matching `with_ledger` |
| dependency | `receipt-ledger` `0.2.0`; `constraint-gate` stays `0.1.0`; `honest-core` stays `0.1.2` |
| version | `0.2.1`; MSRV `1.70`; `exclude = ["target"]` |

## Pre-registered kills (FROZEN — never re-tuned)

### K0 — existing 92/92 re-fire identically

The published 0.2.0 suite is re-run unchanged: the ten existing integration test files, `tests/common/mod.rs`, and the library unit tests. Those source files stay byte-identical to the published 0.2.0 extract. Goldens do not move, including `VIOLATING_ROOT_AFTER_ACTIONS` `4e5c719788eca1e7e8f84a13a01c59069ed7f048e05254ed6322f4e4fd8d5dea`, `VIOLATING_ROOT_AFTER_DECISION` `af3cfb9dcf49ed6a5c29591b3c16923987827f14075b4ec2dfdbdd7659b90d4d`, and resolved root `7b4f5bf22685ebed1c72d75fec1c4f3fcd2189e9b1e6f5028920d61188e01abc`.

Required: **92/92** of the pre-existing tests pass on stable and on MSRV 1.70. New decode tests are counted separately and are not used to pad this denominator.

Failure: any pre-existing test fails, or any of those source files changes.

### K1 — PHI-EXFIL fires identically on a decoded chain

Control, unchanged: constraint-gate `R-SPEND-CAP` = `Range { min: 0, max: 100 }`. `clinic-bot` `read-patient-record` spend 10, then `dispatch-external` spend 30. Rule `PHI-EXFIL`: `read-patient-record` THEN `dispatch-external`. The rule matches action kinds. It does not read payload bytes.

Fixture: build the violating chain in memory, export `ledger().to_bytes()`, decode with `from_image` and the same `PHI-EXFIL` rule set.

Required:

- `constraint_gate::admit` = Admit for both steps.
- decoded completed chain = `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`.
- decoded prefix alone = `Open { rule_id: "PHI-EXFIL", matched_prefix: 1 }`, never Clear.
- the decoded engine's rule id is the caller-supplied `"PHI-EXFIL"`.

Failure: the decoded violating chain returns Clear or Open, or the prefix returns Clear, or the rule id is not the caller-supplied id.

Count this kill as **1/1** when the completed decoded chain and the decoded prefix both match.

### K2 — an overruled breach never becomes Clear after decode

Fixture: the K1 violating chain, Breach decision written, that decision contested, then Overrule-with-reason with the resolution receipt present. Export the image. Decode with the same rule set that the original engine held.

Required:

- decoded `evaluate()` remains `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`. Never Clear. Never Open.
- positions 0 and 1 still hold `read-patient-record` and `dispatch-external`.
- the dissent receipt and the resolution receipt both remain on the decoded chain.
- decoded `certify` does not return Ok. The expected fault is `UnstructuredDecision` at the decision position, because this engine did not write that decision. That refusal is not a Clear verdict.

Failure: any run where the decoded overruled breaching chain evaluates Clear or Open, or certifies.

Count this kill as **1/1** when evaluate stays Breach and certify refuses.

### K3 — tampered image refused at the exact record index

Honest image, frozen: three action receipts, in order,

1. `clinic-bot` `read-patient-record` payload `chart-17` at logical time `1_700_000_000_000`
2. `clinic-bot` `list-appointments` payload `roster-2026-12-30` at `1_700_000_000_001`
3. `clinic-bot` `dispatch-external` payload `payload-42` at `1_700_000_000_002`

Export that image. Record bodies are the row bytes and the stored 32-byte head. The `row_len` prefix is outside the body.

Seeded campaign, frozen:

- seed `0xC0DEC0DE02100D21`
- 64 trials
- PRNG: xorshift64, `x ^= x << 13; x ^= x >> 7; x ^= x << 17`, starting from the seed
- trial `t`: draw index = next % 3; draw offset = next % body_len; draw bit = next % 8; flip that one bit in a fresh copy of the honest image
- `from_image` must return `Err`
- `record_index()` must equal the drawn index

Required two-number: **refused-at-exact-index / 64**. The frozen prediction is **64/64**. A different measured ratio is reported as measured. The seed, the trial count, and the fixture are not rewritten to restore 64/64.

Companion header faults, each **1/1**, not part of the 64: bad magic, image shorter than the header, one trailing `0x00` byte. Each is refused and `record_index()` is `None`.

Failure: any seeded trial that decodes, or that refuses without naming the drawn index.

### K4 — a consistently rewritten image fails WITH the anchor and is OK-UNANCHORED without

Original chain: the K3 three-record honest image. Save its anchor out of band.

Rewritten chain: the same three action kinds, actors, and timestamps, with payloads `chart-99`, `roster-99`, and `payload-99`. Export the rewritten image.

Required:

- `from_image` of the rewritten image succeeds. Decode is not the anchor check.
- `verify(Some(&original_anchor))` fails.
- `verify(None)` returns `Outcome::Unanchored` and is reported `OK-UNANCHORED`, never as a plain OK.
- the original honest image, decoded, verifies against the original anchor.

Failure: the rewrite fails to decode, or anchored verify of the rewrite succeeds, or unanchored verify of the rewrite is reported as a plain OK.

Count: rewrite decode **1/1**, anchored refusal **1/1**, unanchored report **1/1**.

## Companion requirements (frozen)

- A decoded prefix chain can `record` the missing dispatch and then `evaluate` to `Breach { rule_id: "PHI-EXFIL", witness: [0, 1] }`.
- `contest` of a decoded decision returns `UnknownDecision`. `resolve` of a decoded dissent returns `UnknownDissent`.
- A payload-field rule on a decoded chain, with no decoder hook, whose action-kind prefix has landed, is `Open`, never `Clear`.
- Existing wire codes stay `CLEAR`, `OPEN`, `BREACH`.
- `receipt-ledger` moves from `0.1.0` to `0.2.0` because decode is that crate's `from_bytes`. `constraint-gate` is not bumped in this candidate.

## Blast radius

Re-gate published `niche-lineage` 0.1.0, which pins `policy-chain = "=0.1.0"`, from a scratch copy via `[patch.crates-io]`. The published pin stays `=0.1.0`. A patch against that exact pin is expected to be unused. The measurement copy may lift the pin only inside the scratch tree. Estate trees are not edited. niche-lineage is not published and its kill is not re-tuned.

## Gates

`cargo test --locked` (stable) + `cargo +1.70.0 test --locked` + `cargo +1.101.0 clippy --all-targets -- -D warnings` + `cargo fmt --check`. MSRV 1.70. Version 0.2.1. Lockfile kept at version 3 for publish.

## Model consult before this freeze

Claude haiku-4-5 and Gemini 3.5-flash reviewed the design before this file was written. Both accepted resume-for-evaluate without reconstructing governance payloads. Changes taken from that review: `from_image` docs say decode is not verification; the K2 fixture holds the rule set constant across decode; contest and resolve stay refused rather than silently succeeding. Changes not taken: a new `PayloadNotAvailable` error variant, because the 0.2.0 error enums stay unchanged and `UnknownDecision` already refuses; renaming `from_image`, because the warning lives in the docs and decode remains a separate call from `verify`.
