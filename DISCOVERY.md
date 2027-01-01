# DISCOVERY.md — seed integration: sequence-aware governance

Stage 1 of `policy-chain` consumed the vision at
`../vision/CONSTITUTIONAL-STACK.md` §7 (ANSWERABILITY/jurisdiction:
"governance is not permission, it is LIABILITY... violations that matter are
properties of SEQUENCES"), `.research-cache/vision/HONEST-COGNITION.md`,
`OPEN-QUESTIONS-FOR-DISCOVERY.md`, and the accountable-emergence seeds
(02-mechanisms, 03-critique, 05-linter, 07-final-critique). This file records
what was folded, what was deferred, and what the seeds did NOT anticipate —
the last being the most valuable output.

## 1. The kill's shape was already determined by the seeds — folded exactly

CONSTITUTIONAL-STACK §7's policy-chain entry names the kill verbatim: "a
violating SEQUENCE must be caught even when every individual step is
admissible." 02-mechanisms §12-13 supply the reason the kill is hard: the
medium must stay INERT (it records deontic facts; inference is downstream),
and accountability lives in the GAP between the inert record and causal
agents — so the engine cannot "prevent" its way out of the kill; it must
CATCH the sequence from the record alone. Folded: `Policy::evaluate` is a
pure fold over chain-resident records only — no out-of-band state can flip a
verdict (the same "verdicts are a fold over the journal" property
origin-receipt established, now at the sequence layer).

## 2. What the seeds did NOT anticipate: the third value at the chain layer

This is the most valuable finding of the exploration. constraint-gate's
three-valuedness is per-proposal: a rule is Satisfied / Violated /
Undecidable-from-the-proposal's-fields. Sequence governance faces a kind of
uncertainty the per-action logic NEVER faces: **temporal incompleteness**.
A chain can carry the first half of a forbidden sequence and nothing else —
`read-patient-record` landed, `dispatch-external` has not (yet). That
state is:

- not a breach (the forbidden completion is absent from the record),
- not clear (the first half landed; the chain's cleanliness is conditional on
  a future that has not happened),
- and refusing to name it would be exactly the "silently admitted" disease
  constraint-gate refuses-closed against.

So the engine's third value is `Open`: the longest prefix of some pattern
has matched as an ordered subsequence, but not the whole pattern. It maps to
`Verdict::Inconclusive` — never an acceptance — and the pre-registered kill
asserts the chain is NEVER `Clear` from the moment the prefix lands. The
seeds' vacuity discipline (03-critique, 05-linter) made this honest: a rule
whose only possible verdicts were breach/clear would force partial matches
into one of two lies.

## 3. Vacuity discipline folded as CONSTRUCTOR rejection, both directions

The linter seeds name one vacuity disease: a prohibition that cannot fire
forbids nothing. The exploration found its twin: **a prohibition that fires
on everything forbids nothing either** (an empty pattern matches every chain
including the empty chain — zero discriminating information). Both are
rejected at construction:

- `PolicyRule::new` rejects an empty id (a refusal must NAME its rule — an
  unnameable violation is unauditable), an empty pattern (fires on everything),
  and any step with an empty action-kind (receipt-ledger refuses to store
  empty action kinds, so such a step could NEVER match a stored receipt — an
  unfireable rule, the original disease).
- `Policy::new` rejects an empty governance-actor label (unattributed
  governance) and duplicate rule ids (a refusal naming a duplicated id is
  ambiguous — two different sequences would be reported as one breach).

Every shipped rule gets a constructible failure mode and a firing test
(`tests/vacuity.rs`), per the task's audit requirement. The general tool the
seeds ask for (`constraint-vacuity-lint`, OPEN-QUESTIONS) would subsume
these checks across the family; stage 1 ships the hand-built instance.

## 4. Dissent preservation folded from 05-linter §1-2 and 03-critique §1

The seeds' normative core: contestability is a PERMISSION, never an
exercise; rights need subjects; "sealed records are still contestable —
sealing ends causal activity, not interpretability." Folded:

- Any party may contest any governance decision (`contest`); the engine
  never requires a contest (permission, not exercise — the inverted
  contestability constraint of 03-critique §1 is not repeated here).
- A contest is an append-only dissent receipt bound to the decision's
  POSITION and chain HEAD (origin-receipt's reference-binding precedent).
  Nothing erases it: an overruled contest stays readable on the chain, in
  the engine's record list, and in the rendering — the overruled position is
  never deleted (the task's frozen requirement).
- **Certification is dissent-aware** — the discovery the seeds gestured at
  but never stated: a `Clear` verdict with an unresolved contest does NOT
  certify (`CertificationFault::UnresolvedDissent`). Otherwise governance
  could launder a contested decision by certifying around it — the
  certification-washing analog of origin-receipt's "stored but never
  laundered." Contestability survives certification, exactly as it must
  survive sealing.
- Stage 1 has NO contest-resolution mechanism (no remission, no amendment):
  every contest stays unresolved until stage 2. That is declared, not hidden
  — a resolution mechanism that could never fire would itself be vacuous.

## 5. Inert medium folded: the engine records, it never erases

02-mechanisms §12-13: the medium records access and harm; it does not
compute omissions; any state outside the fold is outside the jurisdiction.
Folded: a breaching action STAYS on the chain (evidence is never destroyed —
origin-receipt's storage-permissive/verdict-strict resolution applies
verbatim at the sequence layer); refusal is a VERDICT on the chain
(`Refuse(Infeasible)` + Cert naming the rule), not a deletion of history.
The pre-append membrane reading (`check_proposal`) lets a runtime ask
"would appending this complete a pattern?" BEFORE acting — the engine still
never rewrites what is recorded.

## 6. Weak emergence labeled honestly (07-final-critique)

07's command: stop over-promising emergence. The shipped standard rules
(`PHI-EXFIL`, `EXFIL-PIPELINE`) are SEEDED STATUTES — stipulated at
construction, not grown from conflict. 02-mechanisms §9's case-law retrieval
(law sediments from receipted conflicts; a rule is inferred from prior
resolutions) is the stage-2 path to real emergence; stage 1 says "statute"
everywhere it means "statute." The three-way taxonomy (seeded / emergent /
constitutional) marks them seeded.

## 7. The entrenchment regress — declared out of scope, not silently ignored

05-linter §3: any rule that binds the rule-changing process can itself be
changed by a process it doesn't bind. Stage 1's honest position: the rule set
is FIXED at engine construction; amendment means a NEW engine over the SAME
chain — the old engine's decisions and the amendment history remain
readable on the chain (the chain outlives any engine instance). A
transcendental "rules that cannot amend themselves" clause is not shipped:
it would be a constraint whose failure mode cannot be constructible from
inside a single engine instance — explicitly out of scope, never silently
vacuous.

## 8. Fact/meaning split (07's v1 completion) folded

Decisions are FACTS: permanent, position-bound, head-bound on the chain.
Their MEANING is contestable forever: a dissent reinterprets a decision
without rewriting it. The rendering prints the decision's verdict AND any
dissent inline — there is no second, kinder opinion (origin-receipt's
discipline, applied to governance).

## 9. Defense-in-depth faults: reachable ones fire, unreachable ones are labeled

- `UnstructuredDecision` / `UnstructuredDissent`: a raw
  `governance-decision`/`governance-dissent` receipt pushed straight onto
  the ledger (bypassing the engine API, via `ledger_mut`) is DETECTED at
  certification — the engine tracks which decision/dissent seqs it emitted.
  These ARE constructible through the public API (ledger_mut is public) and
  have firing tests. Not vacuous.
- `DecisionRefMismatch` (a dissent's payload binding disagreeing with the
  contested decision's stored head): UNREACHABLE via the stage-1 API —
  `contest` validates the binding at push time. Reserved for the stage-2
  typed decode/replay path where externally supplied bytes could introduce
  it. Declared in code and here, exactly so it is never mistaken for a
  constraint that fires. (origin-receipt's `DanglingOriginRef` precedent.)

## 10. Deferred to stage 2 (each named, none silently dropped)

0.2.0 status is marked beside each item. Unmarked remainder stays deferred.

1. Negative/interleaved patterns ("dispatch WITHOUT a preceding countersign")
   — stage 1 ships positive ordered patterns only; a negative step is a
   different matcher and would need its own vacuity audit.
   **0.2.0:** `NegativePattern` ships "X must NOT follow Y within k steps",
   with its own vacuity refusals. Interleaved patterns beyond that window
   stay deferred.
2. Relational steps ("same actor as step k") — per-step actor is
   `Option<&str>` only; cross-agent sequences (A reads, B dispatches — the
   confederate case) are caught by default (actor-free steps match anyone),
   but "same actor across steps" is not expressible yet.
   **0.2.0:** `with_same_actor_as` and `with_same_payload_field_as` ship.
   Payload-field checks need the caller-supplied decoder hook.
3. Typed decode/replay of exported ledger images — makes
   `DecisionRefMismatch` live and dissent reasons chain-resident.
   **0.2.0:** still [design]. Decode rides receipt-ledger 0.2; this crate
   stays on published receipt-ledger 0.1.0.
   **0.2.1:** `PolicyEngine::from_image` decodes through receipt-ledger
   0.2.0 `Ledger::from_bytes` and resumes `evaluate`. Reconstructing
   governance payload bytes from the image stays [design].
4. Contest resolution (remission/amendment) — stage 1 has none, declared.
   **0.2.0:** Uphold and Overrule-with-reason ship, both receipted. An
   overrule never turns a Breach into Clear.
5. Case-law retrieval (02 §9) — the weak-emergence path.
6. Timestamp-monotonicity enforcement — origin-receipt's territory; a
   governance chain's HLC words are caller-supplied (the same residual risk
   origin-receipt names: detectable, not preventable, inside one library).
7. Verdict-matching steps (a step requiring "the prior decision was
   Accept") — stage 1 steps match actor/action-kind/payload-digest only.

## 11. Answer to OPEN-QUESTIONS-FOR-DISCOVERY.md

"Where else in our crates does a constraint name no failure mode?" — the
audit table in RESULTS.md answers for this crate: every shipped constraint
names a constructible failure mode with a firing test; the two
unreachable-by-design faults are labeled. "Can we build a tool that detects
vacuous constraints?" — stage 1's constructor rejections are the hand-built
instance; the general linter (syntax + semantics: unfireable rules,
always-firing rules, derived rights) remains the open line the seeds named.
