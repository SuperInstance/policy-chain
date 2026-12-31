# policy-chain

Rules that forbid **sequences** of actions, checked against a chain of
receipts.

A program that checks one action at a time cannot catch everything that
matters. Reading a patient record is allowed. Handing that record to an
outside party is allowed. Doing the first and then the second is not — and
neither half of it is individually forbidden. A chain that only knows how to
ask "is this action allowed?" will never notice.

`policy-chain` asks the other question: **has this chain become something
that is not allowed?** It reads the receipts that were already recorded and
answers with one of three values:

| answer | what it means |
|---|---|
| `Clear` | nothing stands against the chain |
| `Open` | the first steps of a forbidden pattern have landed, but the pattern is not finished |
| `Breach` | a forbidden pattern finished on the chain |

`Open` is the one that a single-action check never needs. A chain can hold
the first half of a forbidden pattern and nothing else. That is not a
breach, and it is not clean either — so it is reported as neither. It refuses
closed: it is never reported as an acceptance, and a chain in that state does
not pass certification.

## Example

```rust
use constraint_gate::{admit, Domain, GateVerdict, Proposal, Rule};
use policy_chain::{PatternStep, PolicyEngine, PolicyRule, SequencePattern, SequenceVerdict};
use receipt_ledger::{payload_sha256, Hlc, Receipt, Verdict};

fn main() {
    // A single-action rule: no step may spend more than 100.
    let single_action_rules = vec![Rule::domain(
        "R-SPEND-CAP",
        "spend",
        Domain::Range { min: 0, max: 100 },
    )];

    let read = Proposal::new("clinic-bot", "read-patient-record", vec![("spend", 10)]);
    let dispatch = Proposal::new("clinic-bot", "dispatch-external", vec![("spend", 30)]);

    // Each step on its own is allowed.
    assert_eq!(admit(&read, &single_action_rules), GateVerdict::Admit);
    assert_eq!(admit(&dispatch, &single_action_rules), GateVerdict::Admit);

    // The pair is not.
    let rule = PolicyRule::new(
        "PHI-EXFIL",
        SequencePattern::new(vec![
            PatternStep::new("read-patient-record").unwrap(),
            PatternStep::new("dispatch-external").unwrap(),
        ])
        .unwrap(),
    )
    .unwrap();

    let mut engine = PolicyEngine::new("governance-bot", vec![rule]).unwrap();
    let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
    engine
        .record(Receipt::new(
            "clinic-bot",
            "read-patient-record",
            payload_sha256(b"chart-17"),
            Verdict::Accept,
            ts,
            None,
        ))
        .unwrap();
    engine
        .record(Receipt::new(
            "clinic-bot",
            "dispatch-external",
            payload_sha256(b"payload-42"),
            Verdict::Accept,
            ts + 1,
            None,
        ))
        .unwrap();

    let verdict = engine.evaluate();
    match &verdict {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(*rule_id, "PHI-EXFIL");
            assert_eq!(witness, &vec![0, 1]);
        }
        other => panic!("expected a breach, got {other:?}"),
    }

    // The ruling goes on the same chain, beside the actions it judges.
    engine.decide(verdict, ts + 2).unwrap();
    println!("{}", engine.render());

    // A chain that breaks a rule does not pass certification.
    assert!(engine.certify().is_err());
}
```

## What the engine writes

Every ruling is written onto the chain as a **governance decision**, beside
the action receipts and never in place of them. A breaching action stays on
the chain: the record is not destroyed. Refusal is a verdict about the
chain, not a deletion from it.

Any decision can be **contested**. The contest is written as a governance
dissent, bound to the decision's position and to the chain head that decision
left behind. The decision itself is not changed — a contest is permission to
disagree, not power over the record — and nothing erases the contest. An
overruled position stays readable in the engine's records, on the chain, and
in the printed trail. A chain with an outstanding contest does not pass
certification.

## What it deliberately does not do

- **No rule that cannot fire.** A rule with no name, no steps, or a step
  that names no action is refused when it is built. A rule that could never
  match forbids nothing.
- **No rule that fires on everything.** An empty pattern would match every
  chain, including the empty one, so it is refused too.
- **No way to settle a contest.** Every contest therefore stands
  unresolved, and a contested chain does not pass certification.
- **No reading of exported chain images.** The engine keeps the bytes it
  wrote, which is enough to keep a ruling and its contest readable.
- **No claim that the shipped rules are anything more than stipulated.** The
  two rules that ship (`PHI-EXFIL` and `EXFIL-PIPELINE`) are written down on
  purpose. They are not grown out of anything.

## Dependencies

`receipt-ledger`, `constraint-gate` and `honest-core` — all from the same
family, all resolved by version. No other dependencies.

## License

MIT OR Apache-2.0.