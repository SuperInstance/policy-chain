//! The three-valued sequence verdict and its mapping onto honest-core's
//! closed verdict vocabulary.
//!
//! A policy engine reads a receipt chain and reaches one of three answers.
//! Two of them are obvious; the third is the point.
//!
//! | verdict | trit | honest-core `Verdict` | meaning |
//! |---|---|---|---|
//! | [`SequenceVerdict::Clear`] | +1 | `Accept` | no rule found any evidence against the chain |
//! | [`SequenceVerdict::Open`] | 0 | `Inconclusive` | the first steps of a forbidden pattern have landed, but the pattern is not complete |
//! | [`SequenceVerdict::Breach`] | -1 | `Refuse(Refusal::Infeasible)` with a `Cert` naming the rule | a forbidden pattern completed on the chain |
//!
//! `Open` is refuse-closed. It is never reported as an acceptance, and
//! `Verdict::accepted()` is false for it by construction.

use honest_core::{Cert, Refusal, Value, Verdict};

/// The certificate kind every sequence breach carries.
pub const BREACH_CERT_KIND: &str = "policy-chain";

/// The certificate unit every sequence breach carries.
pub const BREACH_CERT_UNIT: &str = "sequence-rule";

/// What a policy engine concluded about a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequenceVerdict {
    /// No rule found evidence against the chain: it is clean.
    Clear,
    /// The first `matched_prefix` steps of some rule's pattern have landed on
    /// the chain, in order, but the pattern is not complete.
    ///
    /// This is the temporal-incompleteness value. The chain is not a breach
    /// (the forbidden completion is absent) and it is not clean (the first
    /// half has landed), so it gets the third value instead of being
    /// rounded to either.
    Open {
        /// The rule whose pattern is partially matched.
        rule_id: &'static str,
        /// How many of that rule's pattern steps have landed. Always at
        /// least one, and always fewer than the pattern's length.
        matched_prefix: usize,
    },
    /// A rule's whole pattern landed on the chain, in order.
    Breach {
        /// The rule that was violated.
        rule_id: &'static str,
        /// The exact chain positions that witness the violation, in pattern
        /// order.
        witness: Vec<u64>,
    },
}

impl SequenceVerdict {
    /// The stable wire code: `CLEAR`, `OPEN` or `BREACH`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Clear => "CLEAR",
            Self::Open { .. } => "OPEN",
            Self::Breach { .. } => "BREACH",
        }
    }

    /// The trit: `+1` clear, `0` open, `-1` breach.
    pub fn tristate(&self) -> i8 {
        match self {
            Self::Clear => 1,
            Self::Open { .. } => 0,
            Self::Breach { .. } => -1,
        }
    }

    /// The rule this verdict names, if it names one.
    pub fn rule_id(&self) -> Option<&'static str> {
        match self {
            Self::Clear => None,
            Self::Open { rule_id, .. } | Self::Breach { rule_id, .. } => Some(rule_id),
        }
    }

    /// The chain positions that witness this verdict, if it is a breach.
    pub fn witness(&self) -> Option<&[u64]> {
        match self {
            Self::Breach { witness, .. } => Some(witness),
            _ => None,
        }
    }

    /// Whether the chain is clean.
    pub fn is_clear(&self) -> bool {
        matches!(self, Self::Clear)
    }

    /// Whether the chain violates a rule.
    pub fn is_breach(&self) -> bool {
        matches!(self, Self::Breach { .. })
    }

    /// The honest-core verdict this maps to.
    ///
    /// The mapping is the family's: a violated hard rule is declared
    /// infeasibility, and the closed refusal vocabulary has no ad-hoc
    /// strings, so the violated rule's id rides the certificate's
    /// composition-rule slot — the same precedent `constraint-gate` set.
    ///
    /// `CouldNotLook` is deliberately not used: the engine always looked at
    /// the chain; `Open` is about the chain's future, not about missing input.
    pub fn to_verdict(&self) -> Verdict {
        match self {
            Self::Clear => Verdict::Accept,
            Self::Open { .. } => Verdict::Inconclusive,
            Self::Breach { rule_id, .. } => Verdict::refuse_with(
                Refusal::Infeasible,
                Cert {
                    kind: BREACH_CERT_KIND,
                    unit: BREACH_CERT_UNIT,
                    bound: Value::int(1),
                    rule: Some(rule_id),
                },
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_values_map_onto_the_closed_vocabulary() {
        assert_eq!(SequenceVerdict::Clear.to_verdict(), Verdict::Accept);

        let open = SequenceVerdict::Open {
            rule_id: "R",
            matched_prefix: 1,
        };
        assert_eq!(open.to_verdict(), Verdict::Inconclusive);
        assert!(!open.to_verdict().accepted());

        let breach = SequenceVerdict::Breach {
            rule_id: "R",
            witness: vec![0, 1],
        };
        match breach.to_verdict() {
            Verdict::Refuse { why, cert } => {
                assert_eq!(why, Refusal::Infeasible);
                let cert = cert.expect("the certificate names the rule");
                assert_eq!(cert.rule, Some("R"));
                assert_eq!(cert.kind, BREACH_CERT_KIND);
                assert_eq!(cert.unit, BREACH_CERT_UNIT);
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn codes_and_trits_cover_the_three_values() {
        assert_eq!(SequenceVerdict::Clear.code(), "CLEAR");
        assert_eq!(SequenceVerdict::Clear.tristate(), 1);
        let open = SequenceVerdict::Open {
            rule_id: "R",
            matched_prefix: 1,
        };
        assert_eq!(open.code(), "OPEN");
        assert_eq!(open.tristate(), 0);
        let breach = SequenceVerdict::Breach {
            rule_id: "R",
            witness: Vec::new(),
        };
        assert_eq!(breach.code(), "BREACH");
        assert_eq!(breach.tristate(), -1);
    }

    #[test]
    fn rule_ids_and_witnesses_are_readable() {
        assert_eq!(SequenceVerdict::Clear.rule_id(), None);
        assert_eq!(SequenceVerdict::Clear.witness(), None);
        let breach = SequenceVerdict::Breach {
            rule_id: "R",
            witness: vec![3, 7],
        };
        assert_eq!(breach.rule_id(), Some("R"));
        assert_eq!(breach.witness(), Some(&[3u64, 7][..]));
        assert!(breach.is_breach());
        assert!(!breach.is_clear());
    }
}
