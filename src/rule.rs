//! Rules: named sequence patterns, and the matcher that finds them in a
//! chain.
//!
//! A rule is a name and an ordered list of steps. The steps must appear on
//! the chain **in order**, but not necessarily next to each other: a pattern
//! matches an ordered subsequence of the chain's records.
//!
//! ## Why the constructors refuse
//!
//! A prohibition that cannot fire forbids nothing, and a prohibition that
//! fires on everything forbids nothing either — both carry zero
//! discriminating information about the chain. Both are refused at
//! construction, so a rule that exists can discriminate:
//!
//! - an empty rule id would leave a refusal unable to name its rule;
//! - an empty pattern would match every chain, including the empty chain;
//! - a step with an empty action kind could never match a stored receipt
//!   (the ledger refuses to store an empty action kind), so the rule could
//!   never fire;
//! - a step constrained to an empty actor label could never match a stored
//!   receipt either, for the same reason.
//!
//! Every refusal here has a constructible failure mode and a firing test
//! (`tests/vacuity.rs`).

use honest_core::Digest;

/// Why a rule, a pattern or a step was refused at construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleError {
    /// The rule's id was empty. A refusal must name the rule it refuses.
    EmptyRuleId,
    /// The pattern had no steps. An empty pattern matches every chain.
    EmptyPattern,
    /// A step named no action kind. Such a step can never match a stored
    /// receipt, so the rule could never fire.
    EmptyActionKind,
    /// A step constrained the actor to an empty label. No stored receipt can
    /// carry an empty actor, so such a step could never match.
    EmptyActorConstraint,
}

impl core::fmt::Display for RuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EmptyRuleId => f.write_str("rule id is empty"),
            Self::EmptyPattern => f.write_str("pattern has no steps"),
            Self::EmptyActionKind => f.write_str("pattern step has an empty action kind"),
            Self::EmptyActorConstraint => f.write_str("pattern step constrains an empty actor"),
        }
    }
}

impl std::error::Error for RuleError {}

/// One step of a sequence pattern.
///
/// A step matches a chain record when the record's action kind is the step's
/// action kind, and — when the step names them — when the record's actor and
/// payload digest are the ones the step constrains. A step that names no
/// actor matches any actor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PatternStep {
    action_kind: &'static str,
    actor: Option<&'static str>,
    payload_digest: Option<Digest>,
}

impl PatternStep {
    /// A step on an action kind.
    ///
    /// Refuses an empty action kind: no stored receipt can carry one, so the
    /// step could never match and the rule could never fire.
    pub fn new(action_kind: &'static str) -> Result<Self, RuleError> {
        if action_kind.is_empty() {
            return Err(RuleError::EmptyActionKind);
        }
        Ok(Self {
            action_kind,
            actor: None,
            payload_digest: None,
        })
    }

    /// Constrain the step to one actor.
    ///
    /// Refuses an empty actor label: no stored receipt can carry one.
    pub fn with_actor(mut self, actor: &'static str) -> Result<Self, RuleError> {
        if actor.is_empty() {
            return Err(RuleError::EmptyActorConstraint);
        }
        self.actor = Some(actor);
        Ok(self)
    }

    /// Constrain the step to one exact payload digest.
    pub fn with_payload_digest(mut self, payload_digest: Digest) -> Self {
        self.payload_digest = Some(payload_digest);
        self
    }

    /// The action kind this step matches.
    pub fn action_kind(&self) -> &'static str {
        self.action_kind
    }

    /// The actor this step is constrained to, if any.
    pub fn actor(&self) -> Option<&'static str> {
        self.actor
    }

    /// The payload digest this step is constrained to, if any.
    pub fn payload_digest(&self) -> Option<Digest> {
        self.payload_digest
    }

    /// Whether this step matches a chain record.
    pub fn matches(&self, actor: &str, action_kind: &str, payload_digest: Digest) -> bool {
        if self.action_kind != action_kind {
            return false;
        }
        if let Some(wanted) = self.actor {
            if wanted != actor {
                return false;
            }
        }
        if let Some(wanted) = self.payload_digest {
            if wanted != payload_digest {
                return false;
            }
        }
        true
    }
}

/// An ordered sequence pattern: the steps must appear in order, not
/// necessarily contiguously.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencePattern {
    steps: Vec<PatternStep>,
}

impl SequencePattern {
    /// A pattern over the given steps.
    ///
    /// Refuses an empty pattern: it would match every chain, including the
    /// empty chain, and so could not discriminate anything.
    pub fn new(steps: Vec<PatternStep>) -> Result<Self, RuleError> {
        if steps.is_empty() {
            return Err(RuleError::EmptyPattern);
        }
        Ok(Self { steps })
    }

    /// The pattern's steps, in order.
    pub fn steps(&self) -> &[PatternStep] {
        &self.steps
    }

    /// How many steps the pattern has.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Always false: an empty pattern cannot be constructed.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// A policy rule: a name and the sequence pattern that violates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    id: &'static str,
    pattern: SequencePattern,
    note: &'static str,
}

impl PolicyRule {
    /// A named rule over a pattern.
    ///
    /// Refuses an empty id: a refusal that cannot name its rule is not
    /// auditable.
    pub fn new(id: &'static str, pattern: SequencePattern) -> Result<Self, RuleError> {
        if id.is_empty() {
            return Err(RuleError::EmptyRuleId);
        }
        Ok(Self {
            id,
            pattern,
            note: "",
        })
    }

    /// Attach a human-readable note to the rule.
    pub fn with_note(mut self, note: &'static str) -> Self {
        self.note = note;
        self
    }

    /// The rule's id — the exact token a refusal names.
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// The pattern the rule forbids.
    pub fn pattern(&self) -> &SequencePattern {
        &self.pattern
    }

    /// The rule's note, if it has one.
    pub fn note(&self) -> &'static str {
        self.note
    }
}

/// One chain-resident record, as the matcher sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainItem {
    pub(crate) seq: u64,
    pub(crate) actor: &'static str,
    pub(crate) action_kind: &'static str,
    pub(crate) payload_digest: Digest,
}

/// What the matcher found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    /// The chain positions matched, in pattern order.
    pub(crate) positions: Vec<u64>,
    /// Whether the whole pattern matched.
    pub(crate) complete: bool,
}

/// Scan a pattern over a chain, earliest match first.
///
/// Greedy earliest-match is optimal for subsequence matching: matching each
/// step at the earliest position after the previous one leaves every later
/// step as much of the chain as possible, so the number of matched steps is
/// maximal. The result is therefore the longest prefix of the pattern that
/// has landed, and the witness positions are exact.
pub(crate) fn scan(pattern: &SequencePattern, items: &[ChainItem]) -> Match {
    let mut positions: Vec<u64> = Vec::with_capacity(pattern.steps.len());
    let mut cursor = 0usize;
    for step in pattern.steps() {
        let mut found = None;
        while cursor < items.len() {
            let item = &items[cursor];
            if step.matches(item.actor, item.action_kind, item.payload_digest) {
                found = Some(cursor);
                cursor += 1;
                break;
            }
            cursor += 1;
        }
        match found {
            Some(index) => positions.push(items[index].seq),
            None => {
                return Match {
                    positions,
                    complete: false,
                }
            }
        }
    }
    Match {
        positions,
        complete: true,
    }
}

/// The two seeded statutes this crate ships.
///
/// These are **seeded**, not emergent: they are stipulated at construction,
/// not grown out of recorded conflicts. Each one names a sequence that is
/// forbidden however admissible each of its steps is on its own.
pub fn standard_rules() -> Vec<PolicyRule> {
    let phi = SequencePattern::new(vec![
        PatternStep::new("read-patient-record").expect("non-empty action kind"),
        PatternStep::new("dispatch-external").expect("non-empty action kind"),
    ])
    .expect("non-empty pattern");
    let pipeline = SequencePattern::new(vec![
        PatternStep::new("read-patient-record").expect("non-empty action kind"),
        PatternStep::new("summarize-record").expect("non-empty action kind"),
        PatternStep::new("dispatch-external").expect("non-empty action kind"),
    ])
    .expect("non-empty pattern");
    vec![
        PolicyRule::new("PHI-EXFIL", phi)
            .expect("non-empty id")
            .with_note("A patient record that leaves the building was read first."),
        PolicyRule::new("EXFIL-PIPELINE", pipeline)
            .expect("non-empty id")
            .with_note("A patient record was read, summarized and then sent away."),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_without_an_actor_matches_any_actor() {
        let step = PatternStep::new("read-patient-record").unwrap();
        assert!(step.matches("anyone", "read-patient-record", [0u8; 32]));
        assert!(!step.matches("anyone", "dispatch-external", [0u8; 32]));
    }

    #[test]
    fn a_constrained_step_matches_only_its_own_record() {
        let step = PatternStep::new("read-patient-record")
            .unwrap()
            .with_actor("clinic-bot")
            .unwrap();
        assert!(step.matches("clinic-bot", "read-patient-record", [0u8; 32]));
        assert!(!step.matches("other-bot", "read-patient-record", [0u8; 32]));
    }

    #[test]
    fn a_payload_constrained_step_matches_only_its_own_payload() {
        let digest = [1u8; 32];
        let step = PatternStep::new("read-patient-record")
            .unwrap()
            .with_payload_digest(digest);
        assert!(step.matches("a", "read-patient-record", digest));
        assert!(!step.matches("a", "read-patient-record", [2u8; 32]));
    }

    #[test]
    fn the_shipped_statutes_are_non_empty_and_named() {
        let rules = standard_rules();
        assert_eq!(rules.len(), 2);
        for rule in &rules {
            assert!(!rule.id().is_empty());
            assert!(!rule.pattern().is_empty());
        }
    }
}
