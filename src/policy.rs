//! The policy: a rule set, and the fold that reads a chain against it.
//!
//! `Policy::evaluate` is a pure fold over chain-resident records. Nothing
//! outside the chain can change its answer, and the same chain and the same
//! rules always produce the same verdict.
//!
//! The fold is where the sequence layer earns its keep. A single-action gate
//! can only ask "is this action allowed?"; the fold asks "has this chain
//! become something that is not allowed?", and the answer can be `Breach`
//! even when every action on the chain passed the single-action gate on its
//! own.
//!
//! Payload-field relations need bytes the chain itself does not store
//! (receipt-ledger 0.1.0 carries digests only). `Policy::evaluate` therefore
//! runs with no decoder: a payload-field rule whose action-kind prefix has
//! landed is `Open`, never `Clear`. The engine's decoder hook supplies the
//! bytes when the caller has them.

use constraint_gate::Proposal;
use receipt_ledger::Ledger;

use crate::rule::{
    scan, scan_negative, ChainItem, NegativeResult, PolicyRule, ScanHooks, ScanResult,
};
use crate::verdict::SequenceVerdict;

/// Why a policy could not be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyError {
    /// The governance actor label was empty: unattributed governance.
    EmptyGovernanceActor,
    /// Two rules share an id. A refusal that names it could not say which of
    /// the two sequences was violated.
    DuplicateRuleId {
        /// The repeated id.
        id: &'static str,
    },
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EmptyGovernanceActor => f.write_str("governance actor label is empty"),
            Self::DuplicateRuleId { id } => write!(f, "rule id {id} appears more than once"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// A named rule set, together with the label its governance records are
/// written under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    actor: &'static str,
    rules: Vec<PolicyRule>,
}

impl Policy {
    /// A policy over the given rules, writing its governance records under
    /// the label `actor`.
    ///
    /// Refuses an empty actor label (unattributed governance) and a repeated
    /// rule id (an ambiguous refusal).
    pub fn new(actor: &'static str, rules: Vec<PolicyRule>) -> Result<Self, PolicyError> {
        if actor.is_empty() {
            return Err(PolicyError::EmptyGovernanceActor);
        }
        for (index, rule) in rules.iter().enumerate() {
            if rules[..index].iter().any(|other| other.id() == rule.id()) {
                return Err(PolicyError::DuplicateRuleId { id: rule.id() });
            }
        }
        Ok(Self { actor, rules })
    }

    /// The label governance records are written under.
    pub fn actor(&self) -> &'static str {
        self.actor
    }

    /// The policy's rules, in evaluation order.
    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    /// Fold the chain against the rule set.
    ///
    /// A rule whose whole pattern has landed decides the verdict: the first
    /// such rule in rule-set order names the breach. When no rule has
    /// completed, a rule with a landed prefix decides `Open`. Otherwise the
    /// chain is `Clear`.
    ///
    /// A known violation dominates a partial match, the same way a violated
    /// hard constraint dominates an undecidable one at the single-action
    /// gate: the violation is the stronger, more informative fact.
    ///
    /// This entry point installs no payload decoder. A payload-field rule
    /// whose action-kind prefix has landed is therefore `Open`.
    pub fn evaluate(&self, ledger: &Ledger) -> SequenceVerdict {
        self.evaluate_items(&items_of(ledger), ScanHooks::none())
    }

    /// Fold the chain with caller-supplied payload hooks.
    pub(crate) fn evaluate_with_hooks(
        &self,
        ledger: &Ledger,
        hooks: ScanHooks<'_>,
    ) -> SequenceVerdict {
        self.evaluate_items(&items_of(ledger), hooks)
    }

    /// Ask what the chain would become if `proposal` were appended.
    ///
    /// This is the pre-append reading: a caller can ask "would this action
    /// complete a forbidden sequence?" before the action happens. The engine
    /// still never rewrites what is already recorded — this only answers a
    /// question, it changes nothing.
    pub fn check_proposal(&self, ledger: &Ledger, proposal: &Proposal) -> SequenceVerdict {
        self.check_proposal_with_hooks(ledger, proposal, ScanHooks::none())
    }

    /// Pre-append reading with caller-supplied payload hooks.
    pub(crate) fn check_proposal_with_hooks(
        &self,
        ledger: &Ledger,
        proposal: &Proposal,
        hooks: ScanHooks<'_>,
    ) -> SequenceVerdict {
        let mut items = items_of(ledger);
        items.push(ChainItem {
            seq: ledger.len() as u64,
            actor: proposal.actor,
            action_kind: proposal.action_kind,
            payload_digest: proposal.digest(),
        });
        self.evaluate_items(&items, hooks)
    }

    fn evaluate_items(&self, items: &[ChainItem], hooks: ScanHooks<'_>) -> SequenceVerdict {
        let mut open: Option<(&'static str, usize)> = None;
        for rule in self.rules() {
            if let Some(negative) = rule.negative_pattern() {
                match scan_negative(negative, items) {
                    NegativeResult::Breach { witness } => {
                        return SequenceVerdict::Breach {
                            rule_id: rule.id(),
                            witness,
                        };
                    }
                    NegativeResult::Open => {
                        if open.is_none() {
                            open = Some((rule.id(), 1));
                        }
                    }
                    NegativeResult::Clear => {}
                }
                continue;
            }
            match scan(rule.pattern(), items, hooks) {
                ScanResult::Complete { positions } => {
                    return SequenceVerdict::Breach {
                        rule_id: rule.id(),
                        witness: positions,
                    };
                }
                ScanResult::Prefix { positions } => {
                    if open.is_none() && !positions.is_empty() {
                        open = Some((rule.id(), positions.len()));
                    }
                }
                ScanResult::Undecoded { matched_prefix } => {
                    if open.is_none() && matched_prefix >= 1 {
                        open = Some((rule.id(), matched_prefix));
                    }
                }
                ScanResult::Empty => {}
            }
        }
        match open {
            Some((rule_id, matched_prefix)) => SequenceVerdict::Open {
                rule_id,
                matched_prefix,
            },
            None => SequenceVerdict::Clear,
        }
    }
}

/// The chain's records, as the matcher sees them.
fn items_of(ledger: &Ledger) -> Vec<ChainItem> {
    ledger
        .iter()
        .map(|entry| ChainItem {
            seq: entry.receipt.seq,
            actor: entry.receipt.actor,
            action_kind: entry.receipt.action_kind,
            payload_digest: entry.receipt.payload_digest,
        })
        .collect()
}
