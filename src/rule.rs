//! Rules: named sequence patterns, relational steps, negative patterns, and
//! the matchers that find them in a chain.
//!
//! A sequence rule is a name and an ordered list of steps. The steps must
//! appear on the chain **in order**, but not necessarily next to each other:
//! a pattern matches an ordered subsequence of the chain's records.
//!
//! A relational step adds a constraint against an earlier matched step:
//! the same actor, or the same payload field once a caller-supplied decoder
//! has recovered the bytes. A negative rule says that X must NOT follow Y
//! within k chain records.
//!
//! Existing [`SequencePattern::new`] and [`PatternStep::new`] behaviour is
//! unchanged. Relational and negative shapes are new constructors.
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
//!   receipt either, for the same reason;
//! - a relational step that names a prior step that is not earlier in the
//!   same pattern could never bind;
//! - a payload-field relation with an empty field name could never be read;
//! - a negative window of zero records could never catch a following step.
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
    /// A payload-field relation named an empty field. Such a field could
    /// never be read, so the step could never fire.
    EmptyPayloadField,
    /// A relational step named a prior step that is not earlier in the same
    /// pattern. Such a binding could never be resolved.
    InvalidPriorStep,
    /// A negative pattern named a window of zero records. Nothing can follow
    /// within zero steps, so the rule could never fire.
    ZeroWindow,
    /// A negative pattern carried a relational constraint. Negative steps
    /// match actor, action kind and payload digest only.
    NegativeRelation,
}

impl core::fmt::Display for RuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EmptyRuleId => f.write_str("rule id is empty"),
            Self::EmptyPattern => f.write_str("pattern has no steps"),
            Self::EmptyActionKind => f.write_str("pattern step has an empty action kind"),
            Self::EmptyActorConstraint => f.write_str("pattern step constrains an empty actor"),
            Self::EmptyPayloadField => f.write_str("payload-field relation names an empty field"),
            Self::InvalidPriorStep => {
                f.write_str("relational step names a prior step that is not earlier in the pattern")
            }
            Self::ZeroWindow => f.write_str("negative pattern window is zero"),
            Self::NegativeRelation => {
                f.write_str("negative pattern steps carry no relational constraints")
            }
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
///
/// Relational constraints (`same actor as` an earlier step, `same payload
/// field as` an earlier step) are applied by the pattern scan, which can see
/// the earlier match. [`PatternStep::matches`] remains the base check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PatternStep {
    action_kind: &'static str,
    actor: Option<&'static str>,
    payload_digest: Option<Digest>,
    same_actor_as: Option<usize>,
    same_payload_field: Option<(&'static str, usize)>,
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
            same_actor_as: None,
            same_payload_field: None,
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

    /// Constrain the step to the same actor as an earlier step of the same
    /// pattern.
    ///
    /// The prior-step index is checked when the pattern is built: it must
    /// name an earlier step.
    pub fn with_same_actor_as(mut self, prior_step: usize) -> Self {
        self.same_actor_as = Some(prior_step);
        self
    }

    /// Constrain the step to the same payload field as an earlier step.
    ///
    /// The field bytes are recovered by the caller-supplied decoder hook.
    /// Refuses an empty field name.
    pub fn with_same_payload_field_as(
        mut self,
        field: &'static str,
        prior_step: usize,
    ) -> Result<Self, RuleError> {
        if field.is_empty() {
            return Err(RuleError::EmptyPayloadField);
        }
        self.same_payload_field = Some((field, prior_step));
        Ok(self)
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

    /// The earlier step this step must share an actor with, if any.
    pub fn same_actor_as(&self) -> Option<usize> {
        self.same_actor_as
    }

    /// The payload-field relation this step carries, if any: `(field, prior_step)`.
    pub fn same_payload_field_as(&self) -> Option<(&'static str, usize)> {
        self.same_payload_field
    }

    /// Whether this step carries a relational constraint.
    pub fn is_relational(&self) -> bool {
        self.same_actor_as.is_some() || self.same_payload_field.is_some()
    }

    /// Whether this step matches a chain record on the base constraints.
    ///
    /// Relational constraints are not applied here: they need the earlier
    /// match, which only the pattern scan can see.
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
    /// empty chain, and so could not discriminate anything. Also refuses a
    /// relational step whose prior-step index is not earlier in this pattern.
    pub fn new(steps: Vec<PatternStep>) -> Result<Self, RuleError> {
        if steps.is_empty() {
            return Err(RuleError::EmptyPattern);
        }
        for (index, step) in steps.iter().enumerate() {
            if let Some(prior) = step.same_actor_as {
                if prior >= index {
                    return Err(RuleError::InvalidPriorStep);
                }
            }
            if let Some((_, prior)) = step.same_payload_field {
                if prior >= index {
                    return Err(RuleError::InvalidPriorStep);
                }
            }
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

    /// Whether any step carries a payload-field relation.
    pub fn needs_payload_decoder(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.same_payload_field.is_some())
    }
}

/// A negative pattern: `forbidden` must NOT follow `antecedent` within
/// `within` chain records.
///
/// The window counts every chain record after the antecedent, including
/// governance receipts. `within = 0` is refused: nothing can follow within
/// zero steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegativePattern {
    antecedent: PatternStep,
    forbidden: PatternStep,
    within: usize,
}

impl NegativePattern {
    /// A negative pattern: `forbidden` must NOT follow `antecedent` within
    /// `within` chain records.
    pub fn new(
        antecedent: PatternStep,
        forbidden: PatternStep,
        within: usize,
    ) -> Result<Self, RuleError> {
        if within == 0 {
            return Err(RuleError::ZeroWindow);
        }
        if antecedent.is_relational() || forbidden.is_relational() {
            return Err(RuleError::NegativeRelation);
        }
        Ok(Self {
            antecedent,
            forbidden,
            within,
        })
    }

    /// The step that opens the window.
    pub fn antecedent(&self) -> &PatternStep {
        &self.antecedent
    }

    /// The step that must not appear inside the window.
    pub fn forbidden(&self) -> &PatternStep {
        &self.forbidden
    }

    /// How many chain records after the antecedent the window covers.
    pub fn within(&self) -> usize {
        self.within
    }
}

/// The body of a policy rule.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RuleBody {
    Sequence(SequencePattern),
    Negative(Box<NegativePattern>),
}

/// A policy rule: a name and the pattern that violates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    id: &'static str,
    body: RuleBody,
    /// Inspection pattern. For a sequence rule this is the forbidden
    /// pattern. For a negative rule this is `[antecedent, forbidden]` and is
    /// not scanned as a positive subsequence.
    pattern: SequencePattern,
    note: &'static str,
}

impl PolicyRule {
    /// A named rule over a sequence pattern.
    ///
    /// Refuses an empty id: a refusal that cannot name its rule is not
    /// auditable.
    pub fn new(id: &'static str, pattern: SequencePattern) -> Result<Self, RuleError> {
        if id.is_empty() {
            return Err(RuleError::EmptyRuleId);
        }
        Ok(Self {
            id,
            body: RuleBody::Sequence(pattern.clone()),
            pattern,
            note: "",
        })
    }

    /// A named rule over a negative pattern.
    ///
    /// Refuses an empty id. The inspection [`PolicyRule::pattern`] returns
    /// the two named steps in order `[antecedent, forbidden]`; the rule
    /// itself fires on the negative condition, not on that positive
    /// subsequence.
    pub fn negative(id: &'static str, negative: NegativePattern) -> Result<Self, RuleError> {
        if id.is_empty() {
            return Err(RuleError::EmptyRuleId);
        }
        let pattern = SequencePattern::new(vec![negative.antecedent, negative.forbidden])?;
        Ok(Self {
            id,
            body: RuleBody::Negative(Box::new(negative)),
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

    /// The pattern the rule forbids, for a sequence rule.
    ///
    /// For a negative rule this returns the two named steps in order
    /// `[antecedent, forbidden]` for inspection. Matching a negative rule
    /// uses [`PolicyRule::negative_pattern`], not this positive list.
    pub fn pattern(&self) -> &SequencePattern {
        &self.pattern
    }

    /// The negative pattern, if this rule is negative.
    pub fn negative_pattern(&self) -> Option<&NegativePattern> {
        match &self.body {
            RuleBody::Negative(pattern) => Some(pattern.as_ref()),
            RuleBody::Sequence(_) => None,
        }
    }

    /// Whether this rule is a negative pattern.
    pub fn is_negative(&self) -> bool {
        matches!(self.body, RuleBody::Negative(_))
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

/// Digest-to-bytes hook supplied by the caller.
pub(crate) type PayloadDecoderHook<'a> = &'a dyn Fn(&Digest) -> Option<Vec<u8>>;

/// Bytes-and-field-name hook supplied by the caller.
pub(crate) type FieldReaderHook<'a> = &'a dyn Fn(&[u8], &str) -> Option<Vec<u8>>;

/// Caller-supplied hooks the payload-field matcher needs.
#[derive(Clone, Copy)]
pub(crate) struct ScanHooks<'a> {
    pub(crate) decoder: Option<PayloadDecoderHook<'a>>,
    pub(crate) field_reader: Option<FieldReaderHook<'a>>,
}

impl ScanHooks<'_> {
    pub(crate) fn none() -> Self {
        Self {
            decoder: None,
            field_reader: None,
        }
    }
}

/// What the sequence matcher found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScanResult {
    /// The whole pattern matched. Positions are in pattern order.
    Complete { positions: Vec<u64> },
    /// A prefix of the pattern matched.
    Prefix { positions: Vec<u64> },
    /// Nothing matched.
    Empty,
    /// An action-kind prefix landed, but a payload-field relation could not
    /// be checked. Refuse-closed: this is never treated as Clear.
    Undecoded { matched_prefix: usize },
}

/// What the negative matcher found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NegativeResult {
    /// The forbidden step landed inside a window.
    Breach { witness: Vec<u64> },
    /// An antecedent landed and its window is still open.
    Open,
    /// No window is open and none was violated.
    Clear,
}

/// Scan a pattern over a chain, earliest match first.
///
/// Greedy earliest-match is optimal for subsequence matching: matching each
/// step at the earliest position after the previous one leaves every later
/// step as much of the chain as possible, so the number of matched steps is
/// maximal. The result is therefore the longest prefix of the pattern that
/// has landed, and the witness positions are exact.
///
/// Relational constraints are applied against the already-matched earlier
/// steps. A payload-field relation that cannot be checked is `Undecoded`,
/// never a silent non-match that would let the chain look Clear.
pub(crate) fn scan(
    pattern: &SequencePattern,
    items: &[ChainItem],
    hooks: ScanHooks<'_>,
) -> ScanResult {
    if pattern.needs_payload_decoder() && (hooks.decoder.is_none() || hooks.field_reader.is_none())
    {
        let prefix = action_prefix_len(pattern, items);
        return if prefix == 0 {
            ScanResult::Empty
        } else {
            ScanResult::Undecoded {
                matched_prefix: prefix,
            }
        };
    }

    let mut positions: Vec<u64> = Vec::with_capacity(pattern.steps.len());
    let mut matched_indices: Vec<usize> = Vec::with_capacity(pattern.steps.len());
    let mut cursor = 0usize;
    for step in pattern.steps() {
        let mut found = None;
        while cursor < items.len() {
            let item = &items[cursor];
            match step_matches(step, item, items, &matched_indices, hooks) {
                StepMatch::Yes => {
                    found = Some(cursor);
                    cursor += 1;
                    break;
                }
                StepMatch::No => {
                    cursor += 1;
                }
                StepMatch::Undecoded => {
                    let matched_prefix = positions.len() + 1;
                    return ScanResult::Undecoded { matched_prefix };
                }
            }
        }
        match found {
            Some(index) => {
                positions.push(items[index].seq);
                matched_indices.push(index);
            }
            None => {
                return if positions.is_empty() {
                    ScanResult::Empty
                } else {
                    ScanResult::Prefix { positions }
                };
            }
        }
    }
    ScanResult::Complete { positions }
}

/// Scan a negative pattern over a chain.
///
/// Every antecedent match opens a window of the next `within` records. If
/// the forbidden step lands inside any window, the rule breaches. If any
/// window is still open and none has been violated, the rule is Open. If
/// every window closed with no forbidden step, the rule is Clear.
pub(crate) fn scan_negative(pattern: &NegativePattern, items: &[ChainItem]) -> NegativeResult {
    let mut open_window = false;
    for (index, item) in items.iter().enumerate() {
        if !pattern
            .antecedent
            .matches(item.actor, item.action_kind, item.payload_digest)
        {
            continue;
        }
        let window_end = index
            .saturating_add(pattern.within)
            .min(items.len().saturating_sub(1));
        let mut violated = None;
        for later in items.iter().take(window_end + 1).skip(index + 1) {
            if pattern
                .forbidden
                .matches(later.actor, later.action_kind, later.payload_digest)
            {
                violated = Some(later.seq);
                break;
            }
        }
        if let Some(forbidden_seq) = violated {
            return NegativeResult::Breach {
                witness: vec![item.seq, forbidden_seq],
            };
        }
        let records_after = items.len().saturating_sub(index + 1);
        if records_after < pattern.within {
            open_window = true;
        }
    }
    if open_window {
        NegativeResult::Open
    } else {
        NegativeResult::Clear
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepMatch {
    Yes,
    No,
    Undecoded,
}

fn step_matches(
    step: &PatternStep,
    item: &ChainItem,
    items: &[ChainItem],
    matched_indices: &[usize],
    hooks: ScanHooks<'_>,
) -> StepMatch {
    if !step.matches(item.actor, item.action_kind, item.payload_digest) {
        return StepMatch::No;
    }
    if let Some(prior) = step.same_actor_as {
        let prior_item = &items[matched_indices[prior]];
        if prior_item.actor != item.actor {
            return StepMatch::No;
        }
    }
    if let Some((field, prior)) = step.same_payload_field {
        let decoder = match hooks.decoder {
            Some(decoder) => decoder,
            None => return StepMatch::Undecoded,
        };
        let reader = match hooks.field_reader {
            Some(reader) => reader,
            None => return StepMatch::Undecoded,
        };
        let prior_item = &items[matched_indices[prior]];
        let current_bytes = match decoder(&item.payload_digest) {
            Some(bytes) => bytes,
            None => return StepMatch::Undecoded,
        };
        let prior_bytes = match decoder(&prior_item.payload_digest) {
            Some(bytes) => bytes,
            None => return StepMatch::Undecoded,
        };
        let current_field = match reader(&current_bytes, field) {
            Some(bytes) => bytes,
            None => return StepMatch::Undecoded,
        };
        let prior_field = match reader(&prior_bytes, field) {
            Some(bytes) => bytes,
            None => return StepMatch::Undecoded,
        };
        if current_field != prior_field {
            return StepMatch::No;
        }
    }
    StepMatch::Yes
}

/// Longest action-kind/actor prefix, ignoring payload-field relations.
///
/// Used when a payload-field rule cannot look: if any step's base
/// constraints have landed, the chain is not Clear.
fn action_prefix_len(pattern: &SequencePattern, items: &[ChainItem]) -> usize {
    let mut matched = 0usize;
    let mut cursor = 0usize;
    let mut matched_indices: Vec<usize> = Vec::new();
    for step in pattern.steps() {
        let mut found = None;
        while cursor < items.len() {
            let item = &items[cursor];
            if step.matches(item.actor, item.action_kind, item.payload_digest) {
                let actor_ok = match step.same_actor_as {
                    Some(prior) => items[matched_indices[prior]].actor == item.actor,
                    None => true,
                };
                if actor_ok {
                    found = Some(cursor);
                    cursor += 1;
                    break;
                }
            }
            cursor += 1;
        }
        match found {
            Some(index) => {
                matched += 1;
                matched_indices.push(index);
            }
            None => break,
        }
    }
    matched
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
