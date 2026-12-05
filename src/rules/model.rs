//! `DetectionRule` (data-model.md) and its closed `Kind` set (constitution Principle III: the
//! taint engine's state machine is closed over exactly these four kinds, so an unrecognized
//! `kind` in a rule file is a load-time error, not a silently-ignored rule — see `loader`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DetectionRule {
    pub cwe_id: String,
    pub kind: Kind,
    pub pattern: Pattern,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Source,
    Propagator,
    Sanitizer,
    Sink,
    Invariant,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum GuardPattern {
    Decorator { decorator: String },
    Dependency { dependency: String },
    CallCheck { call: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct InvariantRule {
    pub cwe_id: String,
    pub description: String,
    pub target_action: Pattern,
    pub required_guards: Vec<GuardPattern>,
}

/// A rule's structural match against the IR (never raw source text — Principle I).
///
/// The pattern vocabulary here is slightly richer than `contracts/detection-rule-schema.md`'s
/// original single worked example (`{call: "..."}`) showed: verifying every Phase 1 rule
/// against the real `bsommers/synth` fixtures (research.md #2's own caveat) surfaced two CWEs
/// whose sink isn't a call at all —
/// CWE-020 (`[0] * requested_size`, a list-repetition operation) and CWE-079 (the function's
/// *return value* itself, since the corpus has no HTML-rendering call to key off). Both are
/// still declarative, structural patterns, not hardcoded per-CWE engine logic — see
/// `engine::propagate` for how each is matched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum Pattern {
    /// Matches a call whose flattened dotted name equals `call` (e.g. `"os.system"`,
    /// `"eval"`). Used by every `source`... no — used by every `sink`/`sanitizer` rule in this
    /// corpus except CWE-020's and CWE-079's sinks.
    Call {
        call: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyword_args: Option<std::collections::BTreeMap<String, String>>,
        /// Optional receiver type constraint (single type or `|`-separated alternatives, e.g.
        /// `"HttpResponse|Response|HttpResponseBase"`). When present and the call's receiver type
        /// is statically known, the rule matches only if the receiver type matches (`MODEL-03`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receiver_type: Option<String>,
    },
    /// Matches any function parameter. Phase 1's only source pattern: per
    /// BETTER_SCANNER.md #5.3's own framing ("given tainted parameter X..."), a function's
    /// parameters are the taint source, not a named API call — this corpus never calls
    /// `input()`/reads a request object, it analyzes functions in isolation.
    Parameter { parameter: String },
    /// Matches a `list`/`tuple` *repetition* (`[0] * n`) whose non-collection operand is
    /// tainted — CWE-020's sink shape in this corpus.
    ListRepetition { list_repetition: bool },
    /// Matches "the function's return value is tainted" as the sink itself — CWE-079's shape
    /// in this corpus (no template/response call to key off; see the module-level note above).
    ReturnValue { return_value: bool },
    /// Matches a decorator on a function or endpoint (e.g. `csrf_exempt`).
    Decorator { decorator: String },
    /// Matches hardcoded credential assignments or parameters (CWE-798).
    SecretAssignment { secret_assignment: bool },
}

/// Declarative Framework Model Pack (Phase 8, `specs/014-declarative-framework-schema`).
/// Allows external definitions of sources, sinks, sanitizers, invariants, and task queues
/// without modifying engine Rust core.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrameworkModel {
    pub name: String,
    pub version: String,
    pub framework: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub rules: Vec<DetectionRule>,
    #[serde(default)]
    pub invariants: Vec<InvariantRule>,
    #[serde(default)]
    pub task_queues: Option<TaskQueueModel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskQueueModel {
    #[serde(default)]
    pub dispatch_methods: Vec<String>,
    #[serde(default)]
    pub queue_methods: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModel {
    pub source_path: std::path::PathBuf,
    pub model: FrameworkModel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackMappingFile {
    pub version: String,
    pub taxonomies: Vec<TaxonomyDefinition>,
    pub mappings: Vec<CweAttackMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaxonomyDefinition {
    pub name: String,
    pub version: String,
    pub organization: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(
        rename = "informationUri",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub information_uri: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CweAttackMapping {
    pub cwe_id: String,
    pub capec_id: String,
    pub capec_name: String,
    #[serde(default)]
    pub attack_technique_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack_name: Option<String>,
    #[serde(default)]
    pub atlas_technique_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atlas_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_url: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub rules: Vec<DetectionRule>,
    pub invariant_rules: Vec<InvariantRule>,
    pub attack_mappings: Option<AttackMappingFile>,
    pub loaded_models: Vec<LoadedModel>,
    pub custom_dispatch_methods: Vec<String>,
    pub custom_queue_methods: Vec<String>,
}

impl RuleSet {
    pub fn for_kind(&self, cwe_id: &str, kind: Kind) -> impl Iterator<Item = &DetectionRule> {
        self.rules
            .iter()
            .filter(move |r| r.cwe_id == cwe_id && r.kind == kind)
    }

    pub fn sinks(&self) -> impl Iterator<Item = &DetectionRule> {
        self.rules.iter().filter(|r| r.kind == Kind::Sink)
    }

    pub fn sanitizers_for(&self, cwe_id: &str) -> impl Iterator<Item = &DetectionRule> {
        self.for_kind(cwe_id, Kind::Sanitizer)
    }

    pub fn attack_mappings_for(&self, cwe_id: &str) -> impl Iterator<Item = &CweAttackMapping> {
        self.attack_mappings
            .as_ref()
            .into_iter()
            .flat_map(move |m| {
                m.mappings
                    .iter()
                    .filter(move |entry| entry.cwe_id == cwe_id)
            })
    }
}

/// Pre-indexed per-CWE rule buckets built once per scan so taint propagation performs O(1)
/// CWE lookups instead of scanning all rules on every AST node.
#[derive(Debug, Default, Clone)]
pub struct CweRuleBucket {
    pub sources: Vec<usize>,
    pub sinks: Vec<usize>,
    pub sanitizers: Vec<usize>,
    pub source_is_any_param: bool,
    pub sink_is_return_value: bool,
    pub sink_is_list_repetition: bool,
}

#[derive(Debug, Default, Clone)]
pub struct RuleIndex {
    pub by_cwe: std::collections::HashMap<String, CweRuleBucket>,
}

impl RuleIndex {
    pub fn build(rules: &RuleSet) -> Self {
        let mut by_cwe: std::collections::HashMap<String, CweRuleBucket> =
            std::collections::HashMap::new();
        for (idx, r) in rules.rules.iter().enumerate() {
            let bucket = by_cwe.entry(r.cwe_id.clone()).or_default();
            match r.kind {
                Kind::Source => {
                    if matches!(&r.pattern, Pattern::Parameter { parameter } if parameter == "any") {
                        bucket.source_is_any_param = true;
                    }
                    bucket.sources.push(idx);
                }
                Kind::Sink => {
                    match r.pattern {
                        Pattern::ReturnValue { return_value: true } => {
                            bucket.sink_is_return_value = true;
                        }
                        Pattern::ListRepetition {
                            list_repetition: true,
                        } => {
                            bucket.sink_is_list_repetition = true;
                        }
                        _ => {}
                    }
                    bucket.sinks.push(idx);
                }
                Kind::Sanitizer => bucket.sanitizers.push(idx),
                Kind::Propagator | Kind::Invariant => {}
            }
        }
        Self { by_cwe }
    }

    pub fn bucket(&self, cwe_id: &str) -> Option<&CweRuleBucket> {
        self.by_cwe.get(cwe_id)
    }
}
