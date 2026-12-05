pub mod loader;
pub mod model;
pub mod schema;

#[allow(unused_imports)]
pub use loader::{
    discover_and_load_models, load_attack_mappings, load_cwe_attack_mappings,
    load_embedded_attack_mappings, load_embedded_invariant_rules, load_embedded_rules,
    load_embedded_rules_for_subdir, load_framework_model_file, load_invariant_rules, load_rules,
};
#[allow(unused_imports)]
pub use model::{
    AttackMappingFile, CweAttackMapping, CweRuleBucket, FrameworkModel, GuardPattern,
    InvariantRule, Kind, LoadedModel, Pattern, RuleIndex, RuleSet, TaskQueueModel,
    TaxonomyDefinition,
};
#[allow(unused_imports)]
pub use schema::{
    ParsedModel, ValidationError, is_valid_cwe_id, parse_and_validate_str,
    validate_framework_model, validate_model_file,
};

impl RuleSet {
    /// Returns all active CWE identifiers in deterministic sorted order: the union of
    /// `loader::IN_SCOPE_CWES` and every `cwe_id` present in `self.rules`.
    pub fn active_cwes(&self) -> Vec<&str> {
        let mut set: std::collections::BTreeSet<&str> =
            loader::IN_SCOPE_CWES.iter().copied().collect();
        set.extend(self.rules.iter().map(|r| r.cwe_id.as_str()));
        set.into_iter().collect()
    }

    /// Returns only CWEs that declare at least one `Kind::Sink` rule in deterministic sorted order.
    /// Any CWE without a sink rule can never emit a taint finding or summary sink hit.
    pub fn active_taint_cwes(&self) -> Vec<&str> {
        let mut set: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for r in &self.rules {
            if r.kind == Kind::Sink {
                set.insert(r.cwe_id.as_str());
            }
        }
        set.into_iter().collect()
    }
}

