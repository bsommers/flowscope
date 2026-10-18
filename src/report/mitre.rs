//! Canonical MITRE CWE / CAPEC / ATT&CK / ATLAS and OWASP Top 10 taxonomy resolver (`DRY-02`).
//!
//! Backed by `rules/mappings/mitre.json` so report and PR generators share a single source of truth
//! without duplicating hardcoded `match cwe_id` lookup tables.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::rules::AttackMappingFile;

const MITRE_JSON: &str = include_str!("../../rules/mappings/mitre.json");

/// Metadata for a CAPEC attack pattern citation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapecCitation {
    pub id: &'static str,
    pub name: &'static str,
    pub num: &'static str,
}

/// Metadata for a MITRE ATT&CK technique citation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackCitation {
    pub id: &'static str,
    pub name: &'static str,
}

/// Metadata for a MITRE ATLAS technique citation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtlasCitation {
    pub id: &'static str,
    pub name: &'static str,
}

/// Metadata for an OWASP Top 10 citation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwaspCitation {
    pub category: &'static str,
    pub url: &'static str,
}

/// Canonical taxonomy entry for a single CWE loaded from `rules/mappings/mitre.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitreEntry {
    pub cwe_id: String,
    pub capec_id: String,
    pub capec_name: String,
    pub capec_num: String,
    pub attack_technique_ids: Vec<String>,
    pub attack_name: Option<String>,
    pub atlas_technique_ids: Vec<String>,
    pub atlas_name: Option<String>,
    pub owasp_category: Option<String>,
    pub owasp_url: Option<String>,
}

/// Canonical taxonomy lookup table backed by `rules/mappings/mitre.json`.
#[derive(Debug, Clone, Copy)]
pub struct MitreMapper {
    entries: &'static HashMap<String, MitreEntry>,
}

static MITRE_ENTRIES: OnceLock<HashMap<String, MitreEntry>> = OnceLock::new();
static MITRE_MAPPER: OnceLock<MitreMapper> = OnceLock::new();

impl MitreMapper {
    /// Returns the process-wide canonical `MitreMapper` loaded from `rules/mappings/mitre.json`.
    pub fn global() -> &'static MitreMapper {
        MITRE_MAPPER.get_or_init(|| {
            let entries = MITRE_ENTRIES.get_or_init(|| {
                let parsed: AttackMappingFile = serde_json::from_str(MITRE_JSON)
                    .expect("rules/mappings/mitre.json must be valid AttackMappingFile JSON");
                parsed
                    .mappings
                    .into_iter()
                    .map(|m| {
                        let capec_num = m.capec_id.trim_start_matches("CAPEC-").to_string();
                        let entry = MitreEntry {
                            cwe_id: m.cwe_id.clone(),
                            capec_id: m.capec_id,
                            capec_name: m.capec_name,
                            capec_num,
                            attack_technique_ids: m.attack_technique_ids,
                            attack_name: m.attack_name,
                            atlas_technique_ids: m.atlas_technique_ids,
                            atlas_name: m.atlas_name,
                            owasp_category: m.owasp_category,
                            owasp_url: m.owasp_url,
                        };
                        (m.cwe_id, entry)
                    })
                    .collect()
            });
            MitreMapper { entries }
        })
    }

    /// Looks up the canonical `MitreEntry` for `cwe_id`.
    pub fn lookup(&self, cwe_id: &str) -> Option<&'static MitreEntry> {
        self.entries.get(cwe_id)
    }

    /// Resolves the canonical CAPEC attack pattern citation for `cwe_id`.
    pub fn resolve_capec(&self, cwe_id: &str) -> Option<CapecCitation> {
        let entry = self.lookup(cwe_id)?;
        if entry.capec_id.is_empty() {
            return None;
        }
        Some(CapecCitation {
            id: entry.capec_id.as_str(),
            name: entry.capec_name.as_str(),
            num: entry.capec_num.as_str(),
        })
    }

    /// Resolves the primary MITRE ATT&CK technique citation for `cwe_id`.
    pub fn resolve_attack(&self, cwe_id: &str) -> Option<AttackCitation> {
        let entry = self.lookup(cwe_id)?;
        let id = entry.attack_technique_ids.first()?.as_str();
        let name = entry.attack_name.as_deref().unwrap_or(id);
        Some(AttackCitation { id, name })
    }

    /// Resolves the primary MITRE ATLAS AI technique citation for `cwe_id`, if mapped.
    pub fn resolve_atlas(&self, cwe_id: &str) -> Option<AtlasCitation> {
        let entry = self.lookup(cwe_id)?;
        let id = entry.atlas_technique_ids.first()?.as_str();
        let name = entry.atlas_name.as_deref().unwrap_or(id);
        Some(AtlasCitation { id, name })
    }

    /// Resolves the OWASP Top 10 category citation for `cwe_id`, if mapped.
    pub fn resolve_owasp(&self, cwe_id: &str) -> Option<OwaspCitation> {
        let entry = self.lookup(cwe_id)?;
        Some(OwaspCitation {
            category: entry.owasp_category.as_deref()?,
            url: entry.owasp_url.as_deref()?,
        })
    }
}

/// Extracts numeric digits from a CWE ID and returns the MITRE CWE definition URL.
pub fn cwe_mitre_url(cwe_id: &str) -> Option<String> {
    let digits: String = cwe_id.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let num: u32 = digits.parse().ok()?;
    Some(format!("https://cwe.mitre.org/data/definitions/{num}.html"))
}

/// Resolves the canonical CAPEC attack pattern citation for a CWE ID.
pub fn resolve_capec(cwe_id: &str) -> Option<CapecCitation> {
    MitreMapper::global().resolve_capec(cwe_id)
}

/// Resolves the MITRE ATT&CK technique citation for a CWE ID.
pub fn resolve_attack(cwe_id: &str) -> Option<AttackCitation> {
    MitreMapper::global().resolve_attack(cwe_id)
}

/// Resolves the MITRE ATLAS technique citation for a CWE ID.
pub fn resolve_atlas(cwe_id: &str) -> Option<AtlasCitation> {
    MitreMapper::global().resolve_atlas(cwe_id)
}

/// Resolves the OWASP Top 10 category citation for a CWE ID.
pub fn resolve_owasp(cwe_id: &str) -> Option<OwaspCitation> {
    MitreMapper::global().resolve_owasp(cwe_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mitre_mapper_resolves_all_26_cwes() {
        let mapper = MitreMapper::global();
        let expected_cwes = [
            "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094", "CWE-125",
            "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306", "CWE-327", "CWE-328",
            "CWE-352", "CWE-362", "CWE-416", "CWE-434", "CWE-476", "CWE-502", "CWE-601",
            "CWE-787", "CWE-798", "CWE-862", "CWE-863", "CWE-918",
        ];
        for cwe in expected_cwes {
            let capec = mapper
                .resolve_capec(cwe)
                .unwrap_or_else(|| panic!("missing CAPEC citation for {cwe}"));
            assert!(capec.id.starts_with("CAPEC-"));
            assert!(!capec.num.is_empty());
            assert!(!capec.name.is_empty());

            let attack = mapper
                .resolve_attack(cwe)
                .unwrap_or_else(|| panic!("missing ATT&CK citation for {cwe}"));
            assert!(attack.id.starts_with('T'));
            assert!(!attack.name.is_empty());
        }
    }

    #[test]
    fn test_mitre_mapper_atlas_and_owasp_citations() {
        let atlas_094 = resolve_atlas("CWE-094").expect("CWE-094 ATLAS");
        assert_eq!(atlas_094.id, "AML.T0051");
        assert_eq!(atlas_094.name, "LLM Prompt Injection");

        let atlas_502 = resolve_atlas("CWE-502").expect("CWE-502 ATLAS");
        assert_eq!(atlas_502.id, "AML.T0010");
        assert_eq!(atlas_502.name, "ML Supply Chain Compromise");

        assert!(resolve_atlas("CWE-089").is_none());

        let owasp_089 = resolve_owasp("CWE-089").expect("CWE-089 OWASP");
        assert_eq!(owasp_089.category, "A03:2021-Injection");
        assert_eq!(owasp_089.url, "https://owasp.org/Top10/A03_2021-Injection/");

        let attack_327 = resolve_attack("CWE-327").expect("CWE-327 ATT&CK");
        assert_eq!(attack_327.id, "T1557");
        assert_eq!(attack_327.name, "Adversary-in-the-Middle");

        let attack_798 = resolve_attack("CWE-798").expect("CWE-798 ATT&CK");
        assert_eq!(attack_798.id, "T1552");
        assert_eq!(attack_798.name, "Unsecured Credentials");
    }
}
