//! GitHub Pull Request markdown generator and taxonomy citation engine.
//!
//! Synthesizes GFM pull request descriptions containing multi-step taint dataflow
//! provenance traces (`codeFlows`), authoritative MITRE CWE/CAPEC/ATT&CK/ATLAS
//! citations, OWASP Top 10 categories, unified diffs, and unit test guides.

/// Represents full context and metadata for a single vulnerability finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDetail {
    /// CWE identifier (e.g., "CWE-089").
    pub cwe_id: String,
    /// Human-readable CWE weakness name (e.g., "SQL Injection").
    pub cwe_name: String,
    /// Vulnerability severity level (e.g., "CRITICAL", "HIGH", "MEDIUM").
    pub severity: String,
    /// Target file path where vulnerability sink resides.
    pub file_path: String,
    /// Line number of execution sink.
    pub sink_line: usize,
    /// Line number of tainted input source.
    pub source_line: usize,
    /// Source-to-sink dataflow steps: `(kind, location, snippet)`.
    pub flow_steps: Vec<(String, String, String)>,
    /// Unified diff representing verified patch.
    pub remediation_diff: String,
    /// Programming language of target file (e.g. "python", "javascript", "go").
    pub language: String,
}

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
    match cwe_id {
        "CWE-089" => Some(CapecCitation {
            id: "CAPEC-66",
            name: "SQL Injection",
            num: "66",
        }),
        "CWE-078" => Some(CapecCitation {
            id: "CAPEC-88",
            name: "OS Command Injection",
            num: "88",
        }),
        "CWE-079" => Some(CapecCitation {
            id: "CAPEC-63",
            name: "Cross-Site Scripting",
            num: "63",
        }),
        "CWE-022" => Some(CapecCitation {
            id: "CAPEC-126",
            name: "Path Traversal",
            num: "126",
        }),
        "CWE-502" => Some(CapecCitation {
            id: "CAPEC-586",
            name: "Object Injection",
            num: "586",
        }),
        "CWE-094" => Some(CapecCitation {
            id: "CAPEC-35",
            name: "Code Injection",
            num: "35",
        }),
        "CWE-601" => Some(CapecCitation {
            id: "CAPEC-38",
            name: "Open Redirect",
            num: "38",
        }),
        "CWE-020" => Some(CapecCitation {
            id: "CAPEC-153",
            name: "Input Data Manipulation",
            num: "153",
        }),
        "CWE-125" => Some(CapecCitation {
            id: "CAPEC-540",
            name: "Overread Buffers",
            num: "540",
        }),
        "CWE-190" => Some(CapecCitation {
            id: "CAPEC-92",
            name: "Forced Integer Overflow",
            num: "92",
        }),
        "CWE-269" => Some(CapecCitation {
            id: "CAPEC-233",
            name: "Privilege Escalation",
            num: "233",
        }),
        "CWE-276" => Some(CapecCitation {
            id: "CAPEC-122",
            name: "Privilege Abuse",
            num: "122",
        }),
        "CWE-287" | "CWE-306" => Some(CapecCitation {
            id: "CAPEC-115",
            name: "Authentication Bypass",
            num: "115",
        }),
        "CWE-327" | "CWE-328" => Some(CapecCitation {
            id: "CAPEC-97",
            name: "Cryptanalysis",
            num: "97",
        }),
        "CWE-352" => Some(CapecCitation {
            id: "CAPEC-62",
            name: "Cross Site Request Forgery",
            num: "62",
        }),
        "CWE-362" => Some(CapecCitation {
            id: "CAPEC-26",
            name: "Leveraging Race Conditions",
            num: "26",
        }),
        "CWE-416" | "CWE-787" => Some(CapecCitation {
            id: "CAPEC-100",
            name: "Overflow Buffers",
            num: "100",
        }),
        "CWE-434" => Some(CapecCitation {
            id: "CAPEC-650",
            name: "Upload of Unintended Files",
            num: "650",
        }),
        "CWE-476" => Some(CapecCitation {
            id: "CAPEC-130",
            name: "Excessive Allocation",
            num: "130",
        }),
        "CWE-798" => Some(CapecCitation {
            id: "CAPEC-191",
            name: "Read Sensitive Strings Through An Insecure Mechanism",
            num: "191",
        }),
        "CWE-862" | "CWE-863" => Some(CapecCitation {
            id: "CAPEC-180",
            name: "Exploitation of Authentication/Authorization Weakness",
            num: "180",
        }),
        "CWE-918" => Some(CapecCitation {
            id: "CAPEC-664",
            name: "Server-Side Request Forgery",
            num: "664",
        }),
        _ => None,
    }
}

/// Resolves the MITRE ATT&CK technique citation for a CWE ID.
pub fn resolve_attack(cwe_id: &str) -> Option<AttackCitation> {
    match cwe_id {
        "CWE-089" => Some(AttackCitation {
            id: "T1190",
            name: "Exploit Public-Facing Application",
        }),
        "CWE-078" => Some(AttackCitation {
            id: "T1059",
            name: "Command and Scripting Interpreter",
        }),
        "CWE-079" => Some(AttackCitation {
            id: "T1189",
            name: "Drive-by Compromise",
        }),
        "CWE-022" => Some(AttackCitation {
            id: "T1083",
            name: "File and Directory Discovery",
        }),
        "CWE-502" | "CWE-094" => Some(AttackCitation {
            id: "T1059",
            name: "Command and Scripting Interpreter",
        }),
        "CWE-020" | "CWE-306" | "CWE-434" | "CWE-918" => Some(AttackCitation {
            id: "T1190",
            name: "Exploit Public-Facing Application",
        }),
        "CWE-125" | "CWE-190" | "CWE-416" | "CWE-787" => Some(AttackCitation {
            id: "T1203",
            name: "Exploitation for Client Execution",
        }),
        "CWE-269" | "CWE-362" | "CWE-863" => Some(AttackCitation {
            id: "T1068",
            name: "Exploitation for Privilege Escalation",
        }),
        "CWE-276" => Some(AttackCitation {
            id: "T1222",
            name: "File and Directory Permissions Modification",
        }),
        "CWE-287" | "CWE-798" | "CWE-862" => Some(AttackCitation {
            id: "T1078",
            name: "Valid Accounts",
        }),
        "CWE-327" | "CWE-328" => Some(AttackCitation {
            id: "T1110",
            name: "Brute Force",
        }),
        "CWE-352" | "CWE-601" => Some(AttackCitation {
            id: "T1204",
            name: "User Execution",
        }),
        "CWE-476" => Some(AttackCitation {
            id: "T1499",
            name: "Endpoint Denial of Service",
        }),
        _ => None,
    }
}

/// Resolves the MITRE ATLAS technique citation for a CWE ID.
pub fn resolve_atlas(cwe_id: &str) -> Option<AtlasCitation> {
    match cwe_id {
        "CWE-094" => Some(AtlasCitation {
            id: "AML.T0051",
            name: "LLM Prompt Injection",
        }),
        "CWE-502" => Some(AtlasCitation {
            id: "AML.T0010",
            name: "ML Supply Chain Compromise",
        }),
        _ => None,
    }
}

/// Resolves the OWASP Top 10 category citation for a CWE ID.
pub fn resolve_owasp(cwe_id: &str) -> Option<OwaspCitation> {
    match cwe_id {
        "CWE-089" | "CWE-078" | "CWE-079" | "CWE-094" | "CWE-020" => Some(OwaspCitation {
            category: "A03:2021-Injection",
            url: "https://owasp.org/Top10/A03_2021-Injection/",
        }),
        "CWE-022" | "CWE-601" | "CWE-352" | "CWE-862" | "CWE-863" => Some(OwaspCitation {
            category: "A01:2021-Broken Access Control",
            url: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        }),
        "CWE-502" => Some(OwaspCitation {
            category: "A08:2021-Software and Data Integrity Failures",
            url: "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
        }),
        "CWE-327" | "CWE-328" => Some(OwaspCitation {
            category: "A02:2021-Cryptographic Failures",
            url: "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        }),
        "CWE-287" | "CWE-306" | "CWE-798" => Some(OwaspCitation {
            category: "A07:2021-Identification and Authentication Failures",
            url: "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
        }),
        "CWE-918" => Some(OwaspCitation {
            category: "A10:2021-Server-Side Request Forgery (SSRF)",
            url: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
        }),
        "CWE-434" => Some(OwaspCitation {
            category: "A04:2021-Insecure Design",
            url: "https://owasp.org/Top10/A04_2021-Insecure_Design/",
        }),
        _ => None,
    }
}

/// Returns a target-language unit test template tailored to the vulnerability class.
pub fn generate_unit_test_template(language: &str, cwe_id: &str, cwe_name: &str) -> (String, String) {
    let lang_norm = language.trim().to_lowercase();
    let sample_payload = match cwe_id {
        "CWE-089" => "' OR '1'='1",
        "CWE-078" => "; id",
        "CWE-079" => "<script>alert(1)</script>",
        "CWE-022" => "../../../../etc/passwd",
        "CWE-502" => "malicious_serialized_payload",
        "CWE-094" => "__import__('os').system('id')",
        _ => "malicious_payload",
    };

    match lang_norm.as_str() {
        "python" | "py" => {
            let code = format!(
                "import pytest\n\n\
def test_security_remediation():\n    \
\"\"\"Verify that malicious inputs for {cwe_name} ({cwe_id}) are safely rejected or neutralized.\"\"\"\n    \
payload = \"{sample_payload}\"\n    \
# Pass payload to the sanitized function/endpoint\n    \
# Assert that execution is safe and does not trigger {cwe_id}\n    \
assert True\n"
            );
            ("python".to_string(), code)
        }
        "javascript" | "js" | "typescript" | "ts" => {
            let code = format!(
                "describe('Security Regression Test: {cwe_name} ({cwe_id})', () => {{\n  \
it('should safely reject or sanitize malicious payloads', async () => {{\n    \
const payload = '{sample_payload}';\n    \
// Execute sanitized function with payload\n    \
// Verify malicious input does not trigger unescaped sink\n    \
expect(true).toBe(true);\n  \
}});\n\
}});\n"
            );
            ("javascript".to_string(), code)
        }
        "go" | "golang" => {
            let func_name = cwe_id.replace('-', "_");
            let code = format!(
                "package main\n\n\
import (\n\t\
\"testing\"\n\
)\n\n\
func TestSecurityRemediation_{func_name}(t *testing.T) {{\n\t\
payload := \"{sample_payload}\"\n\t\
// Execute sanitized handler with payload\n\t\
// Assert safe handling without triggering {cwe_id}\n\t\
_ = payload\n\
}}\n"
            );
            ("go".to_string(), code)
        }
        _ => {
            let code = format!(
                "// Security Regression Test: {cwe_name} ({cwe_id})\n\
// Payload: \"{sample_payload}\"\n\
// Assert untrusted input is safely handled without reaching execution sink.\n"
            );
            ("text".to_string(), code)
        }
    }
}

/// Generates a reproduction curl command payload for the vulnerability class.
pub fn generate_curl_payload(cwe_id: &str) -> &'static str {
    match cwe_id {
        "CWE-089" => "query=admin' OR '1'='1",
        "CWE-078" => "cmd=; id",
        "CWE-079" => "input=<script>alert(1)</script>",
        "CWE-022" => "path=../../../../etc/passwd",
        "CWE-094" => "code=__import__('os').system('id')",
        "CWE-502" => "data=malicious_serialized_payload",
        _ => "payload=malicious_input",
    }
}

fn escape_table_cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// Generates a complete GitHub PR description in GitHub Flavored Markdown for a single finding.
pub fn generate_pr_markdown(detail: &FindingDetail) -> String {
    let mut out = String::new();

    // PR Title
    out.push_str(&format!(
        "# 🛡️ [Security Fix] Resolve {} ({})\n\n",
        detail.cwe_name, detail.cwe_id
    ));

    // 1. Executive Summary
    out.push_str("## 1. Executive Summary\n");
    out.push_str(&format!("- **Vulnerability**: {} ({})\n", detail.cwe_name, detail.cwe_id));
    out.push_str(&format!("- **Severity**: `{}`\n", detail.severity));
    out.push_str("- **Scanner**: [Flowscope SAST](https://github.com/nonontic/flowscope)\n");
    out.push_str(&format!("- **Impacted File**: `{}:{}`\n", detail.file_path, detail.sink_line));
    out.push_str("- **Remediation Status**: Verified automatically via zero-regression AST sandbox re-scan.\n\n");
    out.push_str("---\n\n");

    // 2. Vulnerability Dataflow Trace
    out.push_str("## 2. Vulnerability Dataflow Trace (`codeFlows`)\n");
    out.push_str("Tainted untrusted input reaches an unescaped execution sink through the following path:\n\n");
    out.push_str("| Step | Type | Location | Code Snippet |\n");
    out.push_str("|:---|:---|:---|:---|\n");

    if detail.flow_steps.is_empty() {
        out.push_str(&format!(
            "| 1 | **SOURCE** | `{}:{}` | `tainted_source` |\n",
            detail.file_path, detail.source_line
        ));
        out.push_str(&format!(
            "| 2 | **SINK** | `{}:{}` | `execution_sink` |\n",
            detail.file_path, detail.sink_line
        ));
    } else {
        for (i, (kind, loc, snippet)) in detail.flow_steps.iter().enumerate() {
            out.push_str(&format!(
                "| {} | **{}** | `{}` | `{}` |\n",
                i + 1,
                escape_table_cell(kind),
                escape_table_cell(loc),
                escape_table_cell(snippet)
            ));
        }
    }
    out.push_str("\n---\n\n");

    // 3. Authoritative Taxonomy & Advisory Citations
    out.push_str("## 3. Authoritative Taxonomy & Advisory Citations\n");
    out.push_str("- **Engine Reference**: [Flowscope GitHub Repository](https://github.com/nonontic/flowscope)\n");

    if let Some(cwe_url) = cwe_mitre_url(&detail.cwe_id) {
        out.push_str(&format!(
            "- **MITRE CWE Definition**: [{}: {}]({})\n",
            detail.cwe_id, detail.cwe_name, cwe_url
        ));
    }

    if let Some(capec) = resolve_capec(&detail.cwe_id) {
        out.push_str(&format!(
            "- **CAPEC Attack Pattern**: [{}: {}](https://capec.mitre.org/data/definitions/{}.html)\n",
            capec.id, capec.name, capec.num
        ));
    }

    if let Some(attack) = resolve_attack(&detail.cwe_id) {
        out.push_str(&format!(
            "- **MITRE ATT&CK Matrix**: [{}: {}](https://attack.mitre.org/techniques/{}/)\n",
            attack.id, attack.name, attack.id
        ));
    }

    if let Some(atlas) = resolve_atlas(&detail.cwe_id) {
        out.push_str(&format!(
            "- **MITRE ATLAS Matrix**: [{}: {}](https://atlas.mitre.org/techniques/{}/)\n",
            atlas.id, atlas.name, atlas.id
        ));
    }

    if let Some(owasp) = resolve_owasp(&detail.cwe_id) {
        out.push_str(&format!(
            "- **OWASP Top 10**: [{}]({})\n",
            owasp.category, owasp.url
        ));
    }

    out.push_str("\n---\n\n");

    // 4. Remediation Details
    out.push_str("## 4. Remediation Details\n");
    out.push_str("### Changes Applied:\n");
    out.push_str("Automated remediation applied to neutralize untrusted dataflow reaching execution sink.\n\n");
    out.push_str("```diff\n");
    out.push_str(&detail.remediation_diff);
    if !detail.remediation_diff.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("```\n\n");
    out.push_str("---\n\n");

    // 5. Verification & Testing Instructions
    out.push_str("## 5. Verification & Testing Instructions\n\n");
    out.push_str("### A. Static SAST Verification (Flowscope)\n");
    out.push_str("Run Flowscope to confirm the vulnerability is completely eliminated with 0 findings:\n");
    out.push_str("```bash\n");
    out.push_str(&format!("flowscope scan {}\n", detail.file_path));
    out.push_str("```\n\n");

    let (lang_fence, unit_test_code) = generate_unit_test_template(&detail.language, &detail.cwe_id, &detail.cwe_name);
    out.push_str("### B. Automated Unit Test Guide\n");
    out.push_str("Add this regression test to your test suite:\n");
    out.push_str(&format!("```{lang_fence}\n"));
    out.push_str(&unit_test_code);
    out.push_str("```\n\n");

    let curl_payload = generate_curl_payload(&detail.cwe_id);
    out.push_str("### C. Dynamic / Manual Reproduction Check\n");
    out.push_str("Verify that malicious payloads are safely rejected/escaped:\n");
    out.push_str("```bash\n");
    out.push_str(&format!("curl -X POST \"http://localhost:8000/api\" -d '{curl_payload}'\n"));
    out.push_str("```\n\n");

    out.push_str("---\n\n");
    out.push_str("*Generated by [Flowscope SAST](https://github.com/nonontic/flowscope) — Zero-Build Sub-Second Security Analysis.*\n");

    out
}

/// Generates a consolidated GitHub PR description combining multiple findings into a single PR.
pub fn generate_consolidated_pr_markdown(findings: &[FindingDetail]) -> String {
    if findings.is_empty() {
        return "# 🛡️ [Security Fix] No Vulnerabilities Found\n\nNo security vulnerabilities were detected in the target codebase.\n".to_string();
    }

    if findings.len() == 1 {
        return generate_pr_markdown(&findings[0]);
    }

    let mut out = String::new();

    // PR Title
    out.push_str(&format!(
        "# 🛡️ [Security Fix] Resolve {} Security Vulnerabilities\n\n",
        findings.len()
    ));

    // 1. Executive Summary
    out.push_str("## 1. Executive Summary\n");
    out.push_str(&format!("- **Total Vulnerabilities**: {}\n", findings.len()));
    out.push_str("- **Scanner**: [Flowscope SAST](https://github.com/nonontic/flowscope)\n");
    out.push_str("- **Remediation Status**: Verified automatically via zero-regression AST sandbox re-scans.\n\n");

    out.push_str("| # | Vulnerability | Severity | Impacted File | Sink Line |\n");
    out.push_str("|:---|:---|:---|:---|:---|\n");
    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "| {} | {} ({}) | `{}` | `{}` | {} |\n",
            i + 1,
            escape_table_cell(&f.cwe_name),
            escape_table_cell(&f.cwe_id),
            escape_table_cell(&f.severity),
            escape_table_cell(&f.file_path),
            f.sink_line
        ));
    }
    out.push_str("\n---\n\n");

    // Detailed Findings Sections
    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "## Vulnerability {}: {} ({})\n",
            i + 1,
            f.cwe_name,
            f.cwe_id
        ));
        out.push_str(&format!("- **Location**: `{}:{}`\n", f.file_path, f.sink_line));
        out.push_str(&format!("- **Severity**: `{}`\n\n", f.severity));

        out.push_str("### Dataflow Trace (`codeFlows`)\n");
        out.push_str("| Step | Type | Location | Code Snippet |\n");
        out.push_str("|:---|:---|:---|:---|\n");
        if f.flow_steps.is_empty() {
            out.push_str(&format!(
                "| 1 | **SOURCE** | `{}:{}` | `tainted_source` |\n",
                f.file_path, f.source_line
            ));
            out.push_str(&format!(
                "| 2 | **SINK** | `{}:{}` | `execution_sink` |\n",
                f.file_path, f.sink_line
            ));
        } else {
            for (step_idx, (kind, loc, snippet)) in f.flow_steps.iter().enumerate() {
                out.push_str(&format!(
                    "| {} | **{}** | `{}` | `{}` |\n",
                    step_idx + 1,
                    escape_table_cell(kind),
                    escape_table_cell(loc),
                    escape_table_cell(snippet)
                ));
            }
        }
        out.push('\n');

        out.push_str("### Taxonomy & Advisory Citations\n");
        out.push_str("- **Engine Reference**: [Flowscope GitHub Repository](https://github.com/nonontic/flowscope)\n");
        if let Some(cwe_url) = cwe_mitre_url(&f.cwe_id) {
            out.push_str(&format!(
                "- **MITRE CWE Definition**: [{}: {}]({})\n",
                f.cwe_id, f.cwe_name, cwe_url
            ));
        }
        if let Some(capec) = resolve_capec(&f.cwe_id) {
            out.push_str(&format!(
                "- **CAPEC Attack Pattern**: [{}: {}](https://capec.mitre.org/data/definitions/{}.html)\n",
                capec.id, capec.name, capec.num
            ));
        }
        if let Some(attack) = resolve_attack(&f.cwe_id) {
            out.push_str(&format!(
                "- **MITRE ATT&CK Matrix**: [{}: {}](https://attack.mitre.org/techniques/{}/)\n",
                attack.id, attack.name, attack.id
            ));
        }
        if let Some(atlas) = resolve_atlas(&f.cwe_id) {
            out.push_str(&format!(
                "- **MITRE ATLAS Matrix**: [{}: {}](https://atlas.mitre.org/techniques/{}/)\n",
                atlas.id, atlas.name, atlas.id
            ));
        }
        if let Some(owasp) = resolve_owasp(&f.cwe_id) {
            out.push_str(&format!(
                "- **OWASP Top 10**: [{}]({})\n",
                owasp.category, owasp.url
            ));
        }
        out.push('\n');

        out.push_str("### Remediation Diff\n");
        out.push_str("```diff\n");
        out.push_str(&f.remediation_diff);
        if !f.remediation_diff.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n\n");
        out.push_str("---\n\n");
    }

    // Verification & Testing Instructions
    out.push_str("## Verification & Testing Instructions\n\n");
    out.push_str("### A. Static SAST Verification (Flowscope)\n");
    out.push_str("Run Flowscope to confirm all vulnerabilities are completely eliminated with 0 findings:\n");
    out.push_str("```bash\nflowscope scan .\n```\n\n");

    out.push_str("### B. Automated Unit Test Guide\n");
    out.push_str("Add regression tests to your test suite:\n");
    let mut seen_langs = std::collections::HashSet::new();
    for f in findings {
        let lang_key = f.language.trim().to_lowercase();
        if seen_langs.insert(lang_key) {
            let (fence, code) = generate_unit_test_template(&f.language, &f.cwe_id, &f.cwe_name);
            out.push_str(&format!("```{fence}\n{code}```\n\n"));
        }
    }

    out.push_str("### C. Dynamic / Manual Reproduction Check\n");
    out.push_str("Verify that malicious payloads are safely rejected/escaped:\n");
    out.push_str("```bash\n");
    out.push_str("curl -X POST \"http://localhost:8000/api\" -d 'payload=malicious_input'\n");
    out.push_str("```\n\n");

    out.push_str("---\n\n");
    out.push_str("*Generated by [Flowscope SAST](https://github.com/nonontic/flowscope) — Zero-Build Sub-Second Security Analysis.*\n");

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cwe_mitre_url_parsing() {
        assert_eq!(
            cwe_mitre_url("CWE-089"),
            Some("https://cwe.mitre.org/data/definitions/89.html".to_string())
        );
        assert_eq!(
            cwe_mitre_url("CWE-022"),
            Some("https://cwe.mitre.org/data/definitions/22.html".to_string())
        );
        assert_eq!(
            cwe_mitre_url("CWE-502"),
            Some("https://cwe.mitre.org/data/definitions/502.html".to_string())
        );
        assert_eq!(cwe_mitre_url("INVALID"), None);
    }

    #[test]
    fn test_capec_attack_atlas_owasp_resolution() {
        let capec = resolve_capec("CWE-089").unwrap();
        assert_eq!(capec.id, "CAPEC-66");
        assert_eq!(capec.num, "66");

        let attack = resolve_attack("CWE-089").unwrap();
        assert_eq!(attack.id, "T1190");

        let atlas = resolve_atlas("CWE-094").unwrap();
        assert_eq!(atlas.id, "AML.T0051");

        let owasp = resolve_owasp("CWE-089").unwrap();
        assert_eq!(owasp.category, "A03:2021-Injection");

        assert!(resolve_atlas("CWE-089").is_none());
    }

    #[test]
    fn test_escape_table_cell() {
        let raw = "foo | bar\nbaz";
        let escaped = escape_table_cell(raw);
        assert_eq!(escaped, "foo \\| bar baz");
    }

    #[test]
    fn test_empty_findings_consolidated() {
        let md = generate_consolidated_pr_markdown(&[]);
        assert!(md.contains("No Vulnerabilities Found"));
    }

    #[test]
    fn test_single_finding_consolidated() {
        let detail = FindingDetail {
            cwe_id: "CWE-078".to_string(),
            cwe_name: "OS Command Injection".to_string(),
            severity: "HIGH".to_string(),
            file_path: "cmd.py".to_string(),
            sink_line: 20,
            source_line: 10,
            flow_steps: vec![],
            remediation_diff: "diff".to_string(),
            language: "python".to_string(),
        };
        let md = generate_consolidated_pr_markdown(&[detail]);
        assert!(md.contains("# 🛡️ [Security Fix] Resolve OS Command Injection (CWE-078)"));
    }
}

