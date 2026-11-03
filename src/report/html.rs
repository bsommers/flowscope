//! Self-contained interactive HTML security dashboard rendering (Spec 016).
//!
//! Generates a modern, responsive, 100% air-gapped HTML dashboard containing:
//! - Executive summary KPI cards (Total findings, severity breakdown, unique CWEs, multi-hop flows).
//! - Instant client-side search & filtering by CWE ID, severity, file path, or function name.
//! - Interactive step-by-step taint provenance stepper with caller/callee context and line numbers.
//! - MITRE ATT&CK and CAPEC taxonomy alignment matrix.
//! - 100% self-contained offline architecture with embedded CSS and vanilla JavaScript.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::engine::model::{Finding, ScanRun};
use crate::report::{compare, coverage, cwe_name};
use crate::rules::RuleSet;

/// Escapes HTML special characters to prevent XSS and formatting breakage.
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Renders a completed `ScanRun` into a self-contained interactive HTML dashboard with tab navigation.
pub fn render_html(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String {
    let version = if run.tool_version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        &run.tool_version
    };

    let target_display = if let Some(ref git) = run.git_provenance {
        let rev_short = git
            .revision_id
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("");
        let ref_str = git.branch.as_deref().unwrap_or("");
        if !ref_str.is_empty() && !rev_short.is_empty() {
            format!("{} @ {} ({})", git.repository_url, ref_str, rev_short)
        } else if !ref_str.is_empty() {
            format!("{} @ {}", git.repository_url, ref_str)
        } else if !rev_short.is_empty() {
            format!("{} ({})", git.repository_url, rev_short)
        } else {
            git.repository_url.clone()
        }
    } else if roots.is_empty() {
        ".".to_string()
    } else {
        roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let total_findings = run.findings.len();
    let mut error_count = 0;
    let mut warning_count = 0;
    let mut note_count = 0;
    let mut unique_cwes = BTreeSet::new();
    let mut affected_files = BTreeSet::new();
    let mut multi_hop_count = 0;

    for f in &run.findings {
        match f.level {
            "error" => error_count += 1,
            "warning" => warning_count += 1,
            _ => note_count += 1,
        }
        unique_cwes.insert(f.cwe_id.clone());
        affected_files.insert(f.file.clone());
        if f.code_flow.len() > 2 {
            multi_hop_count += 1;
        }
    }

    let coverage_matrix = coverage::build_coverage_matrix(rules);
    let benchmark_suite = compare::get_benchmark_suite();

    let mut out = String::with_capacity(65536);
    out.push_str("<!DOCTYPE html>\n");
    out.push_str("<html lang=\"en\">\n");
    out.push_str("<head>\n");
    out.push_str("  <meta charset=\"UTF-8\">\n");
    out.push_str("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    out.push_str(&format!(
        "  <title>Flowscope Security Dashboard - {}</title>\n",
        escape_html(&target_display)
    ));
    out.push_str("  <style>\n");
    out.push_str(EMBEDDED_CSS);
    out.push_str("  </style>\n");
    out.push_str("</head>\n");
    out.push_str("<body>\n");

    // Header / Nav
    out.push_str("  <header class=\"navbar\">\n");
    out.push_str("    <div class=\"brand\">\n");
    out.push_str("      <span class=\"logo-shield\">🛡️</span>\n");
    out.push_str("      <span class=\"brand-title\">flowscope</span>\n");
    out.push_str(&format!(
        "      <span class=\"version-badge\">v{}</span>\n",
        escape_html(version)
    ));
    out.push_str("    </div>\n");
    out.push_str("    <div class=\"header-meta\">\n");
    out.push_str(&format!(
        "      <span class=\"target-tag\">Target: <code>{}</code></span>\n",
        escape_html(&target_display)
    ));
    out.push_str("    </div>\n");
    out.push_str("  </header>\n\n");

    // Tab Navigation Bar
    out.push_str("  <nav class=\"tab-bar\">\n");
    out.push_str(&format!(
        "    <button class=\"tab-btn active\" onclick=\"switchTab('findingsTab', this)\">🛡️ Findings Explorer ({total_findings})</button>\n"
    ));
    out.push_str(&format!(
        "    <button class=\"tab-btn\" onclick=\"switchTab('coverageTab', this)\">🗺️ Coverage Matrix ({} CWEs)</button>\n",
        coverage_matrix.total_cwes
    ));
    out.push_str("    <button class=\"tab-btn\" onclick=\"switchTab('compareTab', this)\">🏆 Benchmark Comparison (7 Scanners)</button>\n");
    out.push_str("  </nav>\n\n");

    out.push_str("  <main class=\"container\">\n");

    // TAB 1: Findings Explorer
    out.push_str("    <div id=\"findingsTab\" class=\"tab-content active-tab\">\n");

    // Hero KPI Cards
    out.push_str("      <section class=\"kpi-grid\">\n");
    let status_class = if total_findings == 0 {
        "kpi-card success"
    } else {
        "kpi-card danger"
    };
    out.push_str(&format!(
        "        <div class=\"{status_class}\">\n\
           <div class=\"kpi-title\">Total Findings</div>\n\
           <div class=\"kpi-value\">{total_findings}</div>\n\
           <div class=\"kpi-subtitle\">{}</div>\n\
         </div>\n",
        if total_findings == 0 {
            "No vulnerabilities detected"
        } else {
            "Security alerts requiring triage"
        }
    ));

    out.push_str(&format!(
        "        <div class=\"kpi-card warning\">\n\
           <div class=\"kpi-title\">Severity Breakdown</div>\n\
           <div class=\"kpi-value\">{error_count} <span class=\"sub-val\">Err</span> / {warning_count} <span class=\"sub-val\">Warn</span></div>\n\
           <div class=\"kpi-subtitle\">{note_count} Informational notes</div>\n\
         </div>\n"
    ));

    out.push_str(&format!(
        "        <div class=\"kpi-card info\">\n\
           <div class=\"kpi-title\">Vulnerability Diversity</div>\n\
           <div class=\"kpi-value\">{} <span class=\"sub-val\">CWEs</span></div>\n\
           <div class=\"kpi-subtitle\">Across {} affected files</div>\n\
         </div>\n",
        unique_cwes.len(),
        affected_files.len()
    ));

    out.push_str(&format!(
        "        <div class=\"kpi-card accent\">\n\
           <div class=\"kpi-title\">Interprocedural Depth</div>\n\
           <div class=\"kpi-value\">{multi_hop_count} <span class=\"sub-val\">Multi-Hop</span></div>\n\
           <div class=\"kpi-subtitle\">100% SARIF CodeFlow Fidelity</div>\n\
         </div>\n"
    ));
    out.push_str("      </section>\n\n");

    // Controls: Search & Filters
    out.push_str("      <section class=\"controls-bar\">\n");
    out.push_str("        <div class=\"search-box\">\n");
    out.push_str("          <span class=\"search-icon\">🔍</span>\n");
    out.push_str("          <input type=\"text\" id=\"searchInput\" placeholder=\"Search by CWE, file, function, message...\" oninput=\"filterFindings()\">\n");
    out.push_str("        </div>\n");
    out.push_str("        <div class=\"filter-group\">\n");
    out.push_str("          <select id=\"severityFilter\" onchange=\"filterFindings()\">\n");
    out.push_str("            <option value=\"all\">All Severities</option>\n");
    out.push_str("            <option value=\"error\">Errors Only</option>\n");
    out.push_str("            <option value=\"warning\">Warnings Only</option>\n");
    out.push_str("            <option value=\"note\">Notes Only</option>\n");
    out.push_str("          </select>\n");

    out.push_str("          <select id=\"cweFilter\" onchange=\"filterFindings()\">\n");
    out.push_str("            <option value=\"all\">All CWE Types</option>\n");
    for cwe in &unique_cwes {
        let name = cwe_name(cwe);
        out.push_str(&format!(
            "            <option value=\"{}\">{}: {}</option>\n",
            escape_html(cwe),
            escape_html(cwe),
            escape_html(name)
        ));
    }
    out.push_str("          </select>\n");
    out.push_str("        </div>\n");
    out.push_str("        <div class=\"match-counter\" id=\"matchCounter\">\n");
    out.push_str(&format!(
        "          Showing <strong id=\"visibleCount\">{total_findings}</strong> of <strong>{total_findings}</strong> findings\n"
    ));
    out.push_str("        </div>\n");
    out.push_str("      </section>\n\n");

    // Findings List
    out.push_str("      <section class=\"findings-section\">\n");
    if run.findings.is_empty() {
        out.push_str("        <div class=\"empty-state\">\n");
        out.push_str("          <div class=\"empty-icon\">🎉</div>\n");
        out.push_str("          <h2>Clean Scan! No Vulnerabilities Found</h2>\n");
        out.push_str("          <p>No taint dataflow paths reached any modeled vulnerability sinks in the scanned target.</p>\n");
        out.push_str("        </div>\n");
    } else {
        out.push_str("        <div class=\"findings-list\" id=\"findingsList\">\n");
        for (idx, finding) in run.findings.iter().enumerate() {
            render_finding_card(&mut out, idx + 1, finding, rules, roots);
        }
        out.push_str("        </div>\n");
    }
    out.push_str("      </section>\n\n");

    // MITRE ATT&CK & CAPEC Taxonomy Matrix
    if let Some(ref mappings) = rules.attack_mappings {
        render_taxonomy_matrix(&mut out, &run.findings, mappings);
    }
    out.push_str("    </div>\n\n");

    // TAB 2: Coverage Matrix
    out.push_str("    <div id=\"coverageTab\" class=\"tab-content\">\n");
    out.push_str(&coverage::render_coverage_body_html(&coverage_matrix));
    out.push_str("    </div>\n\n");

    // TAB 3: Benchmark Comparison
    out.push_str("    <div id=\"compareTab\" class=\"tab-content\">\n");
    out.push_str(&compare::render_compare_body_html(&benchmark_suite));
    out.push_str("    </div>\n\n");

    out.push_str("  </main>\n\n");

    // Footer
    out.push_str("  <footer class=\"footer\">\n");
    out.push_str(&format!(
        "    Generated by <strong>Flowscope v{}</strong> — Sub-Second Interprocedural SAST Engine.\n",
        escape_html(version)
    ));
    out.push_str("  </footer>\n\n");

    // Embedded JavaScript
    out.push_str("  <script>\n");
    out.push_str(EMBEDDED_JS);
    out.push_str("  </script>\n");
    out.push_str("</body>\n");
    out.push_str("</html>\n");

    out
}

fn render_finding_card(
    out: &mut String,
    index: usize,
    finding: &Finding,
    rules: &RuleSet,
    roots: &[PathBuf],
) {
    let name = cwe_name(&finding.cwe_id);
    let rel_file = relative_file_path(&finding.file, roots);
    let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(1);
    let step_count = finding.code_flow.len();

    let level_class = match finding.level {
        "error" => "badge-error",
        "warning" => "badge-warning",
        _ => "badge-note",
    };

    let attack_tags = get_taxa_badges(&finding.cwe_id, rules);

    out.push_str(&format!(
        "        <div class=\"finding-card\" data-severity=\"{}\" data-cwe=\"{}\">\n",
        escape_html(finding.level),
        escape_html(&finding.cwe_id)
    ));

    // Card Header
    out.push_str("          <div class=\"card-header\" onclick=\"toggleCard(this)\">\n");
    out.push_str("            <div class=\"header-left\">\n");
    out.push_str(&format!(
        "              <span class=\"index-pill\">#{index}</span>\n"
    ));
    out.push_str(&format!(
        "              <span class=\"severity-badge {level_class}\">{}</span>\n",
        escape_html(&finding.level.to_uppercase())
    ));
    out.push_str(&format!(
        "              <span class=\"cwe-badge\">{}: {}</span>\n",
        escape_html(&finding.cwe_id),
        escape_html(name)
    ));
    out.push_str("            </div>\n");
    out.push_str("            <div class=\"header-right\">\n");
    out.push_str(&format!(
        "              <span class=\"loc-tag\"><code>{}:{}</code></span>\n",
        escape_html(&rel_file),
        sink_line
    ));
    out.push_str(&format!(
        "              <span class=\"func-tag\"><code>{}()</code></span>\n",
        escape_html(&finding.function)
    ));
    out.push_str(&format!(
        "              <span class=\"steps-tag\">{step_count} Steps</span>\n"
    ));
    out.push_str("              <span class=\"chevron\">▼</span>\n");
    out.push_str("            </div>\n");
    out.push_str("          </div>\n");

    // Card Body
    out.push_str("          <div class=\"card-body\">\n");

    // Metadata Bar (Taxonomy Badges)
    if !attack_tags.is_empty() {
        out.push_str("            <div class=\"taxonomy-bar\">\n");
        for tag in attack_tags {
            out.push_str(&format!("              {tag}\n"));
        }
        out.push_str("            </div>\n");
    }

    // Vulnerability Message
    out.push_str(&format!(
        "            <div class=\"message-box\">{}</div>\n",
        escape_html(&finding.message)
    ));

    // Dataflow Stepper Timeline
    out.push_str("            <div class=\"stepper-wrapper\">\n");
    out.push_str(
        "              <div class=\"stepper-title\">Taint Dataflow Provenance Trace:</div>\n",
    );
    out.push_str("              <div class=\"timeline\">\n");

    for (step_idx, step) in finding.code_flow.iter().enumerate() {
        let is_source = step_idx == 0;
        let is_sink = step_idx == step_count - 1;

        let (_step_type, icon_class, dot_label) = if is_source {
            ("Source", "source-dot", "🟢 Source")
        } else if is_sink {
            ("Sink", "sink-dot", "🔴 Sink")
        } else {
            ("Propagator", "prop-dot", "🟡 Step")
        };

        let step_file = relative_file_path(&step.file, roots);

        out.push_str(&format!(
            "                <div class=\"timeline-item\">\n\
             <div class=\"timeline-dot {icon_class}\"></div>\n\
             <div class=\"timeline-content\">\n\
               <div class=\"step-header\">\n\
                 <span class=\"step-role\">{dot_label} {}:</span>\n\
                 <span class=\"step-func\"><code>{}()</code></span>\n\
                 <span class=\"step-loc\"><code>{}:{}</code></span>\n\
               </div>\n\
               <div class=\"step-msg\">{}</div>\n\
             </div>\n\
           </div>\n",
            step_idx + 1,
            escape_html(&step.function),
            escape_html(&step_file),
            step.line,
            escape_html(&step.message)
        ));
    }

    out.push_str("              </div>\n");
    out.push_str("            </div>\n");

    out.push_str("          </div>\n");
    out.push_str("        </div>\n");
}

fn get_taxa_badges(cwe_id: &str, rules: &RuleSet) -> Vec<String> {
    let mut tags = Vec::new();
    for mapping in rules.attack_mappings_for(cwe_id) {
        if !mapping.capec_id.is_empty() {
            let capec_clean = mapping.capec_id.trim_start_matches("CAPEC-");
            tags.push(format!(
                "<a href=\"https://capec.mitre.org/data/definitions/{}.html\" target=\"_blank\" class=\"taxa-badge capec-badge\">{}</a>",
                capec_clean,
                escape_html(&mapping.capec_id)
            ));
        }

        for att in &mapping.attack_technique_ids {
            let url_id = att.replace('.', "/");
            tags.push(format!(
                "<a href=\"https://attack.mitre.org/techniques/{}/\" target=\"_blank\" class=\"taxa-badge attack-badge\">ATT&CK: {}</a>",
                url_id,
                escape_html(att)
            ));
        }

        for atlas in &mapping.atlas_technique_ids {
            let clean_id = atlas.trim().trim_start_matches("ATLAS-");
            tags.push(format!(
                "<a href=\"https://atlas.mitre.org/techniques/{}/\" target=\"_blank\" class=\"taxa-badge atlas-badge\">ATLAS: {}</a>",
                clean_id,
                escape_html(atlas)
            ));
        }
    }

    tags
}

fn render_taxonomy_matrix(
    out: &mut String,
    findings: &[Finding],
    mappings: &crate::rules::AttackMappingFile,
) {
    let mut cwe_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *cwe_counts.entry(f.cwe_id.clone()).or_insert(0) += 1;
    }

    out.push_str("    <section class=\"taxonomy-section\">\n");
    out.push_str(
        "      <h2 class=\"section-title\">🛡️ MITRE ATT&CK, CAPEC & ATLAS Taxonomy Matrix</h2>\n",
    );
    out.push_str("      <div class=\"table-card\">\n");
    out.push_str("        <table class=\"taxonomy-table\">\n");
    out.push_str("          <thead>\n");
    out.push_str("            <tr>\n");
    out.push_str("              <th>CWE ID & Name</th>\n");
    out.push_str("              <th>Findings</th>\n");
    out.push_str("              <th>CAPEC Attack Patterns</th>\n");
    out.push_str("              <th>MITRE ATT&CK Techniques</th>\n");
    out.push_str("              <th>MITRE ATLAS Techniques</th>\n");
    out.push_str("            </tr>\n");
    out.push_str("          </thead>\n");
    out.push_str("          <tbody>\n");

    for mapping in &mappings.mappings {
        let count = cwe_counts.get(&mapping.cwe_id).copied().unwrap_or(0);
        let name = cwe_name(&mapping.cwe_id);
        let row_class = if count > 0 {
            "row-active"
        } else {
            "row-inactive"
        };

        out.push_str(&format!("            <tr class=\"{row_class}\">\n"));
        out.push_str(&format!(
            "              <td><strong>{}</strong>: {}</td>\n",
            escape_html(&mapping.cwe_id),
            escape_html(name)
        ));
        out.push_str(&format!(
            "              <td><span class=\"count-chip count-{}\">{}</span></td>\n",
            if count > 0 { "alert" } else { "zero" },
            count
        ));

        // CAPEC
        out.push_str("              <td>\n");
        if !mapping.capec_id.is_empty() {
            let capec_clean = mapping.capec_id.trim_start_matches("CAPEC-");
            out.push_str(&format!(
                "                <a href=\"https://capec.mitre.org/data/definitions/{}.html\" target=\"_blank\" class=\"taxa-badge capec-badge\">{} ({})</a>\n",
                capec_clean,
                escape_html(&mapping.capec_id),
                escape_html(&mapping.capec_name)
            ));
        }
        out.push_str("              </td>\n");

        // ATT&CK
        out.push_str("              <td>\n");
        for a in &mapping.attack_technique_ids {
            let url_id = a.replace('.', "/");
            out.push_str(&format!(
                "                <a href=\"https://attack.mitre.org/techniques/{}/\" target=\"_blank\" class=\"taxa-badge attack-badge\">{}</a>\n",
                url_id,
                escape_html(a)
            ));
        }
        out.push_str("              </td>\n");

        // ATLAS
        out.push_str("              <td>\n");
        for a in &mapping.atlas_technique_ids {
            let clean_id = a.trim().trim_start_matches("ATLAS-");
            out.push_str(&format!(
                "                <a href=\"https://atlas.mitre.org/techniques/{}/\" target=\"_blank\" class=\"taxa-badge atlas-badge\">{}</a>\n",
                clean_id,
                escape_html(a)
            ));
        }
        out.push_str("              </td>\n");

        out.push_str("            </tr>\n");
    }

    out.push_str("          </tbody>\n");
    out.push_str("        </table>\n");
    out.push_str("      </div>\n");
    out.push_str("    </section>\n\n");
}

fn relative_file_path(file: &Path, roots: &[PathBuf]) -> String {
    for root in roots {
        if let Ok(rel) = file.strip_prefix(root) {
            return rel.display().to_string();
        }
    }
    file.display().to_string()
}

/// Convert SARIF JSON document string into an HTML dashboard.
pub fn render_html_from_sarif_json(sarif_json: &str) -> Result<String, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(sarif_json).map_err(|e| format!("Failed to parse SARIF JSON: {e}"))?;

    let run = parsed
        .get("runs")
        .and_then(|r| r.as_array())
        .and_then(|r| r.first())
        .ok_or("Invalid SARIF: missing runs[0]")?;

    let version = run
        .get("tool")
        .and_then(|t| t.get("driver"))
        .and_then(|d| d.get("version"))
        .and_then(|v| v.as_str())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string();

    let git_provenance = run
        .get("versionControlProvenance")
        .and_then(|v| v.as_array())
        .and_then(|v| v.first())
        .map(|v| crate::engine::model::GitProvenance {
            repository_url: v
                .get("repositoryUri")
                .and_then(|u| u.as_str())
                .unwrap_or_default()
                .to_string(),
            revision_id: v
                .get("revisionId")
                .and_then(|u| u.as_str())
                .map(String::from),
            branch: v.get("branch").and_then(|u| u.as_str()).map(String::from),
        });

    let mut findings = Vec::new();

    if let Some(results) = run.get("results").and_then(|r| r.as_array()) {
        for res in results {
            let cwe_id = res
                .get("ruleId")
                .and_then(|r| r.as_str())
                .unwrap_or("CWE-Unknown")
                .to_string();
            let message = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_string();
            let level = match res.get("level").and_then(|l| l.as_str()) {
                Some("error") => "error",
                Some("warning") => "warning",
                _ => "note",
            };

            let mut file = PathBuf::from("unknown");
            let mut function = "unknown".to_string();
            let mut code_flow = Vec::new();

            if let Some(cfs) = res.get("codeFlows").and_then(|c| c.as_array())
                && let Some(tf) = cfs
                    .first()
                    .and_then(|cf| cf.get("threadFlows"))
                    .and_then(|tfs| tfs.as_array())
                    .and_then(|tfs| tfs.first())
                && let Some(locs) = tf.get("locations").and_then(|l| l.as_array())
            {
                for loc in locs {
                    let phys = loc.get("location").and_then(|l| l.get("physicalLocation"));
                    let uri_str = phys
                        .and_then(|p| p.get("artifactLocation"))
                        .and_then(|a| a.get("uri"))
                        .and_then(|u| u.as_str())
                        .unwrap_or("unknown");
                    let line = phys
                        .and_then(|p| p.get("region"))
                        .and_then(|r| r.get("startLine"))
                        .and_then(|l| l.as_u64())
                        .unwrap_or(1) as usize;
                    let msg = loc
                        .get("location")
                        .and_then(|l| l.get("message"))
                        .and_then(|m| m.get("text"))
                        .and_then(|t| t.as_str())
                        .unwrap_or_default()
                        .to_string();

                    // Parse function name from msg e.g. " (in function 'foo')"
                    let func_name = if let Some(start) = msg.find("(in function '") {
                        let rem = &msg[start + 14..];
                        rem.split('\'').next().unwrap_or("unknown").to_string()
                    } else {
                        "unknown".to_string()
                    };

                    code_flow.push(crate::ir::dfg::CodeFlowStep {
                        line,
                        message: msg,
                        function: func_name,
                        file: PathBuf::from(uri_str),
                    });
                }
            }

            if let Some(last_step) = code_flow.last() {
                file = last_step.file.clone();
                function = last_step.function.clone();
            } else if let Some(loc) = res
                .get("locations")
                .and_then(|l| l.as_array())
                .and_then(|l| l.first())
                .and_then(|l| l.get("physicalLocation"))
            {
                let uri = loc
                    .get("artifactLocation")
                    .and_then(|a| a.get("uri"))
                    .and_then(|u| u.as_str())
                    .unwrap_or("unknown");
                file = PathBuf::from(uri);
            }

            findings.push(Finding {
                cwe_id,
                message,
                file,
                function,
                code_flow,
                level,
            });
        }
    }

    let scan_run = ScanRun {
        findings,
        errors: Vec::new(),
        coverage_gaps: Vec::new(),
        tool_version: version,
        git_provenance,
    };

    let mut rules = RuleSet::default();
    if let Ok(mappings) =
        crate::rules::loader::load_attack_mappings(Path::new("rules/mappings/mitre.json"))
    {
        rules.attack_mappings = Some(mappings);
    }
    Ok(render_html(&scan_run, &rules, &[]))
}

const EMBEDDED_CSS: &str = r#"
:root {
  --bg-primary: #0d1117;
  --bg-secondary: #161b22;
  --bg-tertiary: #21262d;
  --border-color: #30363d;
  --text-primary: #e6edf3;
  --text-secondary: #8b949e;
  --text-muted: #6e7681;
  --accent-blue: #58a6ff;
  --accent-green: #3fb950;
  --accent-red: #f85149;
  --accent-amber: #d29922;
  --accent-purple: #bc8cff;
  --accent-cyan: #2dd4bf;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  --radius: 8px;
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
  background-color: var(--bg-primary);
  color: var(--text-primary);
  font-family: var(--font-sans);
  line-height: 1.5;
  padding-bottom: 60px;
}

code {
  font-family: var(--font-mono);
  font-size: 0.9em;
  background: var(--bg-tertiary);
  padding: 2px 6px;
  border-radius: 4px;
}

.navbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 16px 32px;
  background-color: var(--bg-secondary);
  border-bottom: 1px solid var(--border-color);
}

.brand {
  display: flex;
  align-items: center;
  gap: 10px;
}

.logo-shield { font-size: 1.6rem; }
.brand-title { font-size: 1.3rem; font-weight: 700; letter-spacing: -0.5px; }
.version-badge {
  background: #238636;
  color: #fff;
  font-size: 0.75rem;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 12px;
}

.tab-bar {
  display: flex;
  gap: 8px;
  background-color: var(--bg-secondary);
  border-bottom: 1px solid var(--border-color);
  padding: 0 32px;
}

.tab-btn {
  background: transparent;
  border: none;
  border-bottom: 3px solid transparent;
  color: var(--text-secondary);
  padding: 12px 18px;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tab-btn:hover {
  color: var(--text-primary);
}

.tab-btn.active {
  color: var(--accent-blue);
  border-bottom-color: var(--accent-blue);
}

.tab-content {
  display: none;
}

.tab-content.active-tab {
  display: block;
}

.container {
  max-width: 1280px;
  margin: 32px auto;
  padding: 0 24px;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 20px;
  margin-bottom: 32px;
}

.kpi-card {
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: var(--radius);
  padding: 20px;
  transition: transform 0.15s ease;
}

.kpi-card:hover { transform: translateY(-2px); }
.kpi-card.success { border-top: 4px solid var(--accent-green); }
.kpi-card.danger { border-top: 4px solid var(--accent-red); }
.kpi-card.warning { border-top: 4px solid var(--accent-amber); }
.kpi-card.info { border-top: 4px solid var(--accent-blue); }
.kpi-card.accent { border-top: 4px solid var(--accent-purple); }

.kpi-title { font-size: 0.85rem; color: var(--text-secondary); text-transform: uppercase; font-weight: 600; }
.kpi-value { font-size: 2rem; font-weight: 700; margin: 8px 0; color: var(--text-primary); }
.kpi-value .sub-val { font-size: 1rem; color: var(--text-secondary); font-weight: 400; }
.kpi-subtitle { font-size: 0.85rem; color: var(--text-muted); }

.controls-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  align-items: center;
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  padding: 16px 20px;
  border-radius: var(--radius);
  margin-bottom: 28px;
}

.search-box {
  display: flex;
  align-items: center;
  background: var(--bg-tertiary);
  border: 1px solid var(--border-color);
  border-radius: 6px;
  padding: 6px 12px;
  flex: 1;
  min-width: 280px;
}

.search-box input {
  background: transparent;
  border: none;
  color: var(--text-primary);
  font-size: 0.95rem;
  width: 100%;
  margin-left: 8px;
  outline: none;
}

.filter-group select {
  background: var(--bg-tertiary);
  border: 1px solid var(--border-color);
  color: var(--text-primary);
  padding: 8px 14px;
  border-radius: 6px;
  font-size: 0.9rem;
  outline: none;
  cursor: pointer;
}

.match-counter { font-size: 0.9rem; color: var(--text-secondary); margin-left: auto; }

.findings-list { display: flex; flex-direction: column; gap: 16px; }

.finding-card {
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: var(--radius);
  overflow: hidden;
  transition: border-color 0.15s ease;
}

.finding-card:hover { border-color: var(--accent-blue); }

.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 14px 20px;
  cursor: pointer;
  user-select: none;
  background: var(--bg-secondary);
}

.card-header:hover { background: var(--bg-tertiary); }

.header-left, .header-right { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.index-pill { color: var(--text-muted); font-weight: 700; font-size: 0.9rem; }

.severity-badge {
  font-size: 0.75rem;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 4px;
  text-transform: uppercase;
}

.badge-error { background: rgba(248, 81, 73, 0.2); color: var(--accent-red); border: 1px solid var(--accent-red); }
.badge-warning { background: rgba(210, 153, 34, 0.2); color: var(--accent-amber); border: 1px solid var(--accent-amber); }
.badge-note { background: rgba(88, 166, 255, 0.2); color: var(--accent-blue); border: 1px solid var(--accent-blue); }

.cwe-badge { font-weight: 600; font-size: 0.95rem; color: var(--text-primary); }
.loc-tag code { color: var(--accent-blue); }
.func-tag code { color: var(--accent-purple); }
.steps-tag { font-size: 0.8rem; color: var(--text-muted); background: var(--bg-tertiary); padding: 2px 8px; border-radius: 10px; }

.chevron { font-size: 0.75rem; color: var(--text-secondary); transition: transform 0.2s ease; }
.finding-card.collapsed .chevron { transform: rotate(-90deg); }
.finding-card.collapsed .card-body { display: none; }

.card-body {
  padding: 20px;
  border-top: 1px solid var(--border-color);
  background: rgba(13, 17, 23, 0.5);
}

.taxonomy-bar { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
.taxa-badge {
  font-size: 0.75rem;
  padding: 2px 8px;
  border-radius: 4px;
  text-decoration: none;
  font-weight: 600;
}

.capec-badge { background: rgba(188, 140, 255, 0.15); color: var(--accent-purple); border: 1px solid var(--accent-purple); }
.attack-badge { background: rgba(63, 185, 80, 0.15); color: var(--accent-green); border: 1px solid var(--accent-green); }
.atlas-badge { background: rgba(45, 212, 191, 0.15); color: #2dd4bf; border: 1px solid #2dd4bf; }

.message-box {
  background: var(--bg-tertiary);
  border-left: 4px solid var(--accent-blue);
  padding: 12px 16px;
  border-radius: 0 var(--radius) var(--radius) 0;
  font-size: 0.95rem;
  margin-bottom: 20px;
}

.stepper-wrapper { margin-top: 16px; }
.stepper-title { font-size: 0.9rem; font-weight: 700; color: var(--text-secondary); margin-bottom: 12px; }

.timeline {
  display: flex;
  flex-direction: column;
  position: relative;
  padding-left: 28px;
}

.timeline::before {
  content: "";
  position: absolute;
  top: 8px;
  bottom: 8px;
  left: 8px;
  width: 2px;
  background: var(--border-color);
}

.timeline-item {
  position: relative;
  padding-bottom: 16px;
}

.timeline-item:last-child { padding-bottom: 0; }

.timeline-dot {
  position: absolute;
  left: -28px;
  top: 4px;
  width: 14px;
  height: 14px;
  border-radius: 50%;
  border: 2px solid var(--bg-secondary);
}

.source-dot { background: var(--accent-green); }
.prop-dot { background: var(--accent-amber); }
.sink-dot { background: var(--accent-red); }

.timeline-content {
  background: var(--bg-secondary);
  border: 1px solid var(--border-color);
  padding: 10px 14px;
  border-radius: 6px;
}

.step-header { display: flex; gap: 10px; font-size: 0.85rem; align-items: center; margin-bottom: 4px; }
.step-role { font-weight: 700; }
.step-msg { font-size: 0.9rem; color: var(--text-secondary); }

.taxonomy-section { margin-top: 48px; }
.section-title { font-size: 1.25rem; font-weight: 700; margin-bottom: 16px; }
.table-card { background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: var(--radius); overflow: hidden; }

.taxonomy-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
.taxonomy-table th, .taxonomy-table td { padding: 12px 18px; text-align: left; border-bottom: 1px solid var(--border-color); }
.taxonomy-table th { background: var(--bg-tertiary); color: var(--text-secondary); font-weight: 600; }
.taxonomy-table tr:last-child td { border-bottom: none; }
.row-active { background: rgba(88, 166, 255, 0.05); }

.count-chip { font-weight: 700; padding: 2px 8px; border-radius: 12px; font-size: 0.8rem; }
.count-alert { background: rgba(248, 81, 73, 0.2); color: var(--accent-red); }
.count-zero { background: var(--bg-tertiary); color: var(--text-muted); }

.empty-state { text-align: center; padding: 60px 20px; background: var(--bg-secondary); border: 1px solid var(--border-color); border-radius: var(--radius); }
.empty-icon { font-size: 3rem; margin-bottom: 16px; }

.section-box {
  background-color: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: var(--radius);
  padding: 24px;
  margin-bottom: 28px;
}

.section-heading {
  font-size: 18px;
  font-weight: 700;
  margin-bottom: 6px;
}

.section-sub {
  font-size: 14px;
  color: var(--text-secondary);
  margin-bottom: 20px;
}

.heatmap-container {
  overflow-x: auto;
}

.heatmap-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.heatmap-table th {
  background-color: var(--bg-tertiary);
  padding: 12px 14px;
  text-align: left;
  border: 1px solid var(--border-color);
  font-weight: 600;
  color: var(--text-secondary);
}

.heatmap-table td {
  padding: 12px 14px;
  border: 1px solid var(--border-color);
}

.cwe-cell { white-space: nowrap; }
.cwe-subname { font-size: 11px; color: var(--text-secondary); }

.heat-cell {
  text-align: center;
  font-weight: 600;
  font-size: 12px;
  border-radius: 4px;
}

.density-high {
  background-color: rgba(63, 185, 80, 0.25);
  color: var(--accent-green);
  border: 1px solid rgba(63, 185, 80, 0.4) !important;
}

.density-med {
  background-color: rgba(88, 166, 255, 0.18);
  color: var(--accent-blue);
  border: 1px solid rgba(88, 166, 255, 0.3) !important;
}

.density-low {
  background-color: rgba(110, 118, 129, 0.12);
  color: var(--text-secondary);
}

.depth-cell { font-size: 12px; color: var(--text-primary); }
.depth-badge {
  background-color: var(--bg-tertiary);
  padding: 3px 8px;
  border-radius: 12px;
  font-weight: 500;
  border: 1px solid var(--border-color);
}

.search-bar-row { margin-bottom: 16px; }
.search-input {
  width: 100%;
  padding: 10px 16px;
  background-color: var(--bg-tertiary);
  border: 1px solid var(--border-color);
  border-radius: var(--radius);
  color: var(--text-primary);
  font-size: 14px;
}

.search-input:focus { outline: none; border-color: var(--accent-blue); }

.catalog-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.catalog-table th {
  background-color: var(--bg-tertiary);
  padding: 12px 14px;
  text-align: left;
  border: 1px solid var(--border-color);
  color: var(--text-secondary);
}

.catalog-table td {
  padding: 12px 14px;
  border: 1px solid var(--border-color);
}

.cwe-id-badge {
  font-family: var(--font-mono);
  font-weight: 700;
  color: var(--accent-blue);
}

.num-col { text-align: center; font-family: var(--font-mono); }

.tax-pill {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 10px;
  margin: 1px;
}

.tax-pill.capec {
  background-color: rgba(188, 140, 255, 0.15);
  color: var(--accent-purple);
  border: 1px solid rgba(188, 140, 255, 0.3);
}

.tax-pill.attack {
  background-color: rgba(210, 153, 34, 0.15);
  color: var(--accent-amber);
  border: 1px solid rgba(210, 153, 34, 0.3);
}

.tax-pill.atlas {
  background-color: rgba(45, 212, 191, 0.15);
  color: #2dd4bf;
  border: 1px solid rgba(45, 212, 191, 0.3);
}

.charts-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  margin-bottom: 28px;
}

@media (max-width: 900px) {
  .charts-grid { grid-template-columns: 1fr; }
}

.chart-box {
  background-color: var(--bg-secondary);
  border: 1px solid var(--border-color);
  border-radius: var(--radius);
  padding: 20px;
}

.chart-title {
  font-size: 16px;
  font-weight: 700;
  margin-bottom: 4px;
}

.chart-sub {
  font-size: 13px;
  color: var(--text-secondary);
  margin-bottom: 16px;
}

.svg-wrapper { width: 100%; }
.chart-svg { width: 100%; height: auto; }

.latency-bars-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 16px;
}

.latency-bar-row {
  display: grid;
  grid-template-columns: 200px 1fr;
  align-items: center;
  gap: 16px;
}

.latency-bar-label {
  font-size: 13px;
  color: var(--text-primary);
}

.latency-bar-track {
  background-color: var(--bg-tertiary);
  border-radius: 6px;
  height: 24px;
  overflow: hidden;
  border: 1px solid var(--border-color);
}

.latency-bar-fill {
  height: 100%;
  display: flex;
  align-items: center;
  padding: 0 10px;
  font-size: 12px;
  font-weight: 600;
  color: #fff;
  white-space: nowrap;
  border-radius: 5px;
}

.speed-fastest { background: linear-gradient(90deg, #238636, #3fb950); }
.speed-fast { background: linear-gradient(90deg, #1f6feb, #58a6ff); }
.speed-med { background: linear-gradient(90deg, #9e6a03, #d29922); }
.speed-slow { background: linear-gradient(90deg, #bd561d, #f0883e); }
.speed-slowest { background: linear-gradient(90deg, #da3633, #f85149); }

.flowscope-highlight {
  background-color: rgba(63, 185, 80, 0.08);
  font-weight: 600;
}

.tool-cell { white-space: nowrap; }
.ver-tag { font-size: 11px; color: var(--text-secondary); }
.lang-tag {
  background-color: var(--bg-tertiary);
  padding: 2px 7px;
  border-radius: 10px;
  font-size: 11px;
  border: 1px solid var(--border-color);
}

.tp-val { color: var(--accent-green); }
.fp-val { color: var(--accent-red); }
.fn-val { color: var(--accent-amber); }
.metric-bold { font-weight: 700; color: var(--text-primary); }
.latency-val { color: var(--accent-blue); }

.badge-green {
  background-color: rgba(63, 185, 80, 0.15);
  color: var(--accent-green);
  border: 1px solid rgba(63, 185, 80, 0.3);
  padding: 2px 7px;
  border-radius: 10px;
  font-size: 11px;
  font-weight: 600;
}

.badge-gray {
  background-color: rgba(110, 118, 129, 0.15);
  color: var(--text-secondary);
  border: 1px solid var(--border-color);
  padding: 2px 7px;
  border-radius: 10px;
  font-size: 11px;
}

.footer { text-align: center; margin-top: 60px; color: var(--text-muted); font-size: 0.85rem; }

@media print {
  body { background: #fff; color: #000; padding: 0; }
  .navbar, .tab-bar, .controls-bar, .search-bar-row { display: none !important; }
  .tab-content { display: block !important; margin-bottom: 40px; page-break-after: always; }
  .tab-content:last-child { page-break-after: auto; }
  .container { max-width: 100%; margin: 0; padding: 0; }
  .kpi-card, .finding-card, .chart-box, .section-box, .table-card { border: 1px solid #ccc; background: #fff; }
  .kpi-value, .brand-title, .section-heading, .chart-title, .section-title { color: #000; }
  .heatmap-table th, .catalog-table th, .taxonomy-table th { background: #eee; color: #000; }
  .flowscope-highlight { background-color: #f0fdf4; }
  .chart-svg text { fill: #000 !important; }
  .card-body { display: block !important; }
}
"#;

const EMBEDDED_JS: &str = r#"
function switchTab(tabId, btn) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active-tab'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  const target = document.getElementById(tabId);
  if (target) {
    target.classList.add('active-tab');
  }
  if (btn) {
    btn.classList.add('active');
  }
}

function toggleCard(header) {
  const card = header.parentElement;
  card.classList.toggle('collapsed');
}

function filterFindings() {
  const search = document.getElementById('searchInput').value.toLowerCase().trim();
  const severity = document.getElementById('severityFilter').value.toLowerCase();
  const cwe = document.getElementById('cweFilter').value;

  const cards = document.querySelectorAll('.finding-card');
  let visibleCount = 0;

  cards.forEach(card => {
    const cardSev = card.getAttribute('data-severity').toLowerCase();
    const cardCwe = card.getAttribute('data-cwe');
    const cardText = card.innerText.toLowerCase();

    const matchesSearch = !search || cardText.includes(search);
    const matchesSev = (severity === 'all') || (cardSev === severity);
    const matchesCwe = (cwe === 'all') || (cardCwe === cwe);

    if (matchesSearch && matchesSev && matchesCwe) {
      card.style.display = '';
      visibleCount++;
    } else {
      card.style.display = 'none';
    }
  });

  const counter = document.getElementById('visibleCount');
  if (counter) {
    counter.innerText = visibleCount;
  }
}

function filterCatalog() {
  const input = document.getElementById('catalogSearch');
  if (!input) return;
  const filter = input.value.toLowerCase();
  const rows = document.querySelectorAll('.catalog-row');
  rows.forEach(row => {
    const text = row.textContent.toLowerCase();
    row.style.display = text.includes(filter) ? '' : 'none';
  });
}

function filterBenchmarkTable() {
  const input = document.getElementById('benchSearch');
  if (!input) return;
  const filter = input.value.toLowerCase();
  const rows = document.querySelectorAll('.bench-row');
  rows.forEach(row => {
    const text = row.textContent.toLowerCase();
    row.style.display = text.includes(filter) ? '' : 'none';
  });
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::dfg::CodeFlowStep;

    fn dummy_step(file: &str, line: usize, function: &str, message: &str) -> CodeFlowStep {
        CodeFlowStep {
            file: PathBuf::from(file),
            line,
            function: function.to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn test_render_html_with_3_tabs() {
        let run = ScanRun {
            tool_version: "0.3.5".to_string(),
            findings: vec![Finding {
                cwe_id: "CWE-078".to_string(),
                message: "os.system injection".to_string(),
                file: PathBuf::from("app.py"),
                function: "run_cmd".to_string(),
                code_flow: vec![
                    dummy_step("app.py", 1, "run_cmd", "source: req"),
                    dummy_step("app.py", 5, "run_cmd", "sink: os.system"),
                ],
                level: "error",
            }],
            ..Default::default()
        };
        let rules = RuleSet::default();
        let html = render_html(&run, &rules, &[PathBuf::from("/workspace")]);

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Findings Explorer (1)"));
        assert!(html.contains("Coverage Matrix ("));
        assert!(html.contains("Benchmark Comparison (7 Scanners)"));
        assert!(html.contains("id=\"findingsTab\""));
        assert!(html.contains("id=\"coverageTab\""));
        assert!(html.contains("id=\"compareTab\""));
        assert!(html.contains("switchTab"));
    }

    #[test]
    fn test_render_html_from_sarif_json_tabbed() {
        let sarif_json = r#"{
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "flowscope", "version": "0.3.5" } },
                "results": [{
                    "ruleId": "CWE-089",
                    "level": "error",
                    "message": { "text": "SQL injection detected" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "db.py" },
                            "region": { "startLine": 12 }
                        }
                    }]
                }]
            }]
        }"#;

        let html = render_html_from_sarif_json(sarif_json).expect("HTML rendering failed");
        assert!(html.contains("Findings Explorer (1)"));
        assert!(html.contains("id=\"findingsTab\""));
        assert!(html.contains("id=\"coverageTab\""));
        assert!(html.contains("id=\"compareTab\""));
        assert!(html.contains("SQL injection detected"));
    }
}
