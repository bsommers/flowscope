//! Flow diagram rendering in ASCII and Mermaid formats (contracts/diagram-format.md).

use std::path::{Path, PathBuf};

use super::escape::escape_mermaid_label;
use crate::engine::naming;
use crate::ir::dfg::CodeFlowStep;

/// A normalized step in a finding's flow path ready for diagram rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagramNode {
    pub message: String,
    pub location: String,
}

impl DiagramNode {
    pub fn new(message: String, location: String) -> Self {
        Self { message, location }
    }
}

/// Helper returning the finding's path steps (research.md #3).
pub fn steps_from(finding: &crate::engine::Finding) -> &[CodeFlowStep] {
    &finding.code_flow
}

/// Resolves the owning Package Root's display path for `file` (reusing naming::owning_root).
pub fn package_label(file: &Path, roots: &[PathBuf]) -> String {
    naming::owning_root(file, roots)
        .map(|root| root.display().to_string())
        .unwrap_or_else(|| file.display().to_string())
}

/// Converts a sequence of `CodeFlowStep`s into `DiagramNode`s respecting `roots.len() > 1`.
pub fn steps_to_nodes(steps: &[CodeFlowStep], roots: &[PathBuf]) -> Vec<DiagramNode> {
    steps
        .iter()
        .map(|step| {
            let location = if roots.len() > 1 {
                format!(
                    "{}:{} ({}), package '{}'",
                    step.file.display(),
                    step.line,
                    step.function,
                    package_label(&step.file, roots)
                )
            } else {
                format!("{}:{} ({})", step.file.display(), step.line, step.function)
            };
            DiagramNode {
                message: step.message.trim().to_string(),
                location,
            }
        })
        .collect()
}

/// Renders diagram nodes as an ASCII vertical box-and-arrow chain (contracts/diagram-format.md).
pub fn render_ascii_nodes(nodes: &[DiagramNode]) -> String {
    let mut out = String::new();
    for (i, node) in nodes.iter().enumerate() {
        let line1 = &node.message;
        let line2 = &node.location;
        let content_width = line1.len().max(line2.len());
        let border = format!("+{}+", "-".repeat(content_width + 2));
        let row1 = format!(
            "| {line1}{:pad1$} |",
            "",
            pad1 = content_width - line1.len()
        );
        let row2 = format!(
            "| {line2}{:pad2$} |",
            "",
            pad2 = content_width - line2.len()
        );

        out.push_str(&border);
        out.push('\n');
        out.push_str(&row1);
        out.push('\n');
        out.push_str(&row2);
        out.push('\n');
        out.push_str(&border);
        out.push('\n');

        if i + 1 < nodes.len() {
            let total_width = content_width + 4;
            let indent = " ".repeat((total_width - 1) / 2);
            out.push_str(&indent);
            out.push_str("|\n");
            out.push_str(&indent);
            out.push_str("v\n");
        }
    }
    out
}

/// Renders diagram nodes as a fenced Mermaid flowchart TD block (contracts/diagram-format.md).
pub fn render_mermaid_nodes(nodes: &[DiagramNode]) -> String {
    let mut out = String::new();
    out.push_str("```mermaid\nflowchart TD\n");
    for (i, node) in nodes.iter().enumerate() {
        let esc_msg = escape_mermaid_label(&node.message);
        let esc_loc = escape_mermaid_label(&node.location);
        out.push_str(&format!("    n{i}[\"{esc_msg}<br/>{esc_loc}\"]\n"));
    }
    if nodes.len() >= 2 {
        let chain = (0..nodes.len())
            .map(|i| format!("n{i}"))
            .collect::<Vec<_>>()
            .join(" --> ");
        out.push_str(&format!("    {chain}\n"));
    }
    out.push_str("```\n");
    out
}

/// Renders `CodeFlowStep`s into ASCII diagram format.
pub fn render_ascii(steps: &[CodeFlowStep], roots: &[PathBuf]) -> String {
    let nodes = steps_to_nodes(steps, roots);
    render_ascii_nodes(&nodes)
}

/// Renders `CodeFlowStep`s into Mermaid diagram format.
pub fn render_mermaid(steps: &[CodeFlowStep], roots: &[PathBuf]) -> String {
    let nodes = steps_to_nodes(steps, roots);
    render_mermaid_nodes(&nodes)
}

/// Extracts `DiagramNode`s from a SARIF document's finding at `finding_index`.
pub fn nodes_from_sarif(
    sarif: &serde_json::Value,
    finding_index: usize,
) -> Result<Vec<DiagramNode>, String> {
    let runs = sarif["runs"]
        .as_array()
        .ok_or_else(|| "SARIF document has no 'runs' array".to_string())?;
    let run = runs
        .first()
        .ok_or_else(|| "SARIF document 'runs' array is empty".to_string())?;
    let results = run["results"]
        .as_array()
        .ok_or_else(|| "SARIF run has no 'results' array".to_string())?;

    if finding_index >= results.len() {
        return Err(format!(
            "finding index {} is out of range (found {} results)",
            finding_index,
            results.len()
        ));
    }

    let result = &results[finding_index];
    let code_flows = result["codeFlows"]
        .as_array()
        .ok_or_else(|| format!("result {} has no 'codeFlows' array", finding_index))?;
    let code_flow = code_flows
        .first()
        .ok_or_else(|| format!("result {} 'codeFlows' array is empty", finding_index))?;
    let thread_flows = code_flow["threadFlows"]
        .as_array()
        .ok_or_else(|| format!("result {} has no 'threadFlows' array", finding_index))?;
    let thread_flow = thread_flows
        .first()
        .ok_or_else(|| format!("result {} 'threadFlows' array is empty", finding_index))?;
    let locations = thread_flow["locations"]
        .as_array()
        .ok_or_else(|| format!("result {} has no 'locations' array", finding_index))?;

    let mut nodes = Vec::with_capacity(locations.len());
    for loc in locations {
        let uri = loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap_or_default();
        let line = loc["location"]["physicalLocation"]["region"]["startLine"]
            .as_u64()
            .unwrap_or(1);
        let msg_text = loc["location"]["message"]["text"]
            .as_str()
            .unwrap_or_default();

        let (step_msg, func, pkg) = parse_sarif_step_message(msg_text);
        let location = if let Some(p) = pkg {
            format!("{uri}:{line} ({func}), package '{p}'")
        } else {
            format!("{uri}:{line} ({func})")
        };

        nodes.push(DiagramNode {
            message: step_msg.trim().to_string(),
            location,
        });
    }

    Ok(nodes)
}

fn parse_sarif_step_message(text: &str) -> (&str, &str, Option<&str>) {
    let in_func_delim = " (in function '";
    if let Some(idx) = text.rfind(in_func_delim) {
        let step_msg = &text[..idx];
        let rem = &text[idx + in_func_delim.len()..];
        if let Some(quote_idx) = rem.find('\'') {
            let func = &rem[..quote_idx];
            let after_func = &rem[quote_idx + 1..];
            let pkg = if let Some(pkg_idx) = after_func.find(", package '") {
                let pkg_rem = &after_func[pkg_idx + ", package '".len()..];
                pkg_rem.find('\'').map(|end| &pkg_rem[..end])
            } else {
                None
            };
            return (step_msg, func, pkg);
        }
    }
    (text, "", None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_step(file: &str, line: usize, function: &str, message: &str) -> CodeFlowStep {
        CodeFlowStep {
            file: PathBuf::from(file),
            line,
            function: function.to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn test_render_ascii_minimal_two_step() {
        let steps = vec![
            make_step("entry.py", 5, "entry", "source: parameter 'host'"),
            make_step("entry.py", 10, "entry", "sink: os.system(...)"),
        ];
        let ascii = render_ascii(&steps, &[]);
        assert!(ascii.contains("+--------------------------+"));
        assert!(ascii.contains("| source: parameter 'host' |"));
        assert!(ascii.contains("| entry.py:5 (entry)       |"));
        assert!(ascii.contains("v\n"));
        assert!(ascii.contains("| sink: os.system(...) |"));
        assert!(ascii.contains("| entry.py:10 (entry)  |"));
    }

    #[test]
    fn test_render_ascii_three_step_chain() {
        let steps = vec![
            make_step("app.py", 1, "main", "source: user_input"),
            make_step("service.py", 12, "process", "call: helper(data)"),
            make_step("sink.py", 99, "execute", "sink: exec(...)"),
        ];
        let ascii = render_ascii(&steps, &[]);
        let v_count = ascii.matches("v\n").count();
        assert_eq!(v_count, 2, "3 steps should have exactly 2 connectors");
        assert!(ascii.contains("service.py:12 (process)"));
    }

    #[test]
    fn test_render_ascii_package_label_presence() {
        let roots = vec![PathBuf::from("pkg_a"), PathBuf::from("pkg_b")];
        let steps = vec![
            make_step("pkg_a/src/entry.py", 5, "entry", "source: x"),
            make_step("pkg_b/src/sink.py", 10, "sink_fn", "sink: y"),
        ];
        let with_pkg = render_ascii(&steps, &roots);
        assert!(with_pkg.contains("package 'pkg_a'"));
        assert!(with_pkg.contains("package 'pkg_b'"));

        let without_pkg = render_ascii(&steps, &[]);
        assert!(!without_pkg.contains("package '"));
    }

    #[test]
    fn test_render_mermaid_minimal_two_step() {
        let steps = vec![
            make_step("entry.py", 5, "entry", "source: parameter 'host'"),
            make_step("utils.py", 5, "run_ping", "sink: os.system(...)"),
        ];
        let mermaid = render_mermaid(&steps, &[]);
        let expected = "```mermaid\n\
flowchart TD\n    \
n0[\"source: parameter 'host'<br/>entry.py:5 (entry)\"]\n    \
n1[\"sink: os.system(...)<br/>utils.py:5 (run_ping)\"]\n    \
n0 --> n1\n\
```\n";
        assert_eq!(mermaid, expected);
    }

    #[test]
    fn test_render_mermaid_three_step_chain() {
        let steps = vec![
            make_step("a.py", 1, "f1", "step 1"),
            make_step("b.py", 2, "f2", "step 2"),
            make_step("c.py", 3, "f3", "step 3"),
        ];
        let mermaid = render_mermaid(&steps, &[]);
        assert!(mermaid.contains("n0 --> n1 --> n2"));
    }

    #[test]
    fn test_render_mermaid_package_label_presence() {
        let roots = vec![PathBuf::from("srv_a"), PathBuf::from("srv_b")];
        let steps = vec![
            make_step("srv_a/main.py", 1, "start", "src"),
            make_step("srv_b/handler.py", 2, "handle", "dst"),
        ];
        let with_pkg = render_mermaid(&steps, &roots);
        assert!(with_pkg.contains(", package 'srv_a'"));
        assert!(with_pkg.contains(", package 'srv_b'"));

        let without_pkg = render_mermaid(&steps, &[]);
        assert!(!without_pkg.contains("package '"));
    }

    #[test]
    fn test_ascii_and_mermaid_agreement() {
        let roots = vec![PathBuf::from("p1"), PathBuf::from("p2")];
        let steps = vec![
            make_step("p1/a.py", 10, "start", "source: untrusted"),
            make_step("p1/b.py", 20, "forward", "intermediate: call"),
            make_step("p2/c.py", 30, "finish", "sink: dangerous"),
        ];
        let ascii = render_ascii(&steps, &roots);
        let mermaid = render_mermaid(&steps, &roots);

        // Verify step count agreement
        let ascii_boxes = ascii.matches("+--").count() / 2;
        let mermaid_nodes = (0..steps.len())
            .filter(|i| mermaid.contains(&format!("n{i}[")))
            .count();
        assert_eq!(ascii_boxes, steps.len());
        assert_eq!(mermaid_nodes, steps.len());

        // Verify order and content agreement
        let mut last_ascii_pos = 0;
        let mut last_mermaid_pos = 0;
        for step in &steps {
            let ascii_pos = ascii[last_ascii_pos..]
                .find(&step.message)
                .expect("message in ascii")
                + last_ascii_pos;
            let mermaid_pos = mermaid[last_mermaid_pos..]
                .find(&step.message)
                .expect("message in mermaid")
                + last_mermaid_pos;
            assert!(ascii_pos >= last_ascii_pos);
            assert!(mermaid_pos >= last_mermaid_pos);
            last_ascii_pos = ascii_pos;
            last_mermaid_pos = mermaid_pos;
        }
    }
}
