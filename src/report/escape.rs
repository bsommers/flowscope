//! Escaping utilities for Markdown and Mermaid diagram output (research.md #8).

/// Escapes characters with special syntactic meaning in Markdown tables/formatting:
/// backticks (`), pipes (|), and angle brackets (<, >).
pub fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '`' | '|' | '<' | '>' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Escapes double-quotes in text to be embedded in a double-quoted Mermaid node label (`["..."]`).
pub fn escape_mermaid_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => {
                out.push('\\');
                out.push('"');
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_markdown_plain_unchanged() {
        assert_eq!(escape_markdown("plain text input"), "plain text input");
    }

    #[test]
    fn test_escape_markdown_pipe() {
        assert_eq!(escape_markdown("a | b | c"), "a \\| b \\| c");
    }

    #[test]
    fn test_escape_markdown_backtick() {
        assert_eq!(
            escape_markdown("var `x` in `code`"),
            "var \\`x\\` in \\`code\\`"
        );
    }

    #[test]
    fn test_escape_markdown_angle_brackets() {
        assert_eq!(
            escape_markdown("<tag> and </tag>"),
            "\\<tag\\> and \\</tag\\>"
        );
    }

    #[test]
    fn test_escape_markdown_combined() {
        assert_eq!(
            escape_markdown("| `x` < 5 > 2 |"),
            "\\| \\`x\\` \\< 5 \\> 2 \\|"
        );
    }

    #[test]
    fn test_escape_mermaid_label_plain_unchanged() {
        assert_eq!(escape_mermaid_label("plain label"), "plain label");
    }

    #[test]
    fn test_escape_mermaid_label_quotes() {
        assert_eq!(
            escape_mermaid_label("sink: os.system(\"calc\")"),
            "sink: os.system(\\\"calc\\\")"
        );
    }
}
