//! Schema validation for Declarative Framework Model Packs (Phase 8, `specs/014-declarative-framework-schema`).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use super::model::{
    DetectionRule, FrameworkModel, GuardPattern, InvariantRule, Pattern, TaskQueueModel,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub file: Option<PathBuf>,
    pub field: Option<String>,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.file, &self.field) {
            (Some(path), Some(field)) => {
                write!(f, "{}: field '{}': {}", path.display(), field, self.message)
            }
            (Some(path), None) => write!(f, "{}: {}", path.display(), self.message),
            (None, Some(field)) => write!(f, "field '{}': {}", field, self.message),
            (None, None) => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for ValidationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedModel {
    Framework(FrameworkModel),
    Rules(Vec<DetectionRule>),
    Invariants(Vec<InvariantRule>),
}

impl ParsedModel {
    pub fn into_framework_model(self, fallback_name: &str) -> FrameworkModel {
        match self {
            ParsedModel::Framework(fm) => fm,
            ParsedModel::Rules(rules) => FrameworkModel {
                name: fallback_name.to_string(),
                version: "1.0.0".to_string(),
                framework: "generic".to_string(),
                description: Some(format!("Imported rules from {fallback_name}")),
                rules,
                invariants: Vec::new(),
                task_queues: None,
            },
            ParsedModel::Invariants(invariants) => FrameworkModel {
                name: fallback_name.to_string(),
                version: "1.0.0".to_string(),
                framework: "generic".to_string(),
                description: Some(format!("Imported invariants from {fallback_name}")),
                rules: Vec::new(),
                invariants,
                task_queues: None,
            },
        }
    }
}

/// Checks if a string conforms to `CWE-\d+` notation (e.g. `CWE-078`, `CWE-89`).
pub fn is_valid_cwe_id(s: &str) -> bool {
    if !s.starts_with("CWE-") || s.len() <= 4 {
        return false;
    }
    s[4..].chars().all(|c| c.is_ascii_digit())
}

/// Checks whether an identifier is a valid Python/framework method name.
pub fn is_valid_identifier(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !first.is_alphabetic() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || c == '_' || c == '.')
}

/// Validates a `DetectionRule` against schema constraints.
pub fn validate_rule(rule: &DetectionRule, file: Option<&Path>) -> Result<(), ValidationError> {
    if !is_valid_cwe_id(&rule.cwe_id) {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("cwe_id".to_string()),
            message: format!(
                "invalid CWE identifier '{}'; expected 'CWE-<number>' (e.g. 'CWE-078')",
                rule.cwe_id
            ),
        });
    }

    if rule.description.trim().is_empty() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("description".to_string()),
            message: "rule description must not be empty".to_string(),
        });
    }

    match &rule.pattern {
        Pattern::Call { call, .. } => {
            if call.trim().is_empty() {
                return Err(ValidationError {
                    file: file.map(Path::to_path_buf),
                    field: Some("pattern.call".to_string()),
                    message: "call pattern cannot be empty".to_string(),
                });
            }
        }
        Pattern::Parameter { parameter } => {
            if parameter.trim().is_empty() {
                return Err(ValidationError {
                    file: file.map(Path::to_path_buf),
                    field: Some("pattern.parameter".to_string()),
                    message: "parameter pattern cannot be empty".to_string(),
                });
            }
        }
        Pattern::Decorator { decorator } => {
            if decorator.trim().is_empty() {
                return Err(ValidationError {
                    file: file.map(Path::to_path_buf),
                    field: Some("pattern.decorator".to_string()),
                    message: "decorator pattern cannot be empty".to_string(),
                });
            }
        }
        Pattern::ListRepetition { .. }
        | Pattern::ReturnValue { .. }
        | Pattern::SecretAssignment { .. } => {}
    }

    Ok(())
}

/// Validates an `InvariantRule` against schema constraints.
pub fn validate_invariant(inv: &InvariantRule, file: Option<&Path>) -> Result<(), ValidationError> {
    if !is_valid_cwe_id(&inv.cwe_id) {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("cwe_id".to_string()),
            message: format!(
                "invalid CWE identifier '{}'; expected 'CWE-<number>' (e.g. 'CWE-862')",
                inv.cwe_id
            ),
        });
    }

    if inv.description.trim().is_empty() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("description".to_string()),
            message: "invariant description must not be empty".to_string(),
        });
    }

    if inv.required_guards.is_empty()
        && !matches!(inv.target_action, Pattern::SecretAssignment { .. })
        && inv.cwe_id != "CWE-327"
        && inv.cwe_id != "CWE-798"
    {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("required_guards".to_string()),
            message: "invariant rule must specify at least one required guard".to_string(),
        });
    }

    for guard in &inv.required_guards {
        match guard {
            GuardPattern::Decorator { decorator } => {
                if decorator.trim().is_empty() {
                    return Err(ValidationError {
                        file: file.map(Path::to_path_buf),
                        field: Some("required_guards.decorator".to_string()),
                        message: "guard decorator name cannot be empty".to_string(),
                    });
                }
            }
            GuardPattern::Dependency { dependency } => {
                if dependency.trim().is_empty() {
                    return Err(ValidationError {
                        file: file.map(Path::to_path_buf),
                        field: Some("required_guards.dependency".to_string()),
                        message: "guard dependency name cannot be empty".to_string(),
                    });
                }
            }
            GuardPattern::CallCheck { call } => {
                if call.trim().is_empty() {
                    return Err(ValidationError {
                        file: file.map(Path::to_path_buf),
                        field: Some("required_guards.call".to_string()),
                        message: "guard call check cannot be empty".to_string(),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Validates a `TaskQueueModel` configuration.
pub fn validate_task_queues(
    tq: &TaskQueueModel,
    file: Option<&Path>,
) -> Result<(), ValidationError> {
    for method in &tq.dispatch_methods {
        if !is_valid_identifier(method) {
            return Err(ValidationError {
                file: file.map(Path::to_path_buf),
                field: Some("task_queues.dispatch_methods".to_string()),
                message: format!("invalid dispatch method identifier '{method}'"),
            });
        }
    }
    for method in &tq.queue_methods {
        if !is_valid_identifier(method) {
            return Err(ValidationError {
                file: file.map(Path::to_path_buf),
                field: Some("task_queues.queue_methods".to_string()),
                message: format!("invalid queue method identifier '{method}'"),
            });
        }
    }
    Ok(())
}

/// Validates an entire `FrameworkModel`.
pub fn validate_framework_model(
    model: &FrameworkModel,
    file: Option<&Path>,
) -> Result<(), ValidationError> {
    if model.name.trim().is_empty() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("name".to_string()),
            message: "model name must not be empty".to_string(),
        });
    }

    if model.version.trim().is_empty() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("version".to_string()),
            message: "model version must not be empty".to_string(),
        });
    }

    if model.framework.trim().is_empty() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: Some("framework".to_string()),
            message: "model framework must not be empty".to_string(),
        });
    }

    if model.rules.is_empty() && model.invariants.is_empty() && model.task_queues.is_none() {
        return Err(ValidationError {
            file: file.map(Path::to_path_buf),
            field: None,
            message: "model must declare at least one rule, invariant, or task queue configuration"
                .to_string(),
        });
    }

    for rule in &model.rules {
        validate_rule(rule, file)?;
    }

    for inv in &model.invariants {
        validate_invariant(inv, file)?;
    }

    if let Some(tq) = &model.task_queues {
        validate_task_queues(tq, file)?;
    }

    Ok(())
}

/// Parses and validates a YAML string containing a framework model or rule list.
pub fn parse_and_validate_str(
    text: &str,
    file: Option<&Path>,
) -> Result<ParsedModel, ValidationError> {
    // First try parsing as FrameworkModel if it looks like a map
    if let Ok(model) = serde_yaml::from_str::<FrameworkModel>(text) {
        validate_framework_model(&model, file)?;
        return Ok(ParsedModel::Framework(model));
    }

    // Try parsing as flat Vec<DetectionRule>
    if let Ok(rules) = serde_yaml::from_str::<Vec<DetectionRule>>(text)
        && !rules.is_empty()
    {
        for rule in &rules {
            validate_rule(rule, file)?;
        }
        return Ok(ParsedModel::Rules(rules));
    }

    // Try parsing as flat Vec<InvariantRule>
    if let Ok(invariants) = serde_yaml::from_str::<Vec<InvariantRule>>(text)
        && !invariants.is_empty()
    {
        for inv in &invariants {
            validate_invariant(inv, file)?;
        }
        return Ok(ParsedModel::Invariants(invariants));
    }

    // Attempt direct serde deserialization to get detailed serde error message
    let err_msg = match serde_yaml::from_str::<serde_yaml::Value>(text) {
        Ok(_) => "YAML content does not match FrameworkModel schema or rule sequence".to_string(),
        Err(e) => format!("YAML syntax error: {e}"),
    };

    Err(ValidationError {
        file: file.map(Path::to_path_buf),
        field: None,
        message: err_msg,
    })
}

/// Reads, parses, and validates a YAML model file from disk.
pub fn validate_model_file(path: &Path) -> Result<ParsedModel, ValidationError> {
    let content = fs::read_to_string(path).map_err(|e| ValidationError {
        file: Some(path.to_path_buf()),
        field: None,
        message: format!("could not read file: {e}"),
    })?;

    parse_and_validate_str(&content, Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_framework_model_yaml() {
        let yaml = r#"
name: "fastapi-extra"
version: "1.2.0"
framework: "fastapi"
description: "Extra models for FastAPI"
rules:
  - cwe_id: "CWE-078"
    kind: "source"
    pattern:
      call: "fastapi.Header"
    description: "FastAPI Header value"
invariants:
  - cwe_id: "CWE-862"
    description: "Missing auth"
    target_action:
      call: "app.delete"
    required_guards:
      - dependency: "Depends"
task_queues:
  dispatch_methods:
    - "custom_delay"
"#;
        let res = parse_and_validate_str(yaml, None);
        assert!(res.is_ok());
        if let Ok(ParsedModel::Framework(m)) = res {
            assert_eq!(m.name, "fastapi-extra");
            assert_eq!(m.rules.len(), 1);
            assert_eq!(m.invariants.len(), 1);
            assert_eq!(
                m.task_queues.unwrap().dispatch_methods,
                vec!["custom_delay"]
            );
        } else {
            panic!("expected ParsedModel::Framework");
        }
    }

    #[test]
    fn test_invalid_cwe_id() {
        let yaml = r#"
name: "test"
version: "1.0.0"
framework: "test"
rules:
  - cwe_id: "INVALID_CWE"
    kind: "sink"
    pattern:
      call: "exec"
    description: "desc"
"#;
        let err = parse_and_validate_str(yaml, None).unwrap_err();
        assert!(err.message.contains("invalid CWE identifier"));
        assert_eq!(err.field.as_deref(), Some("cwe_id"));
    }

    #[test]
    fn test_empty_guards_in_invariant() {
        let yaml = r#"
name: "test"
version: "1.0.0"
framework: "test"
invariants:
  - cwe_id: "CWE-862"
    description: "Missing auth"
    target_action:
      call: "delete"
    required_guards: []
"#;
        let err = parse_and_validate_str(yaml, None).unwrap_err();
        assert!(err.message.contains("at least one required guard"));
    }

    #[test]
    fn test_valid_flat_rules() {
        let yaml = r#"
- cwe_id: "CWE-089"
  kind: "sink"
  pattern:
    call: "db.raw_query"
  description: "Raw SQL query"
"#;
        let res = parse_and_validate_str(yaml, None);
        assert!(res.is_ok());
        if let Ok(ParsedModel::Rules(r)) = res {
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].cwe_id, "CWE-089");
        } else {
            panic!("expected ParsedModel::Rules");
        }
    }
}
