//! Invariant Guard Checking Engine (specs/011-framework-models-and-guard-invariants).
//!
//! Evaluates whether sensitive state-mutating actions (e.g. `delete`, `db_delete_user`)
//! executed in public web route handlers (FastAPI, Django, Flask) are protected by
//! authorization guards (decorators, dependency injection, or explicit permission checks).

use std::path::Path;

use crate::engine::model::{CodeFlowStep, Finding};
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::model::{GuardPattern, InvariantRule, Pattern, RuleSet};

pub fn check_invariants_for_file(file: &SourceFile, rules: &RuleSet) -> Vec<Finding> {
    if rules.invariant_rules.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for f in &file.functions {
        if f.route_info.is_none() {
            continue;
        }
        for inv_rule in &rules.invariant_rules {
            if let Some(finding) = check_function_invariant(&file.path, f, inv_rule) {
                findings.push(finding);
            }
        }
    }
    findings
}

fn check_function_invariant(
    file_path: &Path,
    f: &FunctionIr,
    inv_rule: &InvariantRule,
) -> Option<Finding> {
    let mut sensitive_call_info = None;
    find_sensitive_call_in_stmts(&f.body, &inv_rule.target_action, &mut sensitive_call_info);

    let (op_name, op_line) = sensitive_call_info?;

    if is_guard_satisfied(f, inv_rule) {
        return None;
    }

    Some(Finding {
        cwe_id: inv_rule.cwe_id.clone(),
        message: format!(
            "{}: sensitive operation '{}' is not protected by an authorization guard",
            inv_rule.description, op_name
        ),
        file: file_path.to_path_buf(),
        function: f.name.clone(),
        code_flow: vec![
            CodeFlowStep {
                line: f.start_line,
                message: format!("Entry to public route '{}'", f.name),
                function: f.name.clone(),
                file: file_path.to_path_buf(),
            },
            CodeFlowStep {
                line: op_line,
                message: format!(
                    "Sensitive operation '{}' executed without authorization guard",
                    op_name
                ),
                function: f.name.clone(),
                file: file_path.to_path_buf(),
            },
        ],
        level: "error",
    })
}

fn is_guard_satisfied(f: &FunctionIr, inv_rule: &InvariantRule) -> bool {
    for guard in &inv_rule.required_guards {
        match guard {
            GuardPattern::Decorator { decorator } => {
                let satisfied = f.decorators.iter().any(|d| {
                    d.name == *decorator
                        || d.name.ends_with(&format!(".{decorator}"))
                        || d.name.ends_with(decorator)
                });
                if satisfied {
                    return true;
                }
            }
            GuardPattern::Dependency { dependency } => {
                if let Some(route_info) = &f.route_info {
                    let satisfied = route_info
                        .dependencies
                        .iter()
                        .any(|d| d == dependency || d.contains(dependency));
                    if satisfied {
                        return true;
                    }
                }
                let in_decorator_kwargs = f.decorators.iter().any(|d| {
                    d.keyword_args.iter().any(|(k, v)| {
                        k == "dependencies"
                            && (v.contains(dependency)
                                || v.contains("Depends")
                                || v.contains("Security"))
                    })
                });
                if in_decorator_kwargs {
                    return true;
                }
            }
            GuardPattern::CallCheck { call } => {
                if has_call_check_in_stmts(&f.body, call) {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_call_pattern(target: &CallTarget, pattern_call: &str) -> Option<String> {
    let suffix = pattern_call.rsplit('.').next().unwrap_or(pattern_call);
    match target {
        CallTarget::Name(name) => {
            if name == pattern_call || name == suffix {
                Some(name.clone())
            } else {
                None
            }
        }
        CallTarget::Dotted(dotted) => {
            if dotted == pattern_call
                || dotted.ends_with(&format!(".{pattern_call}"))
                || dotted.ends_with(&format!(".{suffix}"))
                || dotted == suffix
            {
                Some(dotted.clone())
            } else {
                None
            }
        }
        CallTarget::MethodOnExpr { attr, .. } => {
            if attr == pattern_call || attr == suffix {
                Some(attr.clone())
            } else {
                None
            }
        }
    }
}

fn find_sensitive_call_in_stmts(
    stmts: &[Stmt],
    target_action: &Pattern,
    out: &mut Option<(String, usize)>,
) {
    if out.is_some() {
        return;
    }
    for stmt in stmts {
        match stmt {
            Stmt::Assign { value, .. } => {
                find_sensitive_call_in_expr(value, target_action, out);
            }
            Stmt::ExprStmt { expr, .. } => {
                find_sensitive_call_in_expr(expr, target_action, out);
            }
            Stmt::Return {
                value: Some(expr), ..
            } => {
                find_sensitive_call_in_expr(expr, target_action, out);
            }
            Stmt::If {
                then_branch,
                else_branch,
                cond,
                ..
            } => {
                find_sensitive_call_in_expr(cond, target_action, out);
                find_sensitive_call_in_stmts(then_branch, target_action, out);
                find_sensitive_call_in_stmts(else_branch, target_action, out);
            }
            Stmt::With {
                body, context_expr, ..
            } => {
                find_sensitive_call_in_expr(context_expr, target_action, out);
                find_sensitive_call_in_stmts(body, target_action, out);
            }
            _ => {}
        }
        if out.is_some() {
            return;
        }
    }
}

fn find_sensitive_call_in_expr(
    expr: &Expr,
    target_action: &Pattern,
    out: &mut Option<(String, usize)>,
) {
    if out.is_some() {
        return;
    }
    match expr {
        Expr::Call { target, args, line } => {
            if let Pattern::Call { call } = target_action
                && let Some(matched_name) = matches_call_pattern(target, call)
            {
                *out = Some((matched_name, *line));
                return;
            }
            if let CallTarget::MethodOnExpr { object, .. } = target {
                find_sensitive_call_in_expr(object, target_action, out);
            }
            for arg in args {
                find_sensitive_call_in_expr(arg, target_action, out);
            }
        }
        Expr::BinOp { left, right, .. } => {
            find_sensitive_call_in_expr(left, target_action, out);
            find_sensitive_call_in_expr(right, target_action, out);
        }
        Expr::Collection { elements, .. } => {
            for el in elements {
                find_sensitive_call_in_expr(el, target_action, out);
            }
        }
        Expr::FString { parts, .. } => {
            for part in parts {
                if let FStringPart::Interpolation(e) = part {
                    find_sensitive_call_in_expr(e, target_action, out);
                }
            }
        }
        _ => {}
    }
}

fn has_call_check_in_stmts(stmts: &[Stmt], check_call: &str) -> bool {
    let check_suffix = check_call.rsplit('.').next().unwrap_or(check_call);
    for stmt in stmts {
        match stmt {
            Stmt::If {
                cond,
                cond_identifiers,
                then_branch,
                else_branch,
                ..
            } => {
                if cond_identifiers
                    .iter()
                    .any(|id| id == check_call || id == check_suffix)
                {
                    return true;
                }
                if has_call_check_in_expr(cond, check_call) {
                    return true;
                }
                if has_call_check_in_stmts(then_branch, check_call) {
                    return true;
                }
                if has_call_check_in_stmts(else_branch, check_call) {
                    return true;
                }
            }
            Stmt::Assign { value, .. } => {
                if has_call_check_in_expr(value, check_call) {
                    return true;
                }
            }
            Stmt::ExprStmt { expr, .. } => {
                if has_call_check_in_expr(expr, check_call) {
                    return true;
                }
            }
            Stmt::With {
                body, context_expr, ..
            } => {
                if has_call_check_in_expr(context_expr, check_call) {
                    return true;
                }
                if has_call_check_in_stmts(body, check_call) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn has_call_check_in_expr(expr: &Expr, check_call: &str) -> bool {
    match expr {
        Expr::Call { target, args, .. } => {
            if matches_call_pattern(target, check_call).is_some() {
                return true;
            }
            if let CallTarget::MethodOnExpr { object, .. } = target
                && has_call_check_in_expr(object, check_call)
            {
                return true;
            }
            for arg in args {
                if has_call_check_in_expr(arg, check_call) {
                    return true;
                }
            }
        }
        Expr::BinOp { left, right, .. } => {
            if has_call_check_in_expr(left, check_call) || has_call_check_in_expr(right, check_call)
            {
                return true;
            }
        }
        Expr::Name { name, .. } => {
            let check_suffix = check_call.rsplit('.').next().unwrap_or(check_call);
            if name == check_call || name == check_suffix {
                return true;
            }
        }
        _ => {}
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parser::parse_file;
    use crate::rules::model::InvariantRule;

    fn sample_cwe862_rule() -> InvariantRule {
        InvariantRule {
            cwe_id: "CWE-862".to_string(),
            description: "Sensitive state-mutating operation executed in public route without authorization guard".to_string(),
            target_action: Pattern::Call {
                call: "Model.delete".to_string(),
            },
            required_guards: vec![
                GuardPattern::Decorator {
                    decorator: "login_required".to_string(),
                },
                GuardPattern::Decorator {
                    decorator: "permission_required".to_string(),
                },
                GuardPattern::Dependency {
                    dependency: "Depends".to_string(),
                },
                GuardPattern::CallCheck {
                    call: "request.user.has_perm".to_string(),
                },
            ],
        }
    }

    #[test]
    fn unprotected_django_view_triggers_finding() {
        let code = r#"
def delete_user_view(request, user_id):
    User.objects.filter(id=user_id).delete()
    return "ok"
"#;
        let file = parse_file(Path::new("views.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe862_rule()],
            attack_mappings: None,
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-862");
        assert_eq!(findings[0].function, "delete_user_view");
        assert_eq!(findings[0].code_flow.len(), 2);
    }

    #[test]
    fn protected_django_view_with_decorator_suppresses_finding() {
        let code = r#"
@permission_required("auth.delete_user")
def delete_user_view(request, user_id):
    User.objects.filter(id=user_id).delete()
    return "ok"
"#;
        let file = parse_file(Path::new("views.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe862_rule()],
            attack_mappings: None,
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn protected_django_view_with_condition_check_suppresses_finding() {
        let code = r#"
def delete_user_view(request, user_id):
    if not request.user.has_perm("auth.delete_user"):
        raise PermissionDenied()
    User.objects.filter(id=user_id).delete()
    return "ok"
"#;
        let file = parse_file(Path::new("views.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe862_rule()],
            attack_mappings: None,
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn protected_fastapi_route_with_depends_suppresses_finding() {
        let code = r#"
@router.delete("/users/{user_id}", dependencies=[Depends(require_admin)])
def delete_user(user_id: int):
    db_delete_user(user_id)
"#;
        let file = parse_file(Path::new("api.py"), code).expect("parses");
        let mut rule = sample_cwe862_rule();
        rule.target_action = Pattern::Call {
            call: "db_delete_user".to_string(),
        };
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![rule],
            attack_mappings: None,
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn non_route_helper_function_is_not_flagged() {
        let code = r#"
def helper_delete(obj_id):
    User.objects.filter(id=obj_id).delete()
"#;
        let file = parse_file(Path::new("utils.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe862_rule()],
            attack_mappings: None,
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }
}
