//! Invariant Guard Checking Engine (specs/011 & specs/012).
//!
//! Evaluates structural security invariants:
//! 1. Authorization guard invariants (CWE-862, CWE-287) on public web endpoints.
//! 2. CSRF protection exemptions (CWE-352) on mutating web endpoints.
//! 3. Hardcoded credentials and secrets (CWE-798) in source code and configuration.

use std::path::Path;

use crate::engine::model::{CodeFlowStep, Finding};
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::model::{GuardPattern, InvariantRule, Pattern, RuleSet};

pub fn check_invariants_for_file(file: &SourceFile, rules: &RuleSet) -> Vec<Finding> {
    if rules.invariant_rules.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();

    // 1. Check top-level statements for module-level secrets (CWE-798) and broken crypto (CWE-327)
    for inv_rule in &rules.invariant_rules {
        if matches!(inv_rule.target_action, Pattern::SecretAssignment { .. }) {
            find_secrets_in_stmts(
                &file.top_level_stmts,
                &file.path,
                "<module>",
                inv_rule,
                &mut findings,
            );
        } else if inv_rule.cwe_id == "CWE-327" {
            find_weak_crypto_in_stmts(
                &file.top_level_stmts,
                &file.path,
                "<module>",
                inv_rule,
                &mut findings,
            );
        }
    }

    // 2. Check functions for route invariants, function-level secrets, and function-level broken crypto (CWE-327)
    for f in &file.functions {
        for inv_rule in &rules.invariant_rules {
            if inv_rule.cwe_id == "CWE-327" {
                find_weak_crypto_in_stmts(&f.body, &file.path, &f.name, inv_rule, &mut findings);
                continue;
            }

            match &inv_rule.target_action {
                Pattern::Call { .. } => {
                    if f.route_info.is_some()
                        && let Some(finding) =
                            check_function_call_invariant(&file.path, f, inv_rule)
                    {
                        findings.push(finding);
                    }
                }
                Pattern::Decorator { decorator } => {
                    if f.route_info.is_some()
                        && let Some(finding) =
                            check_function_decorator_invariant(&file.path, f, decorator, inv_rule)
                    {
                        findings.push(finding);
                    }
                }
                Pattern::SecretAssignment { .. } => {
                    find_secrets_in_stmts(&f.body, &file.path, &f.name, inv_rule, &mut findings);
                }
                _ => {}
            }
        }
    }
    findings
}

fn check_function_call_invariant(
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

fn check_function_decorator_invariant(
    file_path: &Path,
    f: &FunctionIr,
    decorator_target: &str,
    inv_rule: &InvariantRule,
) -> Option<Finding> {
    let has_target_decorator = f.decorators.iter().any(|d| {
        d.name == *decorator_target
            || d.name.ends_with(&format!(".{decorator_target}"))
            || d.name.ends_with(decorator_target)
    });

    if !has_target_decorator {
        return None;
    }

    if is_guard_satisfied(f, inv_rule) {
        return None;
    }

    Some(Finding {
        cwe_id: inv_rule.cwe_id.clone(),
        message: format!(
            "{}: endpoint has '@{}' without an authorization guard",
            inv_rule.description, decorator_target
        ),
        file: file_path.to_path_buf(),
        function: f.name.clone(),
        code_flow: vec![
            CodeFlowStep {
                line: f.start_line,
                message: format!("Entry to route '{}' with '@{}'", f.name, decorator_target),
                function: f.name.clone(),
                file: file_path.to_path_buf(),
            },
            CodeFlowStep {
                line: f.start_line,
                message: "Route is exempt from CSRF protection without authorization guard"
                    .to_string(),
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
                let auth_mixins = [
                    "PermissionRequiredMixin",
                    "LoginRequiredMixin",
                    "UserPassesTestMixin",
                    "AccessMixin",
                    "AdminRequiredMixin",
                    "StaffRequiredMixin",
                ];
                if f.class_bases
                    .iter()
                    .any(|b| auth_mixins.iter().any(|m| b == m || b.ends_with(m)))
                {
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

fn is_secret_identifier(name: &str) -> bool {
    let upper = name.to_uppercase();
    upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("AUTH_TOKEN")
        || upper.contains("ACCESS_TOKEN")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("AWS_SECRET")
}

fn is_trivial_secret(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() < 6 {
        return true;
    }
    let lower = trimmed.to_lowercase();
    lower == "changeme"
        || lower == "password"
        || lower == "dummy"
        || lower == "placeholder"
        || lower == "test"
        || lower == "example"
        || lower.starts_with("env")
        || lower.starts_with("todo")
}

fn find_secrets_in_stmts(
    stmts: &[Stmt],
    file_path: &Path,
    func_name: &str,
    inv_rule: &InvariantRule,
    out: &mut Vec<Finding>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                if is_secret_identifier(target)
                    && let Expr::Literal {
                        text: Some(secret_text),
                        ..
                    } = value
                    && !is_trivial_secret(secret_text)
                {
                    out.push(Finding {
                        cwe_id: inv_rule.cwe_id.clone(),
                        message: format!(
                            "{}: variable '{}' is assigned a hardcoded credential literal",
                            inv_rule.description, target
                        ),
                        file: file_path.to_path_buf(),
                        function: func_name.to_string(),
                        code_flow: vec![
                            CodeFlowStep {
                                line: *line,
                                message: format!("Assignment to credential variable '{}'", target),
                                function: func_name.to_string(),
                                file: file_path.to_path_buf(),
                            },
                            CodeFlowStep {
                                line: *line,
                                message: "Hardcoded credential literal in source code".to_string(),
                                function: func_name.to_string(),
                                file: file_path.to_path_buf(),
                            },
                        ],
                        level: "error",
                    });
                }
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                find_secrets_in_stmts(then_branch, file_path, func_name, inv_rule, out);
                find_secrets_in_stmts(else_branch, file_path, func_name, inv_rule, out);
            }
            Stmt::With { body, .. } => {
                find_secrets_in_stmts(body, file_path, func_name, inv_rule, out);
            }
            _ => {}
        }
    }
}

fn matches_call_pattern(target: &CallTarget, pattern_call: &str) -> Option<String> {
    let suffix = pattern_call.rsplit('.').next().unwrap_or(pattern_call);
    match target {
        CallTarget::Name(name) => {
            if name == pattern_call || (suffix != "new" && name == suffix) {
                Some(name.clone())
            } else {
                None
            }
        }
        CallTarget::Dotted(dotted) => {
            if dotted == pattern_call
                || dotted.ends_with(&format!(".{pattern_call}"))
                || (pattern_call.contains('.') && dotted.ends_with(pattern_call))
            {
                Some(dotted.clone())
            } else {
                let suffix = pattern_call.rsplit('.').next().unwrap_or(pattern_call);
                if suffix != "new" && (dotted.ends_with(&format!(".{suffix}")) || dotted == suffix)
                {
                    Some(dotted.clone())
                } else if pattern_call.starts_with("Crypto.Cipher.") {
                    let short_form = pattern_call.trim_start_matches("Crypto.");
                    let short_form_cipher = pattern_call.trim_start_matches("Crypto.Cipher.");
                    if dotted == short_form
                        || dotted.ends_with(&format!(".{short_form}"))
                        || dotted == short_form_cipher
                        || dotted.ends_with(&format!(".{short_form_cipher}"))
                    {
                        Some(dotted.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
        CallTarget::MethodOnExpr { attr, .. } => {
            if attr == pattern_call || (suffix != "new" && attr == suffix) {
                Some(attr.clone())
            } else {
                None
            }
        }
        // A direct call to a func-literal/IIFE has no named callee to pattern-match.
        CallTarget::Lambda(..) => None,
    }
}

fn find_weak_crypto_in_stmts(
    stmts: &[Stmt],
    file_path: &Path,
    func_name: &str,
    inv_rule: &InvariantRule,
    out: &mut Vec<Finding>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { value, .. } => {
                find_weak_crypto_in_expr(value, file_path, func_name, inv_rule, out);
            }
            Stmt::ExprStmt { expr, .. } => {
                find_weak_crypto_in_expr(expr, file_path, func_name, inv_rule, out);
            }
            Stmt::Return {
                value: Some(expr), ..
            } => {
                find_weak_crypto_in_expr(expr, file_path, func_name, inv_rule, out);
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                find_weak_crypto_in_expr(cond, file_path, func_name, inv_rule, out);
                find_weak_crypto_in_stmts(then_branch, file_path, func_name, inv_rule, out);
                find_weak_crypto_in_stmts(else_branch, file_path, func_name, inv_rule, out);
            }
            Stmt::With {
                context_expr, body, ..
            } => {
                find_weak_crypto_in_expr(context_expr, file_path, func_name, inv_rule, out);
                find_weak_crypto_in_stmts(body, file_path, func_name, inv_rule, out);
            }
            _ => {}
        }
    }
}

fn find_weak_crypto_in_expr(
    expr: &Expr,
    file_path: &Path,
    func_name: &str,
    inv_rule: &InvariantRule,
    out: &mut Vec<Finding>,
) {
    match expr {
        Expr::Call {
            target,
            args,
            keyword_args,
            line,
        } => {
            if let Pattern::Call { call, .. } = &inv_rule.target_action
                && let Some(matched_name) = matches_call_pattern(target, call)
            {
                let is_exempt = keyword_args.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("usedforsecurity")
                        && (v == "False" || v == "false" || v == "0")
                });

                if !is_exempt {
                    out.push(Finding {
                        cwe_id: inv_rule.cwe_id.clone(),
                        message: format!(
                            "{}: use of broken or weak cryptographic primitive '{}'",
                            inv_rule.description, matched_name
                        ),
                        file: file_path.to_path_buf(),
                        function: func_name.to_string(),
                        code_flow: vec![CodeFlowStep {
                            line: *line,
                            message: format!(
                                "Call to broken or weak cryptographic primitive '{}'",
                                matched_name
                            ),
                            function: func_name.to_string(),
                            file: file_path.to_path_buf(),
                        }],
                        level: "error",
                    });
                }
            }

            if let CallTarget::MethodOnExpr { object, .. } = target {
                find_weak_crypto_in_expr(object, file_path, func_name, inv_rule, out);
            }
            for arg in args {
                find_weak_crypto_in_expr(arg, file_path, func_name, inv_rule, out);
            }
        }
        Expr::BinOp { left, right, .. } => {
            find_weak_crypto_in_expr(left, file_path, func_name, inv_rule, out);
            find_weak_crypto_in_expr(right, file_path, func_name, inv_rule, out);
        }
        Expr::Collection { elements, .. } => {
            for el in elements {
                find_weak_crypto_in_expr(el, file_path, func_name, inv_rule, out);
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                find_weak_crypto_in_expr(k, file_path, func_name, inv_rule, out);
                find_weak_crypto_in_expr(v, file_path, func_name, inv_rule, out);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            find_weak_crypto_in_expr(value, file_path, func_name, inv_rule, out);
            find_weak_crypto_in_expr(subscript, file_path, func_name, inv_rule, out);
        }
        Expr::FString { parts, .. } => {
            for part in parts {
                if let FStringPart::Interpolation(e) = part {
                    find_weak_crypto_in_expr(e, file_path, func_name, inv_rule, out);
                }
            }
        }
        _ => {}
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
        Expr::Call {
            target, args, line, ..
        } => {
            if let Pattern::Call { call, .. } = target_action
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
                keyword_args: None,
                receiver_type: None,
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

    fn sample_cwe352_rule() -> InvariantRule {
        InvariantRule {
            cwe_id: "CWE-352".to_string(),
            description:
                "State-mutating endpoint disables CSRF protection without authorization guard"
                    .to_string(),
            target_action: Pattern::Decorator {
                decorator: "csrf_exempt".to_string(),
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
            ],
        }
    }

    fn sample_cwe798_rule() -> InvariantRule {
        InvariantRule {
            cwe_id: "CWE-798".to_string(),
            description: "Hardcoded secret or credential literal in source code".to_string(),
            target_action: Pattern::SecretAssignment {
                secret_assignment: true,
            },
            required_guards: vec![],
        }
    }

    #[test]
    fn unprotected_django_view_triggers_cwe862() {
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            keyword_args: None,
            receiver_type: None,
        };
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![rule],
            attack_mappings: None,
            ..Default::default()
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
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn csrf_exempt_without_auth_triggers_cwe352() {
        let code = r#"
@csrf_exempt
def handle_payment(request):
    return "done"
"#;
        let file = parse_file(Path::new("views.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe352_rule()],
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-352");
    }

    #[test]
    fn csrf_exempt_with_permission_required_suppresses_cwe352() {
        let code = r#"
@csrf_exempt
@permission_required("payments.process")
def handle_payment(request):
    return "done"
"#;
        let file = parse_file(Path::new("views.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe352_rule()],
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn hardcoded_secret_assignment_triggers_cwe798() {
        let code = r#"
SECRET_KEY = "django-insecure-prod-key-998811"
API_KEY = "sk-live-abcdef123456789"
"#;
        let file = parse_file(Path::new("settings.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe798_rule()],
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].cwe_id, "CWE-798");
        assert_eq!(findings[1].cwe_id, "CWE-798");
    }

    #[test]
    fn trivial_or_placeholder_secret_is_not_flagged() {
        let code = r#"
PASSWORD = ""
SECRET_KEY = "dummy"
API_KEY = "changeme"
"#;
        let file = parse_file(Path::new("settings.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: vec![sample_cwe798_rule()],
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    fn sample_cwe327_rules() -> Vec<InvariantRule> {
        vec![
            InvariantRule {
                cwe_id: "CWE-327".to_string(),
                description: "Use of broken cryptographic hashing algorithm (MD5)".to_string(),
                target_action: Pattern::Call {
                    call: "hashlib.md5".to_string(),
                    keyword_args: None,
                    receiver_type: None,
                },
                required_guards: vec![],
            },
            InvariantRule {
                cwe_id: "CWE-327".to_string(),
                description: "Use of broken cryptographic hashing algorithm (SHA1)".to_string(),
                target_action: Pattern::Call {
                    call: "hashlib.sha1".to_string(),
                    keyword_args: None,
                    receiver_type: None,
                },
                required_guards: vec![],
            },
            InvariantRule {
                cwe_id: "CWE-327".to_string(),
                description: "Use of broken legacy cipher algorithm (DES)".to_string(),
                target_action: Pattern::Call {
                    call: "Crypto.Cipher.DES.new".to_string(),
                    keyword_args: None,
                    receiver_type: None,
                },
                required_guards: vec![],
            },
        ]
    }

    #[test]
    fn weak_crypto_md5_triggers_cwe327() {
        let code = r#"
import hashlib

def create_checksum(data):
    return hashlib.md5(data).hexdigest()
"#;
        let file = parse_file(Path::new("crypto_utils.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: sample_cwe327_rules(),
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-327");
        assert_eq!(findings[0].function, "create_checksum");
    }

    #[test]
    fn weak_crypto_usedforsecurity_false_is_suppressed() {
        let code = r#"
import hashlib

def generate_etag(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
"#;
        let file = parse_file(Path::new("etag.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: sample_cwe327_rules(),
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn weak_cipher_des_triggers_cwe327() {
        let code = r#"
from Crypto.Cipher import DES

def encrypt_legacy(key, plaintext):
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(plaintext)
"#;
        let file = parse_file(Path::new("cipher.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: sample_cwe327_rules(),
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-327");
        assert_eq!(findings[0].function, "encrypt_legacy");
    }

    #[test]
    fn module_level_weak_crypto_triggers_cwe327() {
        let code = r#"
import hashlib

DEFAULT_DIGEST = hashlib.sha1(b"initial").digest()
"#;
        let file = parse_file(Path::new("constants.py"), code).expect("parses");
        let rules = RuleSet {
            rules: vec![],
            invariant_rules: sample_cwe327_rules(),
            attack_mappings: None,
            ..Default::default()
        };
        let findings = check_invariants_for_file(&file, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe_id, "CWE-327");
        assert_eq!(findings[0].function, "<module>");
    }
}
