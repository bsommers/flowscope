//! Sink expression checking, call target resolution, CWE-specific sink guards, and finding/hit
//! emission (`MOD-01`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr};
use crate::rules::{Pattern, RuleSet};

use super::super::model::{CallSite, CodeFlowStep, Finding};
use super::super::naming::{self, NamingEnvironment};
use super::super::services;
use super::super::tasks;
use super::context::{Ctx, FunctionIndex, SinkHit, TaintValue, Tainted};
use super::expr::eval_taint;

pub(super) fn call_dotted_name(target: &CallTarget) -> Option<&str> {
    match target {
        CallTarget::Name(n) | CallTarget::Dotted(n) => Some(n.as_str()),
        CallTarget::MethodOnExpr { .. } => None,
    }
}

/// Resolves a call target to its callee's own defining file, name, parsed `FunctionIr`, and
/// effective arguments for parameter composition.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_call<'a>(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &'a FunctionIndex<'a>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Option<(PathBuf, String, &'a FunctionIr, Vec<Expr>)> {
    if let Some(env) = naming_env {
        if let Some((callee_file, name)) =
            naming::resolve_call_target(target, file, function_index, env)
        {
            let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
            return Some((callee_file, name, callee, args.to_vec()));
        }
        if let Some((callee_file, name, effective_args)) = tasks::resolve_task_dispatch_custom(
            target,
            args,
            file,
            function_index,
            env,
            custom_dispatch,
            custom_queue,
        ) {
            let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
            return Some((callee_file, name, callee, effective_args));
        }
    }
    if naming_env.is_none()
        && let CallTarget::Name(name) = target
        && let Some(&callee) = function_index.get(&(file.to_path_buf(), name.clone()))
    {
        return Some((file.to_path_buf(), name.clone(), callee, args.to_vec()));
    }
    let (callee_file, name) =
        services::resolve_cross_service_call(target, args, contracts?, function_index)?;
    let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
    let effective_args = if services::is_outbound_http_call(target) {
        args.iter().skip(1).cloned().collect()
    } else {
        args.to_vec()
    };
    Some((callee_file, name, callee, effective_args))
}

pub(super) fn call_name_matches(call: &str, name: &str) -> bool {
    if call == name {
        return true;
    }
    if call == "open" {
        return matches!(
            name,
            "builtins.open" | "io.open" | "os.open" | "aiofiles.open"
        );
    }
    if name.ends_with(&format!(".{call}")) {
        return true;
    }
    if let Some(suffix) = call.rsplit('.').next()
        && matches!(suffix, "extractall" | "extract")
        && (name == suffix || name.ends_with(&format!(".{suffix}")))
    {
        return true;
    }
    false
}

pub(super) fn pattern_call_matches(pattern: &Pattern, name: &str) -> bool {
    matches!(pattern, Pattern::Call { call, .. } if call_name_matches(call, name))
}

pub(super) fn pattern_matches_call(
    pattern: &Pattern,
    name: &str,
    keyword_args: &[(String, String)],
) -> bool {
    match pattern {
        Pattern::Call {
            call,
            keyword_args: required_kwargs,
        } => {
            if !call_name_matches(call, name) {
                return false;
            }
            if let Some(req_kwargs) = required_kwargs {
                for (k, v) in req_kwargs {
                    let found = keyword_args.iter().any(|(act_k, act_v)| {
                        if act_k != k {
                            return false;
                        }
                        let v_norm = v.trim_matches(['\'', '"']);
                        let act_norm = act_v.trim_matches(['\'', '"']);
                        act_norm.eq_ignore_ascii_case(v_norm)
                    });
                    if !found {
                        return false;
                    }
                }
            }
            true
        }
        _ => false,
    }
}

/// Restricts sink taint-checking to a call's *first* positional argument only — used for sinks
/// whose real-world API genuinely puts the dangerous, code/query-carrying value first and
/// treats every later argument as safe-by-design parameterization.
pub(super) fn sink_taints_first_argument_only(cwe_id: &str, sink_call_name: &str) -> bool {
    cwe_id == "CWE-089"
        || matches!(
            sink_call_name,
            "redis.eval" | "redis_client.eval" | "redisClient.eval"
        )
}

/// Restricts the `return_value` sink (CWE-079) to expressions that structurally *build an HTML
/// string* — an f-string, or `+` concatenation containing HTML tag markers (`<...>`, `<h1>`, `<html>`, etc.).
pub(super) fn is_string_building_shape(expr: &Expr) -> bool {
    fn contains_html_markers(e: &Expr) -> bool {
        match e {
            Expr::Literal { text: Some(t), .. } => {
                let lower = t.to_lowercase();
                (lower.contains('<') && lower.contains('>'))
                    || lower.contains("<html")
                    || lower.contains("<body")
                    || lower.contains("<h1")
                    || lower.contains("<div")
                    || lower.contains("<script")
                    || lower.contains("<span")
                    || lower.contains("<p")
                    || lower.contains("<a")
            }
            Expr::FString { parts, .. } => parts.iter().any(|p| match p {
                FStringPart::Literal(t) => {
                    let lower = t.to_lowercase();
                    (lower.contains('<') && lower.contains('>'))
                        || lower.contains("<html")
                        || lower.contains("<body")
                        || lower.contains("<h1")
                        || lower.contains("<div")
                        || lower.contains("<script")
                        || lower.contains("<span")
                        || lower.contains("<p")
                        || lower.contains("<a")
                }
                _ => false,
            }),
            Expr::BinOp {
                left, right, op, ..
            } if op == "+" => contains_html_markers(left) || contains_html_markers(right),
            _ => false,
        }
    }
    match expr {
        Expr::FString { .. } => contains_html_markers(expr),
        Expr::BinOp { op, .. } if op == "+" => contains_html_markers(expr),
        _ => false,
    }
}

pub(super) fn is_write_mode_open(args: &[Expr]) -> bool {
    if args.len() < 2 {
        return false;
    }
    match &args[1] {
        Expr::Literal { text: Some(t), .. } => {
            let t = t.trim_matches('\'').trim_matches('"');
            t.contains('w') || t.contains('a') || t.contains('+') || t.contains('x')
        }
        _ => true,
    }
}

/// True for the `open` call family: `open`, `builtins.open`, `io.open`, `os.open`,
/// `aiofiles.open`.
pub(super) fn is_open_family_call(name: &str) -> bool {
    matches!(
        name,
        "open" | "builtins.open" | "io.open" | "os.open" | "aiofiles.open"
    )
}

/// True when `expr` mentions an `os.open` write-intent flag (`O_WRONLY`, `O_RDWR`, `O_CREAT`,
/// `O_APPEND`, `O_TRUNC`, `O_EXCL`), e.g. `os.O_WRONLY | os.O_CREAT`.
fn expr_has_os_write_flag(expr: &Expr) -> bool {
    const FLAGS: [&str; 6] = [
        "O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC", "O_EXCL",
    ];
    let is_flag = |n: &str| {
        FLAGS
            .iter()
            .any(|f| n == *f || n.ends_with(&format!(".{f}")))
    };
    match expr {
        Expr::Name { name, .. } => is_flag(name),
        Expr::BinOp { left, right, .. } => {
            expr_has_os_write_flag(left) || expr_has_os_write_flag(right)
        }
        _ => false,
    }
}

/// Write-mode detection aware of `os.open` integer flags: for `os.open`, the second argument is
/// write-mode only if it carries a write flag; other open-family calls use the text-mode check.
pub(super) fn is_write_mode_open_call(name: &str, args: &[Expr]) -> bool {
    if name == "os.open" {
        return args.get(1).is_some_and(expr_has_os_write_flag);
    }
    is_write_mode_open(args)
}

pub(super) fn is_cwe_434_upload_open(
    args: &[Expr],
    open_name: &str,
    func_name: &str,
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> bool {
    if !is_write_mode_open_call(open_name, args) {
        return false;
    }
    let Some(arg0) = args.first() else {
        return false;
    };
    // The written file's type is decided by its final path component. When that component
    // is untainted (validated or generated), a tainted directory prefix does not make this an
    // unrestricted-type upload.
    let final_component = match arg0 {
        Expr::BinOp { right, op, .. } if op == "+" => Some(&**right),
        Expr::Call {
            target,
            args: parts,
            ..
        } if call_dotted_name(target) == Some("os.path.join") => parts.last(),
        _ => None,
    };
    if let Some(last) = final_component
        && eval_taint(last, tainted, ctx).is_none()
    {
        return false;
    }
    let lower_func = func_name.to_lowercase();
    lower_func.contains("upload")
        || lower_func.contains("store")
        || lower_func.contains("disk")
        || tainted
            .keys()
            .any(|k| k.contains("filename") || k.contains("upload"))
}

pub(super) fn sink_is_return_value(rules: &RuleSet, cwe_id: &str) -> bool {
    rules.sinks().any(|r| {
        r.cwe_id == cwe_id && matches!(r.pattern, Pattern::ReturnValue { return_value: true })
    })
}

pub(super) fn sink_is_list_repetition(rules: &RuleSet, cwe_id: &str) -> bool {
    rules.sinks().any(|r| {
        r.cwe_id == cwe_id
            && matches!(
                r.pattern,
                Pattern::ListRepetition {
                    list_repetition: true
                }
            )
    })
}

/// Recursively checks `expr` (and its sub-expressions) against every sink rule for the active
/// CWE, emitting a finding for each match whose relevant argument/operand is tainted.
pub(super) fn check_sinks_in_expr(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) {
    match expr {
        Expr::Call {
            target,
            args,
            keyword_args,
            line: call_line,
        } => {
            // Callee sink-path composition runs for return-value CWEs too (interprocedural
            // CWE-079); the duplicate that `return helper(x)` would otherwise produce is
            // suppressed in `emit_finding`.
            if let (Some(fi), Some(sums)) = (ctx.world.function_index, ctx.world.summaries)
                && let Some((callee_file, name, callee, effective_args)) = resolve_call(
                    target,
                    args,
                    ctx.file,
                    fi,
                    ctx.world.naming,
                    ctx.world.contracts,
                    Some(&ctx.world.rules.custom_dispatch_methods),
                    Some(&ctx.world.rules.custom_queue_methods),
                )
            {
                let call_site = CallSite {
                    caller_function: ctx.func_name.to_string(),
                    callee_function: name,
                    line: *call_line,
                };
                let cwe_id = ctx.cwe_id.to_string();
                if let Some(summary) =
                    sums.get(&(callee_file, call_site.callee_function.clone(), cwe_id))
                {
                    let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                    for (arg_expr, param_name) in effective_args
                        .iter()
                        .zip(callee.parameters.iter().skip(param_offset))
                    {
                        let Some(tv) = eval_taint(arg_expr, tainted, ctx) else {
                            continue;
                        };
                        let Some(sink_paths) = summary.param_sink_paths.get(param_name) else {
                            continue;
                        };
                        for template in sink_paths.clone() {
                            let mut code_flow = ctx.dfg.path_to(tv.node);
                            code_flow.push(CodeFlowStep {
                                line: call_site.line,
                                message: format!(
                                    "propagator: call to '{}'",
                                    call_site.callee_function
                                ),
                                function: call_site.caller_function.clone(),
                                file: ctx.file.to_path_buf(),
                            });
                            let message = template
                                .last()
                                .map(|s| {
                                    s.message
                                        .strip_prefix("sink: ")
                                        .unwrap_or(&s.message)
                                        .to_string()
                                })
                                .unwrap_or_default();
                            code_flow.extend(template);
                            record_hit_and_finding(ctx, tv.params.clone(), code_flow, message);
                        }
                    }
                }
            }

            let call_name = match target {
                CallTarget::Name(name) | CallTarget::Dotted(name) => Some(name.as_str()),
                CallTarget::MethodOnExpr { attr, .. } => Some(attr.as_str()),
            };
            if let Some(name) = call_name {
                let matched_sink = ctx
                    .world
                    .rules
                    .sinks()
                    .find(|r| {
                        r.cwe_id == ctx.cwe_id
                            && (pattern_matches_call(&r.pattern, name, keyword_args)
                                || match target {
                                    CallTarget::MethodOnExpr { object, attr } => {
                                        if let Expr::Name { name: obj_name, .. } = object.as_ref() {
                                            let full = format!("{obj_name}.{attr}");
                                            pattern_matches_call(&r.pattern, &full, keyword_args)
                                        } else {
                                            false
                                        }
                                    }
                                    _ => false,
                                })
                    })
                    .cloned();
                let tainted_arg = if sink_taints_first_argument_only(ctx.cwe_id, name) {
                    args.first().and_then(|a| eval_taint(a, tainted, ctx))
                } else {
                    args.iter().find_map(|a| eval_taint(a, tainted, ctx))
                };
                let is_archive_extraction = matches!(name, "extractall" | "extract")
                    || name.ends_with(".extractall")
                    || name.ends_with(".extract");
                let has_safe_filter = is_archive_extraction
                    && keyword_args
                        .iter()
                        .any(|(k, v)| k == "filter" && (v.contains("data") || v.contains("tar")));
                if let Some(sink) = matched_sink
                    && let Some(tv) = tainted_arg
                    && (ctx.cwe_id != "CWE-434"
                        || !is_open_family_call(name)
                        || is_cwe_434_upload_open(args, name, ctx.func_name, tainted, ctx))
                    && (ctx.cwe_id != "CWE-022"
                        || !is_open_family_call(name)
                        || !is_write_mode_open_call(name, args))
                    && (ctx.cwe_id != "CWE-022" || !has_safe_filter)
                {
                    emit_finding(ctx, tv, *call_line, sink.description.clone());
                }
            }
            if let CallTarget::MethodOnExpr { object, .. } = target {
                check_sinks_in_expr(object, tainted, ctx);
            }
            for a in args {
                check_sinks_in_expr(a, tainted, ctx);
            }
        }
        Expr::BinOp {
            left,
            right,
            op,
            line: bl,
        } => {
            if op == "*"
                && sink_is_list_repetition(ctx.world.rules, ctx.cwe_id)
                && let Some(tv) = list_repetition_operand(left, right, tainted, ctx)
            {
                let desc = ctx
                    .world
                    .rules
                    .sinks()
                    .find(|r| {
                        r.cwe_id == ctx.cwe_id
                            && matches!(
                                r.pattern,
                                Pattern::ListRepetition {
                                    list_repetition: true
                                }
                            )
                    })
                    .map(|r| r.description.clone())
                    .unwrap_or_default();
                emit_finding(ctx, tv, *bl, desc);
            }
            check_sinks_in_expr(left, tainted, ctx);
            check_sinks_in_expr(right, tainted, ctx);
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    check_sinks_in_expr(e, tainted, ctx);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                check_sinks_in_expr(e, tainted, ctx);
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                check_sinks_in_expr(k, tainted, ctx);
                check_sinks_in_expr(v, tainted, ctx);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            check_sinks_in_expr(value, tainted, ctx);
            check_sinks_in_expr(subscript, tainted, ctx);
        }
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// CWE-020's sink shape: `[<literal>] * <count>` — matches only when one operand is a
/// collection literal (the thing being repeated) and returns the *other* operand's taint.
pub(super) fn list_repetition_operand(
    left: &Expr,
    right: &Expr,
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    match (left, right) {
        (Expr::Collection { .. }, other) => eval_taint(other, tainted, ctx),
        (other, Expr::Collection { .. }) => eval_taint(other, tainted, ctx),
        _ => None,
    }
}

pub(super) fn emit_finding(ctx: &mut Ctx, pred: TaintValue, line: usize, sink_description: String) {
    // `return helper(tainted)`: the call-sink composition in `check_sinks_in_expr` already
    // recorded this flow with a "propagator: call to" step on this line, so the return-value
    // sink must not count it a second time.
    if sink_description == "function return value"
        && ctx.findings.iter().any(|f| {
            f.cwe_id == ctx.cwe_id
                && f.function == ctx.func_name
                && f.file == ctx.file
                && f.code_flow.iter().any(|st| {
                    st.line == line
                        && st.function == ctx.func_name
                        && st.message.starts_with("propagator: call to")
                })
        })
    {
        return;
    }
    let sink_node = ctx.dfg.record(
        Some(pred.node),
        line,
        ctx.func_name.to_string(),
        ctx.file.to_path_buf(),
        format!("sink: {sink_description}"),
    );
    let code_flow = ctx.dfg.path_to(sink_node);
    record_hit_and_finding(ctx, pred.params, code_flow, sink_description);
}

/// Pushes both the real `Finding` (Phase 1's original output, unaffected in shape) and the
/// per-parameter `SinkHit` record `engine::summary` needs to build a `FunctionSummary`
/// (research.md #4).
pub(super) fn record_hit_and_finding(
    ctx: &mut Ctx,
    params: BTreeSet<String>,
    code_flow: Vec<CodeFlowStep>,
    message: String,
) {
    if !ctx.func_name.starts_with('_') {
        ctx.findings.push(Finding {
            cwe_id: ctx.cwe_id.to_string(),
            message: message.clone(),
            file: ctx.file.to_path_buf(),
            function: ctx.func_name.to_string(),
            code_flow: code_flow.clone(),
            level: "error",
        });
    }
    ctx.hits.push(SinkHit {
        params,
        path: code_flow,
    });
}
