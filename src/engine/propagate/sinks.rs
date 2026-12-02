//! Sink expression checking, call target resolution, CWE-specific sink guards, and finding/hit
//! emission (`MOD-01`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, Stmt};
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
        CallTarget::MethodOnExpr { .. } | CallTarget::Lambda(..) => None,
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

fn cwe_434_sink_ok(name: &str, args: &[Expr], tainted: &Tainted, ctx: &mut Ctx) -> bool {
    if ctx.cwe_id != "CWE-434" {
        return true;
    }
    if name == "open" {
        return is_cwe_434_upload_open(args, ctx.func_name, tainted, ctx);
    }
    if !is_upload_write(name) {
        return true;
    }
    let Some(path) = args.first() else {
        return false;
    };
    let resolved = resolve_assigned_expr(path, ctx);
    let Some(last) = upload_final_component(&resolved) else {
        return false;
    };
    eval_taint(last, tainted, ctx).is_some()
}

fn is_upload_write(name: &str) -> bool {
    matches!(
        name,
        "os.WriteFile"
            | "os.Create"
            | "ioutil.WriteFile"
            | "fs.writeFile"
            | "fs.writeFileSync"
            | "fs.promises.writeFile"
    ) || name.ends_with(".writeFile")
        || name.ends_with(".writeFileSync")
        || name.ends_with(".WriteFile")
}

fn upload_final_component(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::BinOp { right, op, .. } if op == "+" => Some(right),
        Expr::Call { target, args, .. } if is_path_join(target) => args.last(),
        _ => None,
    }
}

fn is_path_join(target: &CallTarget) -> bool {
    matches!(
        call_dotted_name(target),
        Some("path.join" | "os.path.join" | "filepath.Join" | "path.Join")
    )
}

fn resolve_assigned_expr(expr: &Expr, ctx: &Ctx) -> Expr {
    let Expr::Name { name, .. } = expr else {
        return expr.clone();
    };
    let Some(index) = ctx.world.function_index else {
        return expr.clone();
    };
    let key = (ctx.file.to_path_buf(), ctx.func_name.to_string());
    let Some(func) = index.get(&key) else {
        return expr.clone();
    };
    func.body
        .iter()
        .rev()
        .find_map(|stmt| match stmt {
            Stmt::Assign { target, value, .. } if target == name => Some(value.clone()),
            _ => None,
        })
        .unwrap_or_else(|| expr.clone())
}

/// `make` is a CWE-020 sink only when the length is a function parameter.
/// A length computed in the function (for example `itemCount * itemSize`) is a
/// different bug and must not be reported as CWE-020.
fn cwe_020_make_ok(name: &str, args: &[Expr], ctx: &Ctx) -> bool {
    if ctx.cwe_id != "CWE-020" || name != "make" {
        return true;
    }
    let Some(index) = ctx.world.function_index else {
        return false;
    };
    let key = (ctx.file.to_path_buf(), ctx.func_name.to_string());
    let Some(func) = index.get(&key) else {
        return false;
    };
    args.iter().any(|arg| match arg {
        Expr::Name { name, .. } => func.parameters.iter().any(|p| p == name),
        _ => false,
    })
}

/// `Parse` matches both `text/template` and `url.Parse`. Only
/// `template.New(...).Parse(tainted)` is CWE-094.
fn cwe_094_template_parse_ok(cwe_id: &str, target: &CallTarget, name: &str) -> bool {
    if cwe_id != "CWE-094" || (name != "Parse" && !name.ends_with(".Parse")) {
        return true;
    }
    match target {
        CallTarget::MethodOnExpr { object, attr } if attr == "Parse" => match object.as_ref() {
            Expr::Call { target: inner, .. } => call_dotted_name(inner) == Some("template.New"),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn is_cwe_434_upload_open(
    args: &[Expr],
    func_name: &str,
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> bool {
    if !is_write_mode_open(args) {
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
            if !sink_is_return_value(ctx.world.rules, ctx.cwe_id)
                && let (Some(fi), Some(sums)) = (ctx.world.function_index, ctx.world.summaries)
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
                // A direct call to a func-literal/IIFE has no name a sink rule could match.
                CallTarget::Lambda(..) => None,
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
                    && cwe_434_sink_ok(name, args, tainted, ctx)
                    && cwe_020_make_ok(name, args, ctx)
                    && cwe_094_template_parse_ok(ctx.cwe_id, target, name)
                    && (ctx.cwe_id != "CWE-022" || name != "open" || !is_write_mode_open(args))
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
        // A closure's own body isn't executed just because the closure expression is reached —
        // `local_closures`-resolved *calls* (handled in `eval_taint`) are what actually walk a
        // closure's body and run its own `check_sinks_in_expr` on its statements.
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } | Expr::Lambda { .. } => {}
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
