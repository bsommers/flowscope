//! The generic intraprocedural taint-propagation engine (FR-001-FR-003, FR-007, FR-010).
//!
//! Design decisions grounded directly in `bsommers/synth`'s actual Python fixtures (verified
//! per research.md #2's own caveat, not assumed from the CWE definitions alone):
//!
//! - **Sources are function parameters, not named API calls** (BETTER_SCANNER.md #5.3's own
//!   framing: "given tainted parameter X..."). The corpus never calls `input()`/reads a
//!   request object; every vulnerable sample's taint originates at a bare parameter.
//! - **A `list`/`tuple` literal never propagates taint as a unit**, regardless of whether one
//!   of its elements is tainted (`ir::Expr::Collection`). This is exactly what distinguishes
//!   `subprocess.run(["ping", "-c", "1", host], shell=False)` (safe: a fixed argument list)
//!   from `subprocess.run(f"ping -c 1 {host}", shell=True)` (vulnerable: a shell-string built
//!   by concatenation) — BETTER_SCANNER.md #5.2's own worked example.
//! - **A guard clause (`if <cond>: raise`/`return`, no `else`) clears taint** from every name
//!   referenced in `<cond>`, for the code that follows. This is deliberately a *generic*
//!   engine mechanism, not a per-CWE "sanitizer" rule, because most of the corpus's negative
//!   samples (CWE-020, CWE-022, CWE-434, CWE-918) validate via an inline bounds/allowlist
//!   check-and-raise, not a call to a dedicated sanitizing function.
//! - Taint is cleared, not merely flagged, when a guard or reassignment removes it — so a
//!   *later*, unrelated re-taint of the same variable is tracked as a fresh, unsanitized taint
//!   instance (spec.md's re-taint edge case), not silently suppressed by the earlier guard.
//!
//! **Verified emergent behavior**: calls to a function not matching any sink/sanitizer rule
//! default to conservative taint-preserving propagation (tainted if any argument is tainted).
//! This was added so `os.path.realpath`/`os.path.join` chain taint correctly for CWE-022's
//! guard clause, but it has a valuable side effect: every `bsommers/synth` `vuln_variant_2`
//! sample (source and sink split across a caller and a same-file helper function) is *also*
//! caught, because the **caller**'s own analysis conservatively treats the helper's return as
//! tainted whenever its arguments are, and the sink is reached from there — all within that
//! one caller function's own body. This is not interprocedural tracking (each function is
//! still analyzed in isolation, per FR-011); it's simply the sound default a single-function
//! analyzer must apply to a call it can't see inside of. Verified empirically against every
//! in-scope CWE's `vuln_variant_2` fixture, not assumed.
//!
//! **Known, documented limitation**: because parameters are sources with no caller context,
//! this engine cannot distinguish "a parameter that happens to be attacker-controlled" from
//! "a parameter a caller always passes a trusted, configured value for" (e.g. an upload
//! directory root). `bsommers/synth`'s CWE-434 negative sample validates only the *filename*
//! parameter's extension and leaves the *directory* parameter completely unchecked; this
//! engine's sound, non-overfit model (constitution Principle IV forbids tuning detection logic
//! to make one corpus sample pass) still flags it. This is treated as expected, disclosed
//! behavior, not a bug — see the CWE-434 rule file and its integration test.

use std::collections::HashMap;
use std::path::Path;

use petgraph::graph::NodeIndex;

use crate::ir::dfg::Dfg;
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, Stmt};
use crate::rules::{Kind, Pattern, RuleSet, loader::IN_SCOPE_CWES};

use super::model::{CodeFlowStep, Finding};

pub fn analyze_function(file: &Path, func: &FunctionIr, rules: &RuleSet) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cwe_id in IN_SCOPE_CWES {
        findings.extend(analyze_for_cwe(file, func, cwe_id, rules));
    }
    findings
}

fn analyze_for_cwe(file: &Path, func: &FunctionIr, cwe_id: &str, rules: &RuleSet) -> Vec<Finding> {
    let mut dfg = Dfg::new();
    let mut tainted: HashMap<String, NodeIndex> = HashMap::new();
    // Sources are data-driven, not hardcoded: the loader (contracts/detection-rule-schema.md)
    // already guarantees every in-scope CWE has a `source` rule, and Phase 1's is always
    // `{parameter: any}` (research.md #2) — but this reads that rule rather than assuming it,
    // so a future, differently-scoped source pattern doesn't silently get ignored.
    if source_is_any_parameter(rules, cwe_id) {
        for param in &func.parameters {
            let node = dfg.record(
                None,
                func.start_line,
                format!("source: parameter '{param}'"),
            );
            tainted.insert(param.clone(), node);
        }
    }

    let mut findings = Vec::new();
    let mut ctx = Ctx {
        dfg: &mut dfg,
        rules,
        cwe_id,
        file,
        func_name: &func.name,
        findings: &mut findings,
    };
    walk_block(&func.body, &mut tainted, &mut ctx);
    findings
}

/// Threaded through the recursive walk so its many small helper functions don't need eight
/// positional parameters each.
struct Ctx<'a> {
    dfg: &'a mut Dfg,
    rules: &'a RuleSet,
    cwe_id: &'a str,
    file: &'a Path,
    func_name: &'a str,
    findings: &'a mut Vec<Finding>,
}

type Tainted = HashMap<String, NodeIndex>;

/// Walks one block, mutating `tainted` in place and appending any findings to `ctx.findings`.
/// Returns whether this block unconditionally exits (`raise`/`return` reached) — used by `If`
/// handling to decide how to fold branch-local taint state back into the continuation.
fn walk_block(stmts: &[Stmt], tainted: &mut Tainted, ctx: &mut Ctx) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                match eval_taint(value, tainted, ctx) {
                    Some(pred) => {
                        let node = ctx.dfg.record(
                            Some(pred),
                            *line,
                            format!("propagator: assigned to '{target}'"),
                        );
                        tainted.insert(target.clone(), node);
                    }
                    None => {
                        tainted.remove(target);
                    }
                }
            }
            Stmt::ExprStmt { expr, .. } => {
                check_sinks_in_expr(expr, tainted, ctx);
            }
            Stmt::Return {
                value: Some(expr),
                line,
            } => {
                check_sinks_in_expr(expr, tainted, ctx);
                if sink_is_return_value(ctx.rules, ctx.cwe_id)
                    && is_string_building_shape(expr)
                    && let Some(pred) = eval_taint(expr, tainted, ctx)
                {
                    emit_finding(ctx, pred, *line, "sink: function return value".to_string());
                }
                return true;
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } => return true,
            Stmt::With {
                context_expr,
                target,
                body,
                line,
            } => {
                check_sinks_in_expr(context_expr, tainted, ctx);
                if let Some(name) = target {
                    match eval_taint(context_expr, tainted, ctx) {
                        Some(pred) => {
                            let node = ctx.dfg.record(
                                Some(pred),
                                *line,
                                format!("propagator: bound to '{name}'"),
                            );
                            tainted.insert(name.clone(), node);
                        }
                        None => {
                            tainted.remove(name);
                        }
                    }
                }
                if walk_block(body, tainted, ctx) {
                    return true;
                }
            }
            Stmt::If {
                cond_identifiers,
                then_branch,
                else_branch,
                ..
            } => {
                if walk_if(cond_identifiers, then_branch, else_branch, tainted, ctx) {
                    return true;
                }
            }
            Stmt::Other { .. } => {}
        }
    }
    false
}

fn walk_if(
    cond_identifiers: &[String],
    then_branch: &[Stmt],
    else_branch: &[Stmt],
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) -> bool {
    let pre_if = tainted.clone();

    let mut then_state = pre_if.clone();
    let then_terminal = walk_block(then_branch, &mut then_state, ctx);

    let (after_if, after_terminal) = if else_branch.is_empty() {
        let mut guard_state = pre_if.clone();
        for name in cond_identifiers {
            guard_state.remove(name);
        }
        if then_terminal {
            (guard_state, false)
        } else {
            // No fixture needs a sound merge here (every corpus guard's `then` branch
            // unconditionally exits); this is a conservative, documented fallback for the
            // shape "if <cond>: <falls through>" with no `else`.
            (union_tainted(&guard_state, &then_state), false)
        }
    } else {
        let mut else_state = pre_if.clone();
        let else_terminal = walk_block(else_branch, &mut else_state, ctx);
        match (then_terminal, else_terminal) {
            (true, true) => (HashMap::new(), true),
            (true, false) => (else_state, false),
            (false, true) => (then_state, false),
            (false, false) => (union_tainted(&then_state, &else_state), false),
        }
    };

    *tainted = after_if;
    after_terminal
}

fn union_tainted(a: &Tainted, b: &Tainted) -> Tainted {
    let mut out = a.clone();
    for (k, v) in b {
        out.entry(k.clone()).or_insert(*v);
    }
    out
}

fn call_dotted_name(target: &CallTarget) -> Option<&str> {
    match target {
        CallTarget::Name(n) | CallTarget::Dotted(n) => Some(n.as_str()),
        CallTarget::MethodOnExpr { .. } => None,
    }
}

fn pattern_call_matches(pattern: &Pattern, name: &str) -> bool {
    matches!(pattern, Pattern::Call { call } if call == name)
}

/// Restricts the `return_value` sink (CWE-079) to expressions that structurally *build a
/// string* — an f-string, or `+` concatenation. Without this, "the return value is tainted"
/// would fire on any tainted return regardless of type (e.g. CWE-020's
/// `[0] * requested_size`, a list, not a string) — a false positive across an unrelated CWE
/// this engine doesn't track types precisely enough to otherwise avoid. Grounded directly in
/// the corpus's own two vulnerable shapes (an f-string and a `+`-concatenation — see
/// `rules/python/cwe-079.yaml`), not an arbitrary exclusion.
fn is_string_building_shape(expr: &Expr) -> bool {
    match expr {
        Expr::FString { .. } => true,
        Expr::BinOp { op, .. } => op == "+",
        _ => false,
    }
}

fn source_is_any_parameter(rules: &RuleSet, cwe_id: &str) -> bool {
    rules
        .for_kind(cwe_id, Kind::Source)
        .any(|r| matches!(&r.pattern, Pattern::Parameter { parameter } if parameter == "any"))
}

fn sink_is_return_value(rules: &RuleSet, cwe_id: &str) -> bool {
    rules.sinks().any(|r| {
        r.cwe_id == cwe_id && matches!(r.pattern, Pattern::ReturnValue { return_value: true })
    })
}

fn sink_is_list_repetition(rules: &RuleSet, cwe_id: &str) -> bool {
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

/// Whether `expr` is currently tainted, and if so, the DFG node representing the most
/// recent contributing taint step (used as the path's predecessor when a sink fires or a new
/// propagation step is recorded). Deliberately does **not** treat `Expr::Collection` as
/// tainted just because one of its elements is — see the module doc.
fn eval_taint(expr: &Expr, tainted: &Tainted, ctx: &Ctx) -> Option<NodeIndex> {
    match expr {
        Expr::Name { name, .. } => tainted.get(name).copied(),
        Expr::BinOp { left, right, .. } => {
            eval_taint(left, tainted, ctx).or_else(|| eval_taint(right, tainted, ctx))
        }
        Expr::FString { parts, .. } => parts.iter().find_map(|p| match p {
            FStringPart::Interpolation(e) => eval_taint(e, tainted, ctx),
            FStringPart::Literal(_) => None,
        }),
        Expr::Collection { .. } => None,
        Expr::Call { target, args, .. } => {
            if let Some(name) = call_dotted_name(target)
                && ctx
                    .rules
                    .sanitizers_for(ctx.cwe_id)
                    .any(|r| pattern_call_matches(&r.pattern, name))
            {
                return None;
            }
            args.iter().find_map(|a| eval_taint(a, tainted, ctx))
        }
        Expr::Literal { .. } | Expr::Other { .. } => None,
    }
}

/// Recursively checks `expr` (and its sub-expressions) against every sink rule for the active
/// CWE, emitting a finding for each match whose relevant argument/operand is tainted. Each
/// expression already carries its own line (`Expr::line`), so this needs no separate `line`
/// parameter threaded through the recursion.
fn check_sinks_in_expr(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) {
    match expr {
        Expr::Call {
            target,
            args,
            line: call_line,
        } => {
            match target {
                CallTarget::Name(name) | CallTarget::Dotted(name) => {
                    let matched_sink = ctx
                        .rules
                        .sinks()
                        .find(|r| r.cwe_id == ctx.cwe_id && pattern_call_matches(&r.pattern, name))
                        .cloned();
                    if let Some(sink) = matched_sink
                        && let Some(arg0) = args.first()
                        && let Some(pred) = eval_taint(arg0, tainted, ctx)
                    {
                        emit_finding(ctx, pred, *call_line, sink.description.clone());
                    }
                }
                CallTarget::MethodOnExpr { object, .. } => {
                    check_sinks_in_expr(object, tainted, ctx);
                }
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
                && sink_is_list_repetition(ctx.rules, ctx.cwe_id)
                && let Some(pred) = list_repetition_operand(left, right, tainted, ctx)
            {
                let desc = ctx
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
                emit_finding(ctx, pred, *bl, desc);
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
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// CWE-020's sink shape: `[<literal>] * <count>` — matches only when one operand is a
/// collection literal (the thing being repeated) and returns the *other* operand's taint.
fn list_repetition_operand(
    left: &Expr,
    right: &Expr,
    tainted: &Tainted,
    ctx: &Ctx,
) -> Option<NodeIndex> {
    match (left, right) {
        (Expr::Collection { .. }, other) => eval_taint(other, tainted, ctx),
        (other, Expr::Collection { .. }) => eval_taint(other, tainted, ctx),
        _ => None,
    }
}

fn emit_finding(ctx: &mut Ctx, pred: NodeIndex, line: usize, sink_description: String) {
    let sink_node = ctx
        .dfg
        .record(Some(pred), line, format!("sink: {sink_description}"));
    let code_flow = ctx
        .dfg
        .path_to(sink_node)
        .into_iter()
        .map(|n| CodeFlowStep {
            line: n.line,
            message: n.description.clone(),
        })
        .collect();
    ctx.findings.push(Finding {
        cwe_id: ctx.cwe_id.to_string(),
        message: sink_description,
        file: ctx.file.to_path_buf(),
        function: ctx.func_name.to_string(),
        code_flow,
        level: "error",
    });
}
