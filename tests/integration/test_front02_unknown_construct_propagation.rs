//! Phase 6 (`06-frontend-taint-fidelity`), FRONT-02: an unrecognized Tree-sitter construct must
//! never silently drop taint. Before this phase, `ir::Expr::Other` and `ir::Stmt::Other` carried
//! no payload at all — any expression or statement kind the frontend didn't specifically model
//! vanished from the IR taking whatever taint passed through it with it. Now `Expr::Other` keeps
//! its unrecognized node's own child expressions (`children`) and `Stmt::Other` keeps its own
//! nested statement block (`nested`), and `engine::propagate` unions/recurses into both — see
//! `engine::propagate::expr::eval_taint`'s `Expr::Other` arm and
//! `engine::propagate::stmt::walk_block`'s `Stmt::Other` arm.
//!
//! Each test below picks a real, still-genuinely-unmodeled construct for that language (verified
//! against each frontend's own match arms, not a construct this phase added explicit handling
//! for) to prove the *generic* fallback mechanism itself works, not a specific lowering.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

#[test]
fn python_unary_not_operator_still_propagates_taint_to_sink() {
    // `not_operator` (Python's `not <expr>`) has no dedicated arm in `ir::parser::parse_expr`;
    // it falls to the generic `Expr::Other` fallback, which must still union its one child's
    // (the negated `host`) taint rather than drop it.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import subprocess

def handler(host):
    cmd = not host
    subprocess.check_output(cmd, shell=True)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "taint through a `not <tainted>` expression (Expr::Other's children) should still \
         reach the sink, got {:?}",
        outcome.sarif
    );
}

#[test]
fn python_labeled_nested_def_body_still_reaches_sink_through_stmt_other() {
    // `decorated_definition` (a decorator on a nested `def`) has no dedicated arm in
    // `ir::parser::parse_stmt`; it falls to the generic `Stmt::Other` fallback. Its own
    // `function_definition` -> `block` sits two levels below the unrecognized node, not as a
    // direct child, so this also exercises `other_stmt_with_nested`'s recursive descent, not
    // just a one-level unwrap.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import subprocess
import functools

def handler(host):
    @functools.wraps(handler)
    def inner():
        subprocess.check_output(host, shell=True)
    inner()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "a sink inside a decorated nested def's body (reached only through Stmt::Other's \
         recursive nested-block search) should still be found, got {:?}",
        outcome.sarif
    );
}

#[test]
fn javascript_unary_expression_still_propagates_taint_to_sink() {
    // `unary_expression` (JS's `!host`, `-host`, `typeof host`, ...) has no dedicated arm in
    // `ir::javascript::parse_js_expr`; it falls to the generic `Expr::Other` fallback, which
    // must still union its one child's (the negated `host`) taint rather than drop it.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const cmd = !host;
  exec(cmd, () => {});
  res.end();
});
"#;
    fs::write(&file_path, js_code).expect("write javascript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "taint through a `!<tainted>` expression (Expr::Other's children) should still reach \
         the sink, got {:?}",
        outcome.sarif
    );
}

#[test]
fn javascript_labeled_statement_body_still_reaches_sink_through_stmt_other() {
    // `labeled_statement` (a `label: <statement>` wrapping, e.g., a `for` loop a `break label;`
    // can target) has no dedicated arm in `ir::javascript::parse_js_stmt`; it falls to the
    // generic `Stmt::Other` fallback. Its own `for_statement` -> `statement_block` sits two
    // levels below the unrecognized node, not as a direct child, so this also exercises
    // `collect_js_nested_blocks`'s recursive descent, not just a one-level unwrap.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  outer: for (let i = 0; i < 1; i++) {
    exec(host, () => {});
  }
  res.end();
});
"#;
    fs::write(&file_path, js_code).expect("write javascript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "a sink inside a labeled for-loop's body (reached only through Stmt::Other's recursive \
         nested-block search) should still be found, got {:?}",
        outcome.sarif
    );
}

#[test]
fn go_parenthesized_expression_still_propagates_taint_to_sink() {
    // `parenthesized_expression` (Go's `(host)`) has no dedicated arm in
    // `ir::golang::parse_go_expr`; it falls to the generic `Expr::Other` fallback, which must
    // still union its one child's (the parenthesized `host`) taint rather than drop it.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.go");
    let go_code = r#"
package probes

import (
	"net/http"
	"os/exec"
)

func handle(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := (host)
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "taint through a `(<tainted>)` parenthesized expression (Expr::Other's children) \
         should still reach the sink, got {:?}",
        outcome.sarif
    );
}

#[test]
fn go_labeled_statement_body_still_reaches_sink_through_stmt_other() {
    // `labeled_statement` (Go's `label: <statement>` wrapping, e.g., a `for` loop a `goto`/
    // `break label` can target) has no dedicated arm in `ir::golang::parse_go_stmt`; it falls to
    // the generic `Stmt::Other` fallback. Its own `for_statement` -> `block` sits two levels
    // below the unrecognized node, not as a direct child, so this also exercises
    // `collect_go_nested_blocks`'s recursive descent, not just a one-level unwrap.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.go");
    let go_code = r#"
package probes

import (
	"net/http"
	"os/exec"
)

func handle(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
loop:
	for i := 0; i < 1; i++ {
		exec.Command("sh", "-c", host).Run()
		break loop
	}
	w.WriteHeader(http.StatusOK)
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "a sink inside a labeled for-loop's body (reached only through Stmt::Other's recursive \
         nested-block search) should still be found, got {:?}",
        outcome.sarif
    );
}
