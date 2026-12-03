//! Phase 9: Framework-Aware Source/Sink Model (`MODEL-01..05`).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, repo_root, run_scan_all_params, run_scan_framework};
use std::fs;
use tempfile::tempdir;

fn finding_functions(sarif: &serde_json::Value, cwe_id: &str) -> Vec<String> {
    sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .filter(|r| r["ruleId"] == cwe_id)
        .map(|r| {
            if let Some(name) = r["locations"][0]["logicalLocations"][0]["name"].as_str()
                && !name.is_empty()
            {
                return name.to_string();
            }
            let msg = r["message"]["text"].as_str().unwrap_or_default();
            if let Some(start) = msg.rfind("(in function '") {
                let rest = &msg[start + "(in function '".len()..];
                if let Some(end) = rest.find('\'') {
                    return rest[..end].to_string();
                }
            }
            String::new()
        })
        .collect()
}

fn scan_code(filename: &str, code: &str) -> serde_json::Value {
    let dir = tempdir().expect("create tempdir");
    let path = dir.path().join(filename);
    fs::write(&path, code).expect("write fixture");
    run_scan_framework(&[&path]).sarif
}

fn scan_code_all_params(filename: &str, code: &str) -> serde_json::Value {
    let dir = tempdir().expect("create tempdir");
    let path = dir.path().join(filename);
    fs::write(&path, code).expect("write fixture");
    run_scan_all_params(&[&path]).sarif
}

// ---------------------------------------------------------------------------
// MODEL-01: Remove corpus-fitted CWE-079 rules (`parameter: any`, bare `write`)
// ---------------------------------------------------------------------------

#[test]
fn model01_cwe079_yaml_has_no_any_parameter_or_bare_write_sink() {
    let yaml = fs::read_to_string(repo_root().join("rules/python/cwe-079.yaml"))
        .expect("read rules/python/cwe-079.yaml");
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        assert_ne!(
            trimmed, "parameter: any",
            "rules/python/cwe-079.yaml must not contain `parameter: any`"
        );
        assert_ne!(
            trimmed, "call: write",
            "rules/python/cwe-079.yaml must not contain bare `call: write`"
        );
    }
}

#[test]
fn model01_plain_file_write_and_bare_helper_not_flagged_cwe079() {
    let file_write_code = r#"
from flask import request

@app.route("/save")
def save_note():
    content = request.args.get("content", "")
    f = open("note.txt", "w")
    f.write(content)

@app.route("/save_with")
def save_note_with():
    content = request.args.get("content", "")
    with open("note2.txt", "w") as f:
        f.write(content)
"#;
    let sarif = scan_code("file_write.py", file_write_code);
    assert!(
        !contains_rule(&sarif, "CWE-079"),
        "plain file f.write(content) must not be flagged CWE-079, got {sarif:?}"
    );

    let bare_helper_code = r#"
def format_card(username):
    return f"<div>{username}</div>"
"#;
    let helper_sarif = scan_code("helper.py", bare_helper_code);
    assert!(
        !contains_rule(&helper_sarif, "CWE-079"),
        "bare helper returning HTML must not be flagged CWE-079 in default framework mode, got {helper_sarif:?}"
    );
}

#[test]
fn model01_unescaped_web_response_rendering_is_flagged_cwe079() {
    let flask_xss = r#"
from flask import Flask, request

app = Flask(__name__)

@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return f"<h1>Hello {name}</h1>"
"#;
    let sarif = scan_code("flask_xss.py", flask_xss);
    assert!(
        contains_rule(&sarif, "CWE-079"),
        "Flask route returning unescaped HTML must flag CWE-079, got {sarif:?}"
    );

    let django_resp_write = r#"
from django.http import HttpResponse

def render_msg(request):
    msg = request.GET.get("msg", "")
    resp = HttpResponse()
    resp.write(msg)
    return resp
"#;
    let resp_sarif = scan_code("django_write.py", django_resp_write);
    assert!(
        contains_rule(&resp_sarif, "CWE-079"),
        "HttpResponse.write with tainted request.GET must flag CWE-079, got {resp_sarif:?}"
    );
}

// ---------------------------------------------------------------------------
// MODEL-02: Modeled framework sources vs bare parameters
// ---------------------------------------------------------------------------

#[test]
fn model02_framework_sources_detected_in_default_mode() {
    let cases = [
        (
            "flask_app.py",
            "CWE-078",
            r#"
import os
from flask import request

@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)
"#,
        ),
        (
            "django_views.py",
            "CWE-089",
            r#"
import sqlite3

def user_lookup(request):
    name = request.GET.get("name", "")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
"#,
        ),
        (
            "fastapi_app.py",
            "CWE-078",
            r#"
import os
from fastapi import FastAPI

app = FastAPI()

@app.get("/exec")
def run_cmd(host: str):
    os.system("ping " + host)
"#,
        ),
        (
            "express_app.js",
            "CWE-078",
            r#"
const { exec } = require("child_process");

app.get("/ping", (req, res) => {
    const host = req.query.host;
    exec("ping " + host);
});
"#,
        ),
        (
            "koa_app.js",
            "CWE-078",
            r#"
const { exec } = require("child_process");

router.get("/ping", async (ctx) => {
    const host = ctx.query.host;
    exec("ping " + host);
});
"#,
        ),
        (
            "nethttp_app.go",
            "CWE-078",
            r#"
package main

import (
    "net/http"
    "os/exec"
)

func PingHandler(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    exec.Command("ping", host).Run()
}
"#,
        ),
        (
            "gin_app.go",
            "CWE-078",
            r#"
package main

import (
    "os/exec"
    "github.com/gin-gonic/gin"
)

func GinPing(c *gin.Context) {
    host := c.Query("host")
    exec.Command("ping", host).Run()
}
"#,
        ),
    ];

    for (filename, expected_cwe, code) in cases {
        let sarif = scan_code(filename, code);
        assert!(
            contains_rule(&sarif, expected_cwe),
            "framework fixture {filename} must detect {expected_cwe} in default mode, got {sarif:?}"
        );
    }
}

#[test]
fn model02_bare_parameters_not_flagged_by_default_but_opt_in_works() {
    let bare_cases = [
        (
            "bare.py",
            "CWE-078",
            "import os\ndef run(cmd):\n    os.system(cmd)\n",
        ),
        (
            "bare.js",
            "CWE-078",
            "const { exec } = require('child_process');\nfunction run(cmd) { exec(cmd); }\n",
        ),
        (
            "bare.ts",
            "CWE-078",
            "import { exec } from 'child_process';\nexport function run(cmd: string) { exec(cmd); }\n",
        ),
        (
            "bare.go",
            "CWE-078",
            "package main\nimport \"os/exec\"\nfunc Run(cmd string) { exec.Command(cmd).Run() }\n",
        ),
    ];

    for (filename, cwe, code) in bare_cases {
        let default_sarif = scan_code(filename, code);
        assert!(
            !contains_rule(&default_sarif, cwe),
            "bare parameter in {filename} must NOT flag {cwe} in default framework mode, got {default_sarif:?}"
        );
        let opt_in_sarif = scan_code_all_params(filename, code);
        assert!(
            contains_rule(&opt_in_sarif, cwe),
            "bare parameter in {filename} MUST flag {cwe} under --source-mode all-params, got {opt_in_sarif:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// MODEL-03: Receiver-typed sinks and `self.<field>` no-inflow fix
// ---------------------------------------------------------------------------

#[test]
fn model03_receiver_typed_sinks_reject_non_matching_types() {
    let sql_vs_custom = r#"
import sqlite3
from flask import request

class CustomRunner:
    def execute(self, cmd):
        return cmd

@app.route("/safe")
def safe_custom():
    q = request.args.get("q", "")
    runner = CustomRunner()
    runner.execute(q)
"#;
    let safe_sarif = scan_code("custom_runner.py", sql_vs_custom);
    assert!(
        !contains_rule(&safe_sarif, "CWE-089"),
        "CustomRunner().execute must not be flagged CWE-089, got {safe_sarif:?}"
    );

    let sql_real = r#"
import sqlite3
from flask import request

@app.route("/users")
def real_sql():
    q = request.args.get("q", "")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("SELECT * FROM t WHERE x = '" + q + "'")
"#;
    let real_sarif = scan_code("real_sql.py", sql_real);
    assert!(
        contains_rule(&real_sarif, "CWE-089"),
        "sqlite3 cursor.execute must be flagged CWE-089, got {real_sarif:?}"
    );

    let js_regexp = r#"
app.get("/match", (req, res) => {
    const pat = req.query.pat;
    const re = new RegExp("^[a-z]+$");
    re.exec(pat);
    new RegExp("^[a-z]+$").exec(pat);
});
"#;
    let js_sarif = scan_code("regexp_exec.js", js_regexp);
    assert!(
        !contains_rule(&js_sarif, "CWE-078"),
        "RegExp.exec must not be flagged CWE-078, got {js_sarif:?}"
    );

    let go_custom_writer = r#"
package main

import "net/http"

type CustomWriter struct{}

func (c *CustomWriter) Write(p []byte) (int, error) {
    return len(p), nil
}

func SafeCustomWrite(w http.ResponseWriter, r *http.Request) {
    msg := r.URL.Query().Get("msg")
    buf := CustomWriter{}
    buf.Write([]byte(msg))
}
"#;
    let go_safe_sarif = scan_code("custom_writer.go", go_custom_writer);
    assert!(
        !contains_rule(&go_safe_sarif, "CWE-079"),
        "CustomWriter.Write must not be flagged CWE-079, got {go_safe_sarif:?}"
    );

    let go_http_writer = r#"
package main

import "net/http"

func UnsafeHttpWrite(w http.ResponseWriter, r *http.Request) {
    msg := r.URL.Query().Get("msg")
    w.Write([]byte(msg))
}
"#;
    let go_unsafe_sarif = scan_code("http_writer.go", go_http_writer);
    assert!(
        contains_rule(&go_unsafe_sarif, "CWE-079"),
        "http.ResponseWriter.Write must be flagged CWE-079, got {go_unsafe_sarif:?}"
    );
}

#[test]
fn model03_self_field_with_no_inflow_is_not_a_source() {
    let py_no_inflow = r#"
import os

class Runner:
    def run(self):
        os.system(self.raw_cmd)
"#;
    for sarif in [
        scan_code("no_inflow.py", py_no_inflow),
        scan_code_all_params("no_inflow.py", py_no_inflow),
    ] {
        assert!(
            !contains_rule(&sarif, "CWE-078"),
            "self.<field> with no inflow must not be flagged, got {sarif:?}"
        );
    }

    let py_real_inflow = r#"
import os
from flask import request

class Runner:
    def __init__(self, cmd):
        self.raw_cmd = cmd

    def run(self):
        os.system(self.raw_cmd)

@app.route("/run")
def route_run():
    cmd = request.args.get("cmd", "")
    r = Runner(cmd)
    r.run()
"#;
    let inflow_sarif = scan_code("real_inflow.py", py_real_inflow);
    assert!(
        contains_rule(&inflow_sarif, "CWE-078"),
        "real constructor-to-field-to-method flow must still flag CWE-078, got {inflow_sarif:?}"
    );
    assert_eq!(
        finding_functions(&inflow_sarif, "CWE-078"),
        vec!["route_run".to_string()],
        "finding must be reported at caller route_run, not Runner.run"
    );
}

// ---------------------------------------------------------------------------
// MODEL-04: Explicit visibility rule
// ---------------------------------------------------------------------------

#[test]
fn model04_explicit_visibility_suppresses_private_helpers_but_composes() {
    let py_code = r#"
import os
from flask import request

def _exec_helper(cmd):
    os.system(cmd)

class Worker:
    def _run_priv(self, cmd):
        os.system(cmd)

@app.route("/trigger")
def trigger():
    c = request.args.get("c", "")
    _exec_helper(c)
"#;
    let py_sarif = scan_code("vis.py", py_code);
    assert_eq!(
        finding_functions(&py_sarif, "CWE-078"),
        vec!["trigger".to_string()]
    );
    let py_all = scan_code_all_params("vis.py", py_code);
    let py_all_fns = finding_functions(&py_all, "CWE-078");
    assert!(
        !py_all_fns.iter().any(|f| f == "_exec_helper" || f == "Worker._run_priv"),
        "Python private helpers must not emit standalone findings, got {py_all_fns:?}"
    );

    let ts_code = r#"
import { exec } from "child_process";

function _tsHelper(cmd: string) {
    exec(cmd);
}

class Executor {
    private runPrivate(cmd: string) {
        exec(cmd);
    }
    protected runProtected(cmd: string) {
        exec(cmd);
    }
    #runHash(cmd: string) {
        exec(cmd);
    }
}

export function runPublic(cmd: string) {
    const ex = new Executor();
    ex.runPrivate(cmd);
    _tsHelper(cmd);
}
"#;
    let ts_all = scan_code_all_params("vis.ts", ts_code);
    let ts_fns = finding_functions(&ts_all, "CWE-078");
    assert!(
        !ts_fns.is_empty() && ts_fns.iter().all(|f| f == "runPublic"),
        "only public TS entrypoint should emit finding while private helpers compose, got {ts_fns:?}"
    );

    let go_code = r#"
package main

import (
    "net/http"
    "os/exec"
)

func runInternal(cmd string) {
    exec.Command(cmd).Run()
}

func PublicHandler(w http.ResponseWriter, r *http.Request) {
    c := r.URL.Query().Get("c")
    runInternal(c)
}
"#;
    let go_sarif = scan_code("vis.go", go_code);
    assert_eq!(
        finding_functions(&go_sarif, "CWE-078"),
        vec!["PublicHandler".to_string()]
    );
    let go_all = scan_code_all_params("vis.go", go_code);
    let go_fns = finding_functions(&go_all, "CWE-078");
    assert!(
        !go_fns.iter().any(|f| f == "runInternal"),
        "Go unexported runInternal must not emit standalone finding, got {go_fns:?}"
    );
}

// ---------------------------------------------------------------------------
// MODEL-05: Broadened Go & JS sanitizers (1 fixture per sanitizer)
// ---------------------------------------------------------------------------

#[test]
fn model05_go_sanitizers_clear_taint() {
    let cases = [
        (
            "go_filepath_base.go",
            "CWE-022",
            "os.ReadFile(r.URL.Query().Get(\"f\"))",
            "os.ReadFile(filepath.Base(r.URL.Query().Get(\"f\")))",
        ),
        (
            "go_path_base.go",
            "CWE-022",
            "os.ReadFile(r.URL.Query().Get(\"f\"))",
            "os.ReadFile(path.Base(r.URL.Query().Get(\"f\")))",
        ),
        (
            "go_filepath_rel.go",
            "CWE-022",
            "os.ReadFile(r.URL.Query().Get(\"f\"))",
            "clean, _ := filepath.Rel(\"/safe\", r.URL.Query().Get(\"f\"))\nos.ReadFile(clean)",
        ),
        (
            "go_strconv_atoi.go",
            "CWE-078",
            "exec.Command(r.URL.Query().Get(\"n\")).Run()",
            "n, _ := strconv.Atoi(r.URL.Query().Get(\"n\"))\nexec.Command(fmt.Sprint(n)).Run()",
        ),
        (
            "go_strconv_parseint.go",
            "CWE-078",
            "exec.Command(r.URL.Query().Get(\"n\")).Run()",
            "n, _ := strconv.ParseInt(r.URL.Query().Get(\"n\"), 10, 64)\nexec.Command(fmt.Sprint(n)).Run()",
        ),
        (
            "go_strconv_parseuint.go",
            "CWE-078",
            "exec.Command(r.URL.Query().Get(\"n\")).Run()",
            "n, _ := strconv.ParseUint(r.URL.Query().Get(\"n\"), 10, 64)\nexec.Command(fmt.Sprint(n)).Run()",
        ),
        (
            "go_strconv_parsefloat.go",
            "CWE-078",
            "exec.Command(r.URL.Query().Get(\"n\")).Run()",
            "n, _ := strconv.ParseFloat(r.URL.Query().Get(\"n\"), 64)\nexec.Command(fmt.Sprint(n)).Run()",
        ),
        (
            "go_strconv_parsebool.go",
            "CWE-078",
            "exec.Command(r.URL.Query().Get(\"n\")).Run()",
            "n, _ := strconv.ParseBool(r.URL.Query().Get(\"n\"))\nexec.Command(fmt.Sprint(n)).Run()",
        ),
        (
            "go_template_html_escape.go",
            "CWE-079",
            "w.Write([]byte(r.URL.Query().Get(\"q\")))",
            "w.Write([]byte(template.HTMLEscapeString(r.URL.Query().Get(\"q\"))))",
        ),
        (
            "go_template_js_escape.go",
            "CWE-079",
            "w.Write([]byte(r.URL.Query().Get(\"q\")))",
            "w.Write([]byte(template.JSEscapeString(r.URL.Query().Get(\"q\"))))",
        ),
        (
            "go_url_query_escape_xss.go",
            "CWE-079",
            "w.Write([]byte(r.URL.Query().Get(\"q\")))",
            "w.Write([]byte(url.QueryEscape(r.URL.Query().Get(\"q\"))))",
        ),
        (
            "go_bluemonday.go",
            "CWE-079",
            "w.Write([]byte(r.URL.Query().Get(\"q\")))",
            "w.Write([]byte(bluemonday.UGCPolicy().Sanitize(r.URL.Query().Get(\"q\"))))",
        ),
        (
            "go_sql_atoi.go",
            "CWE-089",
            "db.Query(\"SELECT * FROM t WHERE id = \" + r.URL.Query().Get(\"id\"))",
            "id, _ := strconv.Atoi(r.URL.Query().Get(\"id\"))\ndb.Query(\"SELECT * FROM t WHERE id = \" + fmt.Sprint(id))",
        ),
        (
            "go_sql_parseint.go",
            "CWE-089",
            "db.Query(\"SELECT * FROM t WHERE id = \" + r.URL.Query().Get(\"id\"))",
            "id, _ := strconv.ParseInt(r.URL.Query().Get(\"id\"), 10, 64)\ndb.Query(\"SELECT * FROM t WHERE id = \" + fmt.Sprint(id))",
        ),
        (
            "go_pq_quote_ident.go",
            "CWE-089",
            "db.Query(\"SELECT * FROM \" + r.URL.Query().Get(\"tbl\"))",
            "db.Query(\"SELECT * FROM \" + pq.QuoteIdentifier(r.URL.Query().Get(\"tbl\")))",
        ),
        (
            "go_pq_quote_lit.go",
            "CWE-089",
            "db.Query(\"SELECT * FROM t WHERE name = \" + r.URL.Query().Get(\"n\"))",
            "db.Query(\"SELECT * FROM t WHERE name = \" + pq.QuoteLiteral(r.URL.Query().Get(\"n\")))",
        ),
        (
            "go_url_path_escape.go",
            "CWE-918",
            "http.Get(\"https://example.com/\" + r.URL.Query().Get(\"p\"))",
            "http.Get(\"https://example.com/\" + url.PathEscape(r.URL.Query().Get(\"p\")))",
        ),
        (
            "go_url_query_escape_ssrf.go",
            "CWE-918",
            "http.Get(\"https://example.com/?q=\" + r.URL.Query().Get(\"q\"))",
            "http.Get(\"https://example.com/?q=\" + url.QueryEscape(r.URL.Query().Get(\"q\")))",
        ),
    ];

    for (name, cwe, vuln_body, safe_body) in cases {
        let vuln_src = format!(
            "package main\nimport \"net/http\"\nfunc Handle(w http.ResponseWriter, r *http.Request) {{\n{vuln_body}\n}}\n"
        );
        let safe_src = format!(
            "package main\nimport \"net/http\"\nfunc Handle(w http.ResponseWriter, r *http.Request) {{\n{safe_body}\n}}\n"
        );
        let vuln_sarif = scan_code(name, &vuln_src);
        assert!(
            contains_rule(&vuln_sarif, cwe),
            "unsanitized Go control {name} must flag {cwe}, got {vuln_sarif:?}"
        );
        let safe_sarif = scan_code(name, &safe_src);
        assert!(
            !contains_rule(&safe_sarif, cwe),
            "sanitized Go fixture {name} must NOT flag {cwe}, got {safe_sarif:?}"
        );
    }
}

#[test]
fn model05_js_sanitizers_clear_taint() {
    let cases = [
        (
            "js_path_posix_basename.js",
            "CWE-022",
            "fs.readFileSync('/data/' + req.query.f);",
            "fs.readFileSync('/data/' + path.posix.basename(req.query.f));",
        ),
        (
            "js_path_win32_basename.js",
            "CWE-022",
            "fs.readFileSync('/data/' + req.query.f);",
            "fs.readFileSync('/data/' + path.win32.basename(req.query.f));",
        ),
        (
            "js_sanitize_filename.js",
            "CWE-022",
            "fs.readFileSync('/data/' + req.query.f);",
            "fs.readFileSync('/data/' + sanitizeFilename(req.query.f));",
        ),
        (
            "js_shell_escape.js",
            "CWE-078",
            "exec('ls ' + req.query.d);",
            "exec('ls ' + shellEscape(req.query.d));",
        ),
        (
            "js_shell_quote.js",
            "CWE-078",
            "exec('ls ' + req.query.d);",
            "exec('ls ' + shellQuote.quote([req.query.d]));",
        ),
        (
            "js_number_cmd.js",
            "CWE-078",
            "exec('sleep ' + req.query.s);",
            "exec('sleep ' + Number(req.query.s));",
        ),
        (
            "js_parseint_cmd.js",
            "CWE-078",
            "exec('sleep ' + req.query.s);",
            "exec('sleep ' + parseInt(req.query.s, 10));",
        ),
        (
            "js_parsefloat_cmd.js",
            "CWE-078",
            "exec('sleep ' + req.query.s);",
            "exec('sleep ' + parseFloat(req.query.s));",
        ),
        (
            "js_xss.js",
            "CWE-079",
            "res.send('<div>' + req.query.q + '</div>');",
            "res.send('<div>' + xss(req.query.q) + '</div>');",
        ),
        (
            "js_sanitize_html.js",
            "CWE-079",
            "res.send('<div>' + req.query.q + '</div>');",
            "res.send('<div>' + sanitizeHtml(req.query.q) + '</div>');",
        ),
        (
            "js_he_encode.js",
            "CWE-079",
            "res.send('<div>' + req.query.q + '</div>');",
            "res.send('<div>' + he.encode(req.query.q) + '</div>');",
        ),
        (
            "js_encode_uri_xss.js",
            "CWE-079",
            "res.send('<a href=\"' + req.query.q + '\">');",
            "res.send('<a href=\"' + encodeURIComponent(req.query.q) + '\">');",
        ),
        (
            "js_lodash_escape.js",
            "CWE-079",
            "res.send('<div>' + req.query.q + '</div>');",
            "res.send('<div>' + lodash.escape(req.query.q) + '</div>');",
        ),
        (
            "js_sqlstring.js",
            "CWE-089",
            "db.query('SELECT * FROM t WHERE x = ' + req.query.x);",
            "db.query('SELECT * FROM t WHERE x = ' + sqlstring.escape(req.query.x));",
        ),
        (
            "js_mysql2.js",
            "CWE-089",
            "db.query('SELECT * FROM t WHERE x = ' + req.query.x);",
            "db.query('SELECT * FROM t WHERE x = ' + mysql2.escape(req.query.x));",
        ),
        (
            "js_pgformat.js",
            "CWE-089",
            "db.query('SELECT * FROM t WHERE x = ' + req.query.x);",
            "db.query('SELECT * FROM t WHERE x = ' + pgFormat.literal(req.query.x));",
        ),
        (
            "js_number_sql.js",
            "CWE-089",
            "db.query('SELECT * FROM t WHERE id = ' + req.query.id);",
            "db.query('SELECT * FROM t WHERE id = ' + Number(req.query.id));",
        ),
        (
            "js_parseint_sql.js",
            "CWE-089",
            "db.query('SELECT * FROM t WHERE id = ' + req.query.id);",
            "db.query('SELECT * FROM t WHERE id = ' + parseInt(req.query.id, 10));",
        ),
        (
            "js_json_parse.js",
            "CWE-502",
            "yaml.load(req.body.payload);",
            "JSON.parse(req.body.payload);",
        ),
        (
            "js_yaml_safeload.js",
            "CWE-502",
            "yaml.load(req.body.payload);",
            "yaml.safeLoad(req.body.payload);",
        ),
        (
            "js_encode_uri_ssrf.js",
            "CWE-918",
            "fetch('https://api.example.com/?q=' + req.query.q);",
            "fetch('https://api.example.com/?q=' + encodeURIComponent(req.query.q));",
        ),
    ];

    for (name, cwe, vuln_body, safe_body) in cases {
        let vuln_src = format!("app.post('/run', (req, res) => {{\n  {vuln_body}\n}});\n");
        let safe_src = format!("app.post('/run', (req, res) => {{\n  {safe_body}\n}});\n");
        let vuln_sarif = scan_code(name, &vuln_src);
        assert!(
            contains_rule(&vuln_sarif, cwe),
            "unsanitized JS control {name} must flag {cwe}, got {vuln_sarif:?}"
        );
        let safe_sarif = scan_code(name, &safe_src);
        assert!(
            !contains_rule(&safe_sarif, cwe),
            "sanitized JS fixture {name} must NOT flag {cwe}, got {safe_sarif:?}"
        );
    }
}
