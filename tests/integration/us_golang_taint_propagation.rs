//! Integration tests for Go Taint Propagation across CWE-089, 078, 022, 079, 601 (Phase 11 / Spec 022).

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_golang_cwe_089_sql_injection_vulnerable_and_safe() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_go_sqli_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let go_code = r#"
package main

import (
    "database/sql"
    "fmt"
    "net/http"
)

func VulnerableSqlHandler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    id := r.URL.Query().Get("id")
    query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
    rows, _ := db.Query(query)
    _ = rows
}

func SafeSqlHandler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    id := r.URL.Query().Get("id")
    rows, _ := db.Query("SELECT * FROM users WHERE id = ?", id)
    _ = rows
}
"#;
    let go_file = temp_dir.join("sqli.go");
    fs::write(&go_file, go_code).expect("write sqli.go");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding in Go service, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_cwe_078_command_injection() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_go_cmdi_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let go_code = r#"
package main

import (
    "os/exec"
    "github.com/gin-gonic/gin"
)

func CommandHandler(c *gin.Context) {
    cmdParam := c.Query("cmd")
    exec.Command("sh", "-c", cmdParam)
}
"#;
    let go_file = temp_dir.join("cmdi.go");
    fs::write(&go_file, go_code).expect("write cmdi.go");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding in Go service, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_cwe_022_path_traversal_and_sanitizer() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_go_path_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let go_code = r#"
package main

import (
    "net/http"
    "os"
    "path/filepath"
)

func VulnerableFileHandler(w http.ResponseWriter, r *http.Request) {
    filename := r.FormValue("file")
    data, _ := os.ReadFile(filename)
    w.Write(data)
}

func CleanFileHandler(w http.ResponseWriter, r *http.Request) {
    filename := r.FormValue("file")
    clean := filepath.Clean(filename)
    data, _ := os.ReadFile(clean)
    w.Write(data)
}
"#;
    let go_file = temp_dir.join("path.go");
    fs::write(&go_file, go_code).expect("write path.go");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "expected CWE-022 finding, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_cwe_079_xss_and_cwe_601_open_redirect() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_go_xss_redirect_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let go_code = r#"
package main

import (
    "html/template"
    "net/http"
    "github.com/gin-gonic/gin"
)

func XssHandler(w http.ResponseWriter, r *http.Request) {
    raw := r.URL.Query().Get("msg")
    _ = template.HTML(raw)
}

func RedirectHandler(c *gin.Context) {
    target := c.Query("next")
    c.Redirect(302, target)
}
"#;
    let go_file = temp_dir.join("web.go");
    fs::write(&go_file, go_code).expect("write web.go");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-079"),
        "expected CWE-079 finding, got: {:?}",
        outcome.sarif
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-601"),
        "expected CWE-601 finding, got: {:?}",
        outcome.sarif
    );
}
