//! Unit and integration tests for Go AST parsing and IR conversion (Phase 11 / Spec 022).

use flowscope::ir::Stmt;
use flowscope::ir::golang::parse_golang_file;
use std::path::Path;

#[test]
fn test_parse_golang_function_and_imports() {
    let go_code = r#"
package main

import (
    "fmt"
    myexec "os/exec"
)

// flowscope: ignore[CWE-089]
func HandleRequest(query string) string {
    res := fmt.Sprintf("SELECT * FROM table WHERE id = %s", query)
    cmd := myexec.Command("sh", "-c", query)
    _ = cmd
    return res
}
"#;

    let source_file =
        parse_golang_file(Path::new("main.go"), go_code).expect("Go file should parse");
    assert_eq!(source_file.imports.len(), 2);
    assert_eq!(source_file.imports[0].local_name, "fmt");
    assert_eq!(source_file.imports[1].local_name, "myexec");
    assert_eq!(source_file.imports[1].module_path, vec!["os", "exec"]);

    assert_eq!(source_file.functions.len(), 1);
    let func = &source_file.functions[0];
    assert_eq!(func.name, "HandleRequest");
    assert_eq!(func.parameters, vec!["query"]);
    assert!(func.body.len() >= 3);

    // Verify comment suppressions
    assert!(
        source_file
            .comment_suppressions
            .values()
            .any(|rules| rules.contains(&"CWE-089".to_string()))
    );
}

#[test]
fn test_parse_golang_receiver_method() {
    let go_code = r#"
package server

import "net/http"

type UserServer struct {
    db string
}

func (s *UserServer) GetUser(w http.ResponseWriter, r *http.Request) {
    id := r.URL.Query().Get("id")
    w.Write([]byte(id))
}
"#;

    let source_file =
        parse_golang_file(Path::new("server.go"), go_code).expect("Go method should parse");
    assert_eq!(source_file.functions.len(), 1);
    let func = &source_file.functions[0];
    assert_eq!(func.name, "GetUser");
    assert_eq!(func.parameters, vec!["w", "r"]);
    assert_eq!(func.class_bases, vec!["UserServer"]);
}

#[test]
fn test_parse_golang_control_flow_and_guards() {
    let go_code = r#"
package main

func ValidateAndExecute(input string) string {
    if input == "" {
        return "invalid"
    }
    output := "clean: " + input
    return output
}
"#;

    let source_file =
        parse_golang_file(Path::new("validate.go"), go_code).expect("Go control flow should parse");
    assert_eq!(source_file.functions.len(), 1);
    let func = &source_file.functions[0];
    assert_eq!(func.parameters, vec!["input"]);

    // Check if statement
    let if_stmt = func.body.iter().find(|s| matches!(s, Stmt::If { .. }));
    assert!(if_stmt.is_some());
    if let Some(Stmt::If {
        cond_identifiers, ..
    }) = if_stmt
    {
        assert!(cond_identifiers.contains(&"input".to_string()));
    }
}
