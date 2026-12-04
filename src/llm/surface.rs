//! Library surface taken from Tree-sitter IR. Spec mining may only propose a
//! call or parameter that this walk observed.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ir::parser::parse_file_lenient;
use crate::ir::{CallTarget, Expr, FunctionIr, SourceFile, Stmt};

const MAX_FILES: usize = 64;
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LibrarySurface {
    pub calls: BTreeSet<String>,
    pub functions: BTreeSet<String>,
    pub parameters: BTreeSet<String>,
}

impl LibrarySurface {
    pub fn canonical(&self) -> String {
        let mut out = String::from("CALLS\n");
        for call in &self.calls {
            out.push_str(call);
            out.push('\n');
        }
        out.push_str("PARAMS\n");
        for param in &self.parameters {
            out.push_str(param);
            out.push('\n');
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty() && self.parameters.is_empty() && self.functions.is_empty()
    }
}

pub fn surface_of_library(root: &Path) -> Result<LibrarySurface, String> {
    let mut files = Vec::new();
    collect_sources(root, &mut files)?;
    files.sort();
    files.truncate(MAX_FILES);
    if files.is_empty() {
        return Err(format!(
            "no Python, JavaScript, TypeScript, or Go sources under {}",
            root.display()
        ));
    }
    let mut surface = LibrarySurface::default();
    for path in files {
        let source = read_capped(&path)?;
        let parsed = parse_file_lenient(&path, &source)
            .map_err(|e| format!("parsing {}: {}", path.display(), e.message))?;
        absorb(&parsed, &mut surface);
    }
    if surface.is_empty() {
        return Err(format!(
            "{} parsed, but the IR has no functions, calls, or parameters",
            root.display()
        ));
    }
    Ok(surface)
}

fn read_capped(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    String::from_utf8(buf).map_err(|e| format!("{} is not utf-8: {e}", path.display()))
}

fn collect_sources(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if out.len() >= MAX_FILES {
        return Ok(());
    }
    if root.is_file() {
        if is_source(root) {
            out.push(root.to_path_buf());
        }
        return Ok(());
    }
    let entries =
        std::fs::read_dir(root).map_err(|e| format!("reading {}: {e}", root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if skip_dir(&path) {
                continue;
            }
            collect_sources(&path, out)?;
        } else if ft.is_file() && is_source(&path) {
            out.push(path);
        }
        if out.len() >= MAX_FILES {
            break;
        }
    }
    Ok(())
}

fn skip_dir(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(".git" | "node_modules" | "target" | ".flowscope" | "__pycache__")
    )
}

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("py" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "go")
    )
}

fn absorb(file: &SourceFile, surface: &mut LibrarySurface) {
    for function in &file.functions {
        absorb_function(function, surface);
    }
    for stmt in &file.top_level_stmts {
        walk_stmt(stmt, surface);
    }
}

fn absorb_function(function: &FunctionIr, surface: &mut LibrarySurface) {
    if !function.name.is_empty() {
        surface.functions.insert(function.name.clone());
    }
    for param in &function.parameters {
        if !param.is_empty() {
            surface.parameters.insert(param.clone());
        }
    }
    for decorator in &function.decorators {
        if !decorator.name.is_empty() {
            surface.calls.insert(decorator.name.clone());
        }
    }
    for stmt in &function.body {
        walk_stmt(stmt, surface);
    }
}

fn walk_stmt(stmt: &Stmt, surface: &mut LibrarySurface) {
    match stmt {
        Stmt::Assign { value, .. } => walk_expr(value, surface),
        Stmt::ExprStmt { expr, .. } => walk_expr(expr, surface),
        Stmt::Return { value, .. } => {
            if let Some(expr) = value {
                walk_expr(expr, surface);
            }
        }
        Stmt::Raise { .. } => {}
        Stmt::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            walk_expr(cond, surface);
            for nested in then_branch.iter().chain(else_branch) {
                walk_stmt(nested, surface);
            }
        }
        Stmt::With {
            context_expr, body, ..
        } => {
            walk_expr(context_expr, surface);
            for nested in body {
                walk_stmt(nested, surface);
            }
        }
        Stmt::Other { nested, .. } => {
            for nested in nested {
                walk_stmt(nested, surface);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            walk_expr(iterable, surface);
            for nested in body {
                walk_stmt(nested, surface);
            }
        }
        Stmt::Destructure { value, .. } => walk_expr(value, surface),
    }
}

fn walk_expr(expr: &Expr, surface: &mut LibrarySurface) {
    match expr {
        Expr::Name { .. } | Expr::Literal { .. } => {}
        Expr::Call { target, args, .. } => {
            walk_target(target, surface);
            for arg in args {
                walk_expr(arg, surface);
            }
        }
        Expr::BinOp { left, right, .. } => {
            walk_expr(left, surface);
            walk_expr(right, surface);
        }
        Expr::FString { parts, .. } => {
            for part in parts {
                if let crate::ir::FStringPart::Interpolation(inner) = part {
                    walk_expr(inner, surface);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for element in elements {
                walk_expr(element, surface);
            }
        }
        Expr::Dict { entries, .. } => {
            for (key, value) in entries {
                walk_expr(key, surface);
                walk_expr(value, surface);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            walk_expr(value, surface);
            walk_expr(subscript, surface);
        }
        Expr::Other { children, .. } => {
            for child in children {
                walk_expr(child, surface);
            }
        }
        Expr::Lambda { body, .. } => {
            for stmt in body {
                walk_stmt(stmt, surface);
            }
        }
    }
}

fn walk_target(target: &CallTarget, surface: &mut LibrarySurface) {
    match target {
        CallTarget::Name(name) | CallTarget::Dotted(name) => {
            if !name.is_empty() {
                surface.calls.insert(name.clone());
            }
        }
        CallTarget::MethodOnExpr { object, attr } => {
            walk_expr(object, surface);
            if !attr.is_empty() {
                surface.calls.insert(attr.clone());
            }
        }
        CallTarget::Lambda(_, body) => {
            for stmt in body {
                walk_stmt(stmt, surface);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_comes_from_the_ir_not_from_comments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("query.py");
        std::fs::write(
            &path,
            "def query(user):\n    # os.system(user)\n    cursor.execute(user)\n",
        )
        .unwrap();
        let surface = surface_of_library(&path).expect("surface");
        assert!(surface.calls.contains("cursor.execute"));
        assert!(!surface.calls.contains("os.system"));
        assert!(surface.parameters.contains("user"));
        assert!(surface.functions.contains("query"));
    }
}
