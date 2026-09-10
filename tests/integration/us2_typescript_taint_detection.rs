//! Phase 11 (specs/020-multilanguage-frontend-javascript-typescript), User Story 2:
//! TypeScript vulnerability detection & taint propagation across typed Next.js and Express routes.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_nextjs_api_route_sqli() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ts_nextjs_sqli_{}",
        std::process::id()
    ));
    let api_dir = temp_dir.join("pages").join("api");
    let _ = fs::create_dir_all(&api_dir);

    let search_ts = api_dir.join("search.ts");
    let code = r#"
import { NextApiRequest, NextApiResponse } from 'next';
import { prisma } from '../../lib/prisma';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
    const query = req.query.q as string;
    const rawSql = `SELECT * FROM products WHERE title LIKE '%${query}%'`;
    const results = await prisma.$queryRawUnsafe(rawSql);
    res.json(results);
}
"#;
    fs::write(&search_ts, code).expect("write search.ts");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for Next.js API route SQL injection in prisma.$queryRawUnsafe, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_typescript_express_command_injection() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ts_express_cmdi_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let server_ts = temp_dir.join("server.ts");
    let code = r#"
import express, { Request, Response } from 'express';
import { execSync } from 'child_process';

const app = express();

app.post('/diagnostics', (req: Request, res: Response) => {
    const target: string = req.body.target;
    execSync(`traceroute ${target}`);
    res.send("ok");
});
"#;
    fs::write(&server_ts, code).expect("write server.ts");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for TypeScript Express command injection in execSync, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_typescript_eval_code_injection() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ts_eval_code_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let calc_ts = temp_dir.join("calc.ts");
    let code = r#"
import { Request, Response } from 'express';

export const evaluateExpr = (req: Request, res: Response): void => {
    const expr = req.query.expr as string;
    const result = eval(expr);
    res.json({ result });
};
"#;
    fs::write(&calc_ts, code).expect("write calc.ts");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected CWE-094 finding for TypeScript eval code injection, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_typescript_mysql_escape_sanitized() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ts_mysql_escape_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let db_ts = temp_dir.join("db.ts");
    let code = r#"
import mysql from 'mysql2';
import { Request, Response } from 'express';

export function findUser(req: Request, db: any) {
    const username = req.query.username as string;
    const safeUser = mysql.escape(username);
    const sql = `SELECT * FROM users WHERE name = ${safeUser}`;
    return db.query(sql);
}
"#;
    fs::write(&db_ts, code).expect("write db.ts");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-089"),
        "expected no CWE-089 finding when sanitized with mysql.escape, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}
