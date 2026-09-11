//! Phase 23, Task 3 (`.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-benchmarking/
//! task-3-brief.md`): Ecosystem Rule Pack Expansion (NoSQL, LDAP, Template, XML).
//!
//! Recall bottleneck #1 (design spec section 3.3: "Unmodeled Ecosystem Sinks (~35% of FNs)") —
//! flowscope had no declarative sink models for common NoSQL data stores (MongoDB, Redis),
//! LDAP clients (ldap3, python-ldap), template engines (Jinja2, Mako, Pug/Jade), or XML parsers
//! vulnerable to XXE (lxml, xml.dom.minidom, xml.sax). Each test below scans a small real
//! source file end-to-end through the `flowscope` binary and asserts the expected CWE finding
//! is present, then a final group of precision tests asserts these new, specific sink patterns
//! don't fire on unrelated same-named-but-different calls.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

// ---------------------------------------------------------------------------------------------
// NoSQL injection (CWE-943): MongoDB `find`/`insert_one`/`db.command`, Redis `eval`.
// ---------------------------------------------------------------------------------------------

#[test]
fn mongodb_collection_find_with_untrusted_filter_is_nosql_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def search_users(user_supplied_filter, collection):
    return list(collection.find(user_supplied_filter))
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-943"),
        "expected a CWE-943 finding for collection.find with an untrusted filter, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn mongodb_db_command_with_untrusted_document_is_nosql_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def run_admin_command(user_supplied_command, db):
    return db.command(user_supplied_command)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-943"),
        "expected a CWE-943 finding for db.command with an untrusted command document, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn redis_eval_with_untrusted_script_is_nosql_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def run_script(user_supplied_script, redis):
    return redis.eval(user_supplied_script, 0)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-943"),
        "expected a CWE-943 finding for redis.eval with an untrusted Lua script, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn nodejs_mongodb_collection_find_with_untrusted_filter_is_nosql_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
function searchUsers(userSuppliedFilter, collection) {
    return collection.find(userSuppliedFilter).toArray();
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-943"),
        "expected a CWE-943 finding for Node collection.find with an untrusted filter, got: {:?}",
        outcome.sarif
    );
}

// ---------------------------------------------------------------------------------------------
// Template injection (CWE-094): Jinja2 `Environment.from_string`, Mako `Template.render`,
// Pug/Jade `pug.compile`.
// ---------------------------------------------------------------------------------------------

#[test]
fn jinja2_environment_from_string_with_untrusted_template_is_code_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def render_user_template(user_supplied_template, env):
    tmpl = env.from_string(user_supplied_template)
    return tmpl.render()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected a CWE-094 finding for env.from_string with an untrusted template string, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn jinja2_template_constructor_with_untrusted_source_is_code_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import jinja2

def render_user_template(user_supplied_template):
    tmpl = jinja2.Template(user_supplied_template)
    return tmpl.render()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected a CWE-094 finding for jinja2.Template with an untrusted template string, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn mako_template_render_with_untrusted_source_is_code_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def render_user_template(user_supplied_template):
    template = mako.template.Template(user_supplied_template)
    return template.render()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected a CWE-094 finding for Mako template.render on an untrusted-source template, \
         got: {:?}",
        outcome.sarif
    );
}

#[test]
fn pug_compile_with_untrusted_template_is_code_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
const express = require('express');
const pug = require('pug');
const app = express();

app.get('/render', (req, res) => {
    const source = req.query.template;
    const fn = pug.compile(source);
    res.send(fn());
});
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected a CWE-094 finding for pug.compile with an untrusted template string, got: {:?}",
        outcome.sarif
    );
}

// ---------------------------------------------------------------------------------------------
// LDAP injection (CWE-090): ldap3 `Connection.search`, python-ldap `ldap.search_s`.
// ---------------------------------------------------------------------------------------------

#[test]
fn ldap3_connection_search_with_untrusted_filter_is_ldap_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def find_user(user_supplied_filter, conn):
    conn.search('dc=example,dc=com', user_supplied_filter)
    return conn.entries
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-090"),
        "expected a CWE-090 finding for ldap3 conn.search with an untrusted filter, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn python_ldap_search_s_with_untrusted_filter_is_ldap_injection() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import ldap

def find_user(user_supplied_filter, connection):
    return ldap.search_s(connection, 'dc=example,dc=com', 2, user_supplied_filter)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-090"),
        "expected a CWE-090 finding for ldap.search_s with an untrusted filter, got: {:?}",
        outcome.sarif
    );
}

// ---------------------------------------------------------------------------------------------
// XML External Entity injection (CWE-611): lxml, xml.dom.minidom, xml.sax.
// ---------------------------------------------------------------------------------------------

#[test]
fn lxml_etree_fromstring_with_untrusted_xml_is_xxe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
from lxml import etree

def parse_upload(user_supplied_xml):
    return etree.fromstring(user_supplied_xml)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-611"),
        "expected a CWE-611 finding for lxml.etree.fromstring with untrusted XML, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn xml_dom_minidom_parsestring_with_untrusted_xml_is_xxe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import xml.dom.minidom

def parse_upload(user_supplied_xml):
    return xml.dom.minidom.parseString(user_supplied_xml)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-611"),
        "expected a CWE-611 finding for xml.dom.minidom.parseString with untrusted XML, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn xml_sax_parse_with_untrusted_source_is_xxe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import xml.sax

def parse_upload(user_supplied_source):
    return xml.sax.parse(user_supplied_source, handler=None)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-611"),
        "expected a CWE-611 finding for xml.sax.parse with an untrusted source, got: {:?}",
        outcome.sarif
    );
}

// ---------------------------------------------------------------------------------------------
// Precision regressions: same-named-but-unrelated calls must NOT fire the new, specific sinks.
// ---------------------------------------------------------------------------------------------

#[test]
fn plain_string_find_is_not_flagged_as_nosql_injection() {
    // str.find is a built-in method wholly unrelated to pymongo's Collection.find; the sink
    // pattern matches the literal dotted call text `collection.find`, not any `.find(...)`
    // call, so a differently-named object calling `.find` must not fire CWE-943.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def locate_needle(haystack, needle):
    return haystack.find(needle)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-943"),
        "expected no CWE-943 finding for an unrelated str.find call, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn unrelated_session_search_is_not_flagged_as_ldap_injection() {
    // A differently-named object's `.search(...)` (e.g. an ORM session) must not be mistaken
    // for ldap3's Connection.search, which this rule pack only matches via the conventional
    // `conn`/`connection`/`ldap_connection` variable-name sinks.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
def find_records(session, query):
    return session.search(query)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-090"),
        "expected no CWE-090 finding for an unrelated session.search call, got: {:?}",
        outcome.sarif
    );
}
