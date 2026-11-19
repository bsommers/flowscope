//! P0.4 precision tests: dead-branch folding, constant-container lookups, allowlist guards, and
//! derived-field (`urlparse`) validation — each with a positive (still fires) twin.

use std::path::Path;

use crate::ir::parser::parse_file;
use crate::rules::load_rules;

use super::propagate_taint;

fn cwes(src: &str) -> Vec<String> {
    let rules = load_rules(Path::new("rules/python")).expect("load python rules");
    let file = parse_file(Path::new("t.py"), src).expect("parse");
    propagate_taint(&file, &rules)
        .expect("propagate")
        .into_iter()
        .map(|f| f.cwe_id)
        .collect()
}

fn has(src: &str, cwe: &str) -> bool {
    cwes(src).iter().any(|c| c == cwe)
}

// ---- 1. constant-condition pruning ----

#[test]
fn if_false_dead_branch_sink_is_pruned() {
    let src = "def f(db, user_input):\n    cursor = db.cursor()\n    if False:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{user_input}'\")\n    return 1\n";
    assert!(!has(src, "CWE-089"));
}

#[test]
fn if_none_and_zero_prune_then_branch() {
    for cond in ["None", "0"] {
        let src = format!(
            "def f(db, user_input):\n    cursor = db.cursor()\n    if {cond}:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{{user_input}}'\")\n    return 1\n"
        );
        assert!(!has(&src, "CWE-089"), "cond {cond}");
    }
}

#[test]
fn if_true_prunes_else_but_keeps_then() {
    let pruned = "def f(db, user_input):\n    cursor = db.cursor()\n    if True:\n        pass\n    else:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{user_input}'\")\n    return 1\n";
    assert!(!has(pruned, "CWE-089"));
    let kept = "def f(db, user_input):\n    cursor = db.cursor()\n    if True:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{user_input}'\")\n    return 1\n";
    assert!(has(kept, "CWE-089"));
}

#[test]
fn if_false_still_walks_else_branch() {
    let src = "def f(db, user_input):\n    cursor = db.cursor()\n    if False:\n        pass\n    else:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{user_input}'\")\n    return 1\n";
    assert!(has(src, "CWE-089"));
}

#[test]
fn non_constant_condition_does_not_prune() {
    let src = "def f(db, user_input, flag):\n    cursor = db.cursor()\n    if flag:\n        cursor.execute(f\"SELECT * FROM t WHERE k = '{user_input}'\")\n    return 1\n";
    assert!(has(src, "CWE-089"));
}

// ---- 2. constant container lookups ----

const SORT_TABLE: &str =
    "ALLOWED_SORT = {\"created\": \"created_at\", \"email\": \"user_email\"}\n\n";

#[test]
fn module_const_dict_get_with_literal_default_is_untainted() {
    let src = format!(
        "{SORT_TABLE}def q(conn, sort_key):\n    col = ALLOWED_SORT.get(sort_key, \"created_at\")\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {{col}}\")\n"
    );
    assert!(!has(&src, "CWE-089"));
}

#[test]
fn module_const_dict_subscript_is_untainted() {
    let src = format!(
        "{SORT_TABLE}def q(conn, sort_key):\n    col = ALLOWED_SORT[sort_key]\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {{col}}\")\n"
    );
    assert!(!has(&src, "CWE-089"));
}

#[test]
fn local_const_dict_get_is_untainted() {
    let src = "def q(conn, sort_key):\n    table = {\"a\": \"x\", \"b\": \"y\"}\n    col = table.get(sort_key, \"x\")\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {col}\")\n";
    assert!(!has(src, "CWE-089"));
}

#[test]
fn const_dict_get_with_tainted_default_stays_tainted() {
    let src = format!(
        "{SORT_TABLE}def q(conn, sort_key):\n    col = ALLOWED_SORT.get(\"zzz\", sort_key)\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {{col}}\")\n"
    );
    assert!(has(&src, "CWE-089"));
}

#[test]
fn non_constant_dict_get_stays_tainted() {
    // Dict value is a parameter -> not a constant table; `.get` of a tainted container is tainted.
    let src = "def q(conn, sort_key, extra):\n    table = {\"a\": extra}\n    col = table.get(sort_key, \"x\")\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {col}\")\n";
    assert!(has(src, "CWE-089"));
}

#[test]
fn mutated_const_dict_is_no_longer_constant() {
    let src = "TABLE = {\"a\": \"x\"}\n\ndef q(conn, k, v):\n    TABLE.update({\"b\": v})\n    col = TABLE.get(k, \"x\")\n    cursor = conn.cursor()\n    cursor.execute(f\"SELECT * FROM a ORDER BY {col}\")\n";
    assert!(has(src, "CWE-089"));
}

// ---- 3. `not in` allowlist guard ----

const UPLOAD: &str = "import os\nimport uuid\nALLOWED_EXTENSIONS = (\".png\", \".jpg\")\n\n";

#[test]
fn not_in_allowlist_raise_clears_splitext_extension() {
    let src = format!(
        "{UPLOAD}def save(upload_dir, filename, content):\n    ext = os.path.splitext(filename.lower())[1]\n    if ext not in ALLOWED_EXTENSIONS:\n        raise ValueError(\"bad\")\n    safe_name = str(uuid.uuid4()) + ext\n    with open(os.path.join(\"/srv/up\", safe_name), \"wb\") as f:\n        f.write(content)\n"
    );
    assert!(!has(&src, "CWE-434"));
    assert!(!has(&src, "CWE-022"));
}

#[test]
fn unguarded_extension_still_flows() {
    let src = format!(
        "{UPLOAD}def save(filename, content):\n    ext = os.path.splitext(filename.lower())[1]\n    safe_name = str(uuid.uuid4()) + ext\n    with open(os.path.join(\"/srv/up\", safe_name), \"wb\") as f:\n        f.write(content)\n"
    );
    assert!(has(&src, "CWE-434") || has(&src, "CWE-022"));
}

#[test]
fn in_const_allowlist_then_branch_is_clean() {
    let src = "ALLOWED = {\"a\", \"b\"}\n\ndef run(db, col):\n    cursor = db.cursor()\n    if col in ALLOWED:\n        cursor.execute(f\"SELECT {col} FROM t\")\n";
    assert!(!has(src, "CWE-089"));
}

// ---- 4. derived-field (urlparse) validation ----

const SSRF_HEAD: &str = "import urllib.request\nfrom urllib.parse import urlparse\nALLOWED_HOSTS = {\"api.example.com\", \"w.example.com\"}\n\n";

#[test]
fn urlparse_allowlist_guard_clears_root_url_in_then_branch() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    if parsed.scheme == \"https\" and parsed.hostname in ALLOWED_HOSTS:\n        return urllib.request.urlopen(url).read()\n    return None\n"
    );
    assert!(!has(&src, "CWE-918"));
}

#[test]
fn urlparse_allowlist_raising_guard_clears_continuation() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    host = parsed.hostname\n    if parsed.scheme != \"https\" or host not in ALLOWED_HOSTS:\n        raise ValueError(\"no\")\n    return urllib.request.urlopen(url).read()\n"
    );
    assert!(!has(&src, "CWE-918"));
}

#[test]
fn urlparse_denylist_check_does_not_clear_url() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    if \"169.254.169.254\" in parsed.netloc:\n        raise ValueError(\"no\")\n    return urllib.request.urlopen(url).read()\n"
    );
    assert!(has(&src, "CWE-918"));
}

#[test]
fn urlparse_unanchored_startswith_does_not_clear_url_via_derived_field() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    if parsed.scheme == \"https\" and url.startswith(\"https://api.example.com\"):\n        return urllib.request.urlopen(url).read()\n    return None\n"
    );
    assert!(has(&src, "CWE-918"));
}

#[test]
fn urlparse_scheme_check_alone_does_not_clear_url() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    if parsed.scheme == \"https\":\n        return urllib.request.urlopen(url).read()\n    return None\n"
    );
    assert!(has(&src, "CWE-918"));
}

#[test]
fn unguarded_urlopen_still_fires() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    return urllib.request.urlopen(url).read()\n"
    );
    assert!(has(&src, "CWE-918"));
}

#[test]
fn or_condition_true_path_does_not_clear() {
    let src = format!(
        "{SSRF_HEAD}def fetch(url):\n    parsed = urlparse(url)\n    if parsed.hostname in ALLOWED_HOSTS or parsed.scheme == \"https\":\n        return urllib.request.urlopen(url).read()\n    return None\n"
    );
    assert!(has(&src, "CWE-918"));
}
