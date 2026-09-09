//! Phase 10 (specs/019-production-framework-model-packs-expansion), User Story 4:
//! Structural cryptographic policy invariants (CWE-327) against broken hashing and cipher algorithms,
//! with intelligent exemption when `usedforsecurity=False` is explicitly supplied.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_hashlib_md5_invariant_cwe327() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_crypto_md5_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let crypto_py = temp_dir.join("crypto.py");
    let code = r#"
import hashlib

def calculate_checksum(data):
    return hashlib.md5(data).hexdigest()
"#;
    fs::write(&crypto_py, code).expect("write crypto.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-327"),
        "expected CWE-327 finding for hashlib.md5, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_hashlib_sha1_invariant_cwe327() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_crypto_sha1_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let crypto_py = temp_dir.join("crypto.py");
    let code = r#"
import hashlib

def hash_token(token):
    return hashlib.sha1(token.encode()).digest()
"#;
    fs::write(&crypto_py, code).expect("write crypto.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-327"),
        "expected CWE-327 finding for hashlib.sha1, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_des_cipher_invariant_cwe327() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_crypto_des_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let cipher_py = temp_dir.join("cipher.py");
    let code = r#"
from Crypto.Cipher import DES

def encrypt_block(key, data):
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(data)
"#;
    fs::write(&cipher_py, code).expect("write cipher.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-327"),
        "expected CWE-327 finding for DES.new cipher, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_arc4_cipher_invariant_cwe327() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_crypto_arc4_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let cipher_py = temp_dir.join("cipher.py");
    let code = r#"
from Crypto.Cipher import ARC4

def stream_encrypt(key, plaintext):
    cipher = ARC4.new(key)
    return cipher.encrypt(plaintext)
"#;
    fs::write(&cipher_py, code).expect("write cipher.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-327"),
        "expected CWE-327 finding for ARC4.new cipher, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_usedforsecurity_false_suppression() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_crypto_usedforsec_false_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let crypto_py = temp_dir.join("crypto.py");
    let code = r#"
import hashlib

def non_crypto_hash(content):
    return hashlib.md5(content, usedforsecurity=False).hexdigest()
"#;
    fs::write(&crypto_py, code).expect("write crypto.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-327"),
        "expected no CWE-327 finding when usedforsecurity=False is supplied, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_usedforsecurity_true_flagged() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_crypto_usedforsec_true_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let crypto_py = temp_dir.join("crypto.py");
    let code = r#"
import hashlib

def secure_hash(content):
    return hashlib.md5(content, usedforsecurity=True).hexdigest()
"#;
    fs::write(&crypto_py, code).expect("write crypto.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-327"),
        "expected CWE-327 finding when usedforsecurity=True, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}
