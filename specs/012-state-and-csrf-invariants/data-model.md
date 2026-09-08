# Data Model: State & CSRF Invariants (Spec 012)

Documents rule definitions and engine models for CWE-352 (CSRF) and CWE-798 (Hardcoded Credentials).

---

## 1. Rule Model Extensions (`src/rules/model.rs`)

```rust
#[derive(Debug, Clone, Deserialize)]
pub struct InvariantRule {
    pub cwe_id: String,
    pub description: String,
    pub target_action: InvariantTarget,
    pub required_guards: Vec<GuardPattern>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum InvariantTarget {
    Call { call: String },
    Decorator { decorator: String },
    SecretAssignment { secret_assignment: bool },
}
```

---

## 2. Invariant YAML Formats

### `rules/invariants/cwe-352.yaml`
```yaml
- cwe_id: "CWE-352"
  description: "State-mutating endpoint disables CSRF protection without authorization guard"
  target_action:
    decorator: "csrf_exempt"
  required_guards:
    - decorator: "login_required"
    - decorator: "permission_required"
    - decorator: "staff_member_required"
    - dependency: "Depends"
    - call: "request.user.has_perm"
    - call: "user.has_perm"
```

### `rules/invariants/cwe-798.yaml`
```yaml
- cwe_id: "CWE-798"
  description: "Hardcoded secret or credential literal in source code"
  target_action:
    secret_assignment: true
  required_guards: []
```
