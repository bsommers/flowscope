# Contract: Invariant Rule Schema & Framework Rule Definition

Specifies the YAML structure for declaring invariant policy rules and framework-specific taint patterns.

---

## 1. Invariant Policy Rule (`rules/invariants/cwe-862.yaml`)

```yaml
- cwe_id: "CWE-862"
  kind: "invariant"
  description: "Sensitive state-mutating operation executed in public route without authorization guard"
  target_action:
    call: "Model.delete"
  required_guards:
    - decorator: "login_required"
    - decorator: "permission_required"
    - dependency: "Depends(get_current_active_user)"
    - dependency: "Depends(require_admin)"
    - call: "request.user.has_perm"
```

---

## 2. FastAPI Framework Rule (`rules/python/fastapi.yaml`)

```yaml
# Sources
- cwe_id: "CWE-078"
  kind: "source"
  pattern:
    call: "fastapi.Body"
  description: "FastAPI Body parameter value"

- cwe_id: "CWE-089"
  kind: "source"
  pattern:
    call: "fastapi.Query"
  description: "FastAPI Query parameter value"

# Sanitizers
- cwe_id: "CWE-079"
  kind: "sanitizer"
  pattern:
    call: "html.escape"
  description: "HTML entity escaping"
```

---

## 3. Django Framework Rule (`rules/python/django.yaml`)

```yaml
# Sources
- cwe_id: "CWE-089"
  kind: "source"
  pattern:
    parameter: "request.POST"
  description: "Django request POST parameters"

# Sinks
- cwe_id: "CWE-089"
  kind: "sink"
  pattern:
    call: "django.db.models.expressions.RawSQL"
  description: "RawSQL expression execution"

- cwe_id: "CWE-079"
  kind: "sink"
  pattern:
    call: "django.utils.safestring.mark_safe"
  description: "Bypasses automatic template escaping"
```
