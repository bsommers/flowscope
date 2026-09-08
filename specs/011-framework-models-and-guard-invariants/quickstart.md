# Quickstart: Web Framework Models & Missing Authorization Guards

Demonstrates Flowscope scanning FastAPI and Django code for both framework-specific taint flows and missing authorization guards (`CWE-862`).

---

## 1. Vulnerable FastAPI Example (`app.py`)

```python
from fastapi import FastAPI, Depends, Body
import os

app = FastAPI()

def verify_token(token: str):
    pass  # Auth dependency

# 1. Missing Authorization on sensitive delete route (CWE-862)
@app.delete("/api/users/{user_id}")
def delete_user(user_id: int):
    # Missing Depends(require_admin)
    db_delete_user(user_id)

# 2. Protected route (Safe - No CWE-862 finding)
@app.delete("/api/admin/users/{user_id}", dependencies=[Depends(verify_token)])
def admin_delete_user(user_id: int):
    db_delete_user(user_id)

# 3. Taint via FastAPI Body to Command Injection (CWE-078)
@app.post("/api/diagnostics/ping")
def ping_service(host: str = Body(...)):
    os.system("ping -c 1 " + host)
```

---

## 2. Running Flowscope

```bash
cargo run -- scan app.py --format markdown
```

### Expected Output

```markdown
# flowscope Scan Report

flowscope v0.1.0 — 2 findings.

## Findings

### CWE-862: Missing Authorization — `delete_user` (app.py:12)

Sensitive state-mutating operation executed in public route without authorization guard

**MITRE ATT&CK / CAPEC:** CAPEC-180 (Exploitation of Authentication/Authorization Weakness) → T1078

**Path:**
...

### CWE-078: OS Command Injection — `ping_service` (app.py:22)

os.system executes untrusted shell command from FastAPI Body parameter

**MITRE ATT&CK / CAPEC:** CAPEC-88 (OS Command Injection) → T1059, T1059.004

**Path:**
...
```
