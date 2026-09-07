# Quickstart: MITRE CAPEC and ATT&CK Finding Annotation

Demonstrates how flowscope enriches code weakness findings with MITRE CAPEC attack patterns and ATT&CK techniques.

---

## 1. Example Vulnerable Code (`app.py`)

```python
import os

def ping_host(host):
    os.system("ping -c 1 " + host)  # CWE-078 Command Injection
```

---

## 2. Running the Scan

### SARIF Output with Standard Taxonomies

```bash
cargo run -- scan app.py --format sarif
```

#### Expected SARIF Excerpt
```json
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "flowscope",
          "supportedTaxonomies": [
            { "name": "CAPEC" },
            { "name": "ATT&CK" }
          ]
        }
      },
      "taxonomies": [
        {
          "name": "CAPEC",
          "version": "3.9",
          "organization": "MITRE"
        },
        {
          "name": "ATT&CK",
          "version": "v14",
          "organization": "MITRE"
        }
      ],
      "results": [
        {
          "ruleId": "CWE-078",
          "taxa": [
            {
              "id": "CAPEC-88",
              "toolComponent": { "name": "CAPEC" }
            },
            {
              "id": "T1059",
              "toolComponent": { "name": "ATT&CK" }
            },
            {
              "id": "T1059.004",
              "toolComponent": { "name": "ATT&CK" }
            }
          ]
        }
      ]
    }
  ]
}
```

---

### Markdown Report with ATT&CK Annotations

```bash
cargo run -- scan app.py --format markdown
```

#### Expected Markdown Excerpt
```markdown
### CWE-078: OS Command Injection — `ping_host` (app.py:4)

os.system executes untrusted shell command

**MITRE ATT&CK / CAPEC:** CAPEC-88 (OS Command Injection) → T1059, T1059.004

**Path:**
...
```
