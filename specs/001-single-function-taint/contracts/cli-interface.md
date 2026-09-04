# Contract: CLI Interface

**Feature**: `specs/001-single-function-taint/spec.md`

This is the external interface taintscope exposes to its users for Phase 1 (FR-009). It is a
contract other tooling (CI configs, wrapper scripts, a future different-language reimplementation)
can be written against without reading the Rust source.

## Invocation

```text
taintscope scan <PATH>... [--output <FILE>] [--format sarif]
taintscope --version
taintscope --help
```

- `<PATH>...`: one or more file or directory paths to scan (FR-009). Directories are scanned
  recursively for files of the Phase 1 target language (Python; ADR 0001).
- `--output <FILE>`: write the SARIF document to `<FILE>` instead of stdout. Optional; default is
  stdout.
- `--format sarif`: reserved for forward compatibility with a future non-SARIF output format.
  Phase 1 only implements `sarif`, which is also the default — the flag may be omitted.
- `--version`: print the tool's semantic version (research.md §7) and exit 0. Output is exactly
  the version string (e.g., `taintscope 0.1.0`), suitable for scripts to parse.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed. This includes a scan that produced findings — findings are not a CLI failure, they are the tool's normal output. |
| `1` | Every requested input failed to parse or resolve (no file was successfully analyzed). |
| `2` | Invalid invocation (bad flags, no paths given). |

A partial failure — some files parse, some don't (FR-008) — exits `0` and reports the failures as
`errors` entries in the SARIF output's tool-execution notifications, not as a nonzero exit code,
since the run still produced a valid, partial result (SC-005).

## Output contract

- stdout (or `--output`'s file): a single SARIF v2.1.0 JSON document (FR-005), UTF-8 encoded.
- stderr: human-readable progress/warning text only (e.g., "skipping unparseable file: foo.py").
  Never machine-readable output — consumers parse stdout/`--output`, not stderr.

### SARIF document shape (the subset this feature populates)

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "taintscope",
          "version": "<semver, e.g. 0.1.0>",
          "rules": [
            { "id": "CWE-078", "name": "os-command-injection", "shortDescription": { "text": "..." } }
          ]
        }
      },
      "results": [
        {
          "ruleId": "CWE-078",
          "level": "error",
          "message": { "text": "Untrusted data reaches os.system without sanitization." },
          "locations": [
            { "physicalLocation": { "artifactLocation": { "uri": "example.py" }, "region": { "startLine": 4 } } }
          ],
          "codeFlows": [
            {
              "threadFlows": [
                {
                  "locations": [
                    { "location": { "physicalLocation": { "region": { "startLine": 2 } } }, "message": { "text": "source: parameter 'host'" } },
                    { "location": { "physicalLocation": { "region": { "startLine": 3 } } }, "message": { "text": "propagator: string concatenation into 'cmd'" } },
                    { "location": { "physicalLocation": { "region": { "startLine": 4 } } }, "message": { "text": "sink: os.system(cmd)" } }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}
```

- `runs[0].tool.driver.rules[].id` and `results[].ruleId` are always a CWE ID (FR-004) — never a
  taintscope-internal code.
- `results[].codeFlows[0].threadFlows[0].locations` always has at least two entries: the source
  and the sink, plus any intermediate propagator steps in between, in path order (FR-006).
- A file that failed to parse (FR-008) is not represented as a `result` — it is surfaced via
  `runs[0].invocations[0].toolExecutionNotifications[]` with the file path and error detail, so a
  SARIF consumer can distinguish "no findings, file was clean" from "no findings, file couldn't be
  read."

## Determinism contract (FR-007, SC-003)

Given byte-identical input files and the same taintscope version, two invocations MUST produce
byte-identical SARIF output (aside from any explicitly-timestamped field, which Phase 1 does not
emit — no `invocations[].startTimeUtc` or similar is included in the output, specifically to keep
the full document byte-comparable).
