# Phase 8 Summary — Go/JS/TS Rule-Pack Parity

## What landed

- `rules/javascript` and `rules/go` gained CWE-020, CWE-434, CWE-502, and CWE-918. Go also gained CWE-094.
- TypeScript uses the JavaScript pack. The fixture test scans both `.js` and `.ts`.
- Python CWEs with no rule in a language are listed in `rules/<lang>/unsupported.txt` (JavaScript: CWE-090, CWE-611; Go: CWE-090, CWE-611, CWE-943). `tests/integration/rule_pack_parity.rs` fails if a Python CWE has neither a rule nor a marker.
- `subprocess.check_output` now matches a tainted argument list without `shell=True`. The probe baseline is 60/60. `p18_append_list_sink.py` is detected. The list-literal negative in `tests/integration/cwe_078.rs` still is not.

## Synth rescore (`bsommers/synth@9e90d89a`)

| Language | Precision before → after | Taint-CWE recall before → after |
| --- | --- | --- |
| Go | 0.4667 → 0.5714 | 13/34 → 27/34 |
| JavaScript | 0.6333 → 0.65 | 17/34 → 24/34 |
| TypeScript | 0.6 → 0.6667 | 18/34 → 26/34 |
| Python | 0.6977 → 0.6977 | 29/34 → 29/34 |

Pooled precision 0.609 → 0.6433. Pooled recall 0.3913 → 0.5314. Figures are in `eval/results/bench-summary.json`. `bench-render` regenerated the README and benchmark-report markers.

## Why some sinks are narrower than the YAML name

- CWE-020 `make` is reported only when the length argument is a function parameter. `make([]byte, itemCount * itemSize)` stays a CWE-190 finding, not a second CWE-020.
- CWE-434 `os.WriteFile` / `fs.writeFile` / `fs.writeFileSync` are reported only when the path is a concatenation or a path join whose final component is tainted. A bare path stays with CWE-022 / CWE-276. One Go and one JavaScript upload gold that only shows up inside a callee taking the whole path are still missed (Go 2/3, JavaScript 2/3).
- CWE-094 `Parse` is kept only for `template.New(...).Parse`. `url.Parse` is not code injection.

## Not claimed

The sub-25ms full-scan budget was not re-measured. Phase 5's bench workflow was still red at the time of this summary; the exec repair is in `.github/workflows/bench.yml` and is not a green run yet.
