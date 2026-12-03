# Phase 9 Summary — Framework-Aware Source/Sink Model

## What landed

- `flowscope scan` and `flowscope fix` default to `--source-mode framework`. Flask, Django, FastAPI, Express, Koa, `net/http`, and gin request objects seed taint. A bare parameter does not.
- `--source-mode all-params` is the opt-in for a library audit. `flowscope compare --verify-recall`, the 60-probe gate, the synth bench, and the real-CVE scorer pass it explicitly so those corpora stay comparable.
- `rules/python/cwe-079.yaml` no longer treats any parameter as a source or any `.write()` as an XSS sink. A plain file `f.write(content)` is not CWE-079. A route that renders unescaped request data still is.
- A sink with a resolvable `receiver_type` matches only that type. `self.<field>` is not a source when nothing flows into it.
- Visibility is `Public` or `Private` on `FunctionIr`, documented in `docs/VISIBILITY_MODEL.md`. Only public functions emit a standalone finding. Private helpers still record sink hits, and a public caller reports the flow when tainted data reaches the call.
- Each added Go and JavaScript sanitizer has a clearing fixture in `tests/integration/phase9_model_rework.rs`.
- `flowscope pr` still scans with all-params (`scan_paths`).

## Synth rescore (`bsommers/synth@9e90d89a`, `--source-mode all-params`)

| Language | Precision before → after | Taint-CWE recall before → after |
| --- | --- | --- |
| Python | 0.6977 → 0.8056 | 29/34 → 28/34 |
| JavaScript | 0.65 → 0.65 | 24/34 → 24/34 |
| TypeScript | 0.6667 → 0.6667 | 26/34 → 26/34 |
| Go | 0.5714 → 0.6585 | 27/34 → 26/34 |

Pooled precision 0.6433 → 0.6923. Recall 0.5314 → 0.5217. F1 0.5820 → 0.5950. MCC +0.1392 → +0.2140. TP/FP/FN/TN 110/61/97/95 → 108/48/99/108.

The two lost true positives are propagator gaps that private-helper suppression no longer hides:

- Python CWE-020 `vuln_interproc_1.py`: `int(request["query"]["size"])` does not carry taint into `_allocate`. Passing a parameter straight through two private helpers still reports.
- Go CWE-502 `vuln_interproc_1.go`: `base64.StdEncoding.DecodeString` does not carry taint into `load`. The same shape with the parameter passed through reports at the exported caller.

A framework-mode scan of this bare-parameter corpus is a different question and is not the published headline. Figures are in `eval/results/bench-summary.json`. `bench-render` regenerated the README and benchmark-report markers.

## Real-CVE rescore (n=6, `--source-mode all-params`)

| Language | TP/FP/FN/TN before → after |
| --- | --- |
| Python | 0/0/1/1 → 0/0/1/1 |
| Go | 1/5/0/0 → 0/6/1/0 |
| JavaScript | 1/0/1/2 → 1/1/1/1 |
| TypeScript | 0/0/2/2 → 1/3/1/0 |
| Pooled | 2/5/4/5 → 2/10/4/2 |

Pooled precision 0.2857 → 0.1667. Recall 0.3333 unchanged. MCC −0.1627 → −0.5000. The sample is still too small for a headline number. The lost Go true positive is `getRepoInitFile` in the gogs fixture: the function is unexported, and `CreateRepository` does not compose a flow onto the gold line.

## Not claimed

The sub-25ms full-scan budget was not re-measured. Phase 6 and Phase 7 stay open for that latency caveat and for the six-file sample size.
