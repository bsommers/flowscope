# Phase 10 — Synth Corpus Expansion

The samples are in `bsommers/synth@3e4e66fc4b6898b34e187572b50f68cb12a81814`, which `tests/fixtures/SYNTH_COMMIT` now pins. Published bench numbers stay the Phase 9 all-params baseline until the next rescore.

## SYNTH-01

Each framework mirror is 39 vulnerable and 39 safe (was 32 and 19):

| Mirror | Vulnerable | Safe |
|---|---:|---:|
| python-flask | 39 | 39 |
| go-gin | 39 | 39 |
| java-spring | 39 | 39 |
| javascript-express | 39 | 39 |
| csharp-aspnet | 39 | 39 |

The extra vulnerable file is `vuln_interproc_2` on seven classes (not CWE-352, CWE-502, or CWE-918). Every class gained `negative_2` and `negative_3`. Flask samples use `while`, `+=`, `elif`, and `match`. Express samples use `for…of`, `try`/`catch`, `await`, and a ternary. Gin samples use `select`, `switch`, `range`, and a func literal.

## SYNTH-02

Python, JavaScript, TypeScript, and Go each gained `vuln_01`..`vuln_08` and `safe_01`..`safe_08` for the nine taint CWEs (72 and 72 new files; taint pool 102 vulnerable / 99 safe). Sources are framework request reads (`request.args`, `req.query`, `r.URL.Query().Get`). Gold comes from one `SOURCE` marker and one `GOLD` marker per vulnerable matrix file.

## Gates run locally

- `py_compile`, `node --check`, `esbuild --bundle --platform=node`, `gofmt -e` on the new files.
- Normalized AST hashes of the new files do not collide with another file in the same CWE directory.
- `generate_gold` rewrote the nine gold files. Framework mirror contract tests, gold hash pins, corpus self-consistency, depth-sink discipline, and the Python path-sanitized fixtures passed (the Python scanner fixtures gained the new gold locations).
- `python3 eval/harness.py power --margin 0.15 --fail-on-underpowered` on a sample-size report (each labeled file counted once, not a scanner score): required n = 39, 0 underpowered strata.
