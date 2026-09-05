# Findings from running the evaluation harness

Real results the harness (`specs/006-evaluation-harness/`) has produced against a held-out-style
sample, tracked here rather than acted on directly in the same feature that produced them —
constitution Principle IV (Anti-Overfitting Evaluation Discipline) requires that "no rule or
heuristic may be tuned by looking at held-out answers... a held-out false negative may motivate a
new sanitizer pattern only when that pattern is independently justified by cited real-world
behavior... never reverse-engineered from the missed case." A finding recorded here is evidence
that motivates *asking the independent-justification question*, not itself the justification.

## Open: CWE-089's sink pattern matches a literal receiver name, not any DB-API cursor

**Found**: 2026-09-05, running `eval/harness.py run` against a small synthetic CVEfixes-shaped
slice (`eval/results/synthetic-smoke-slice-1__flowscope-0.1.0__2026-09-05T19-05-57.054826-00-00.json`
— overall recall 0.5 on that slice).

**What happened**: a sample built string-concatenated SQL and called `cur.execute(...)`, where
`cur` is the cursor parameter's name. `rules/python/cwe-089.yaml`'s sink pattern is
`call: cursor.execute` — matched directly against the source text, it requires the receiver
identifier to be exactly `cursor`. Renaming the same parameter to `cursor` (verified directly by
re-running the identical vulnerable code with only that rename) makes flowscope flag it
correctly, confirming the taint logic itself is not at fault — only the sink pattern's literal
receiver-name match is.

**Why this is tracked, not fixed here**: the only reason this specific gap surfaced was this
sample happening to use `cur` — exactly the "reverse-engineered from the missed case" shape
Principle IV forbids acting on directly. Fixing it now, on the strength of this one held-out
result alone, is the anti-pattern the discipline exists to prevent, even though the underlying
mechanism (literal-identifier sink matching) is a real, generalizable limitation.

**Independent justification, for whoever picks this up**: Python's DB-API 2.0 (PEP 249) — the
specification `cursor.execute` itself is patterned on — never mandates or even suggests naming a
cursor object `cursor`; the spec's own examples and virtually every real driver's documentation
(sqlite3, psycopg2, MySQLdb) use whatever local variable name the calling code chooses. A sink
rule that only fires when that variable happens to be named `cursor` therefore has a real,
citable, non-reverse-engineered rationale for widening: **any receiver's `.execute(...)` call
sharing this shape is a plausible SQL-injection sink**, not specifically one named `cursor`.
Whoever resolves this should treat *that* citation (not this run's specific miss) as the
justification, per Principle IV, and should consider whether the same literal-receiver-name
limitation affects any other rule in `rules/python/` (e.g. `subprocess.run`, `pickle.loads` are
called on module objects rather than caller-named locals, so they are not similarly affected —
but this is worth checking explicitly, not assumed).

**Status**: open, unscheduled. Not blocking `specs/006-evaluation-harness` (the harness did
exactly its job by surfacing this) or any other roadmap phase.
