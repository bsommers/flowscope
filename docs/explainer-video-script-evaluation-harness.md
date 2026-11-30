# Explainer Video Script Outline
## "Closing the Evidence Gap: A Held-Out Evaluation Harness for flowscope"

> **Correction (2026-11-19):** The bundled sample PrimeVul/DiverseVul files (`eval/data/sample_primevul.jsonl`, `eval/data/sample_diversevul.jsonl`) are template-generated **synthetic smoke data**, not real held-out CVE data. Any 100% precision/recall observed on them has no real-world meaning; real-CVE ground truth is planned in Phase 7 of milestone `v0.5.0`. See [`eval/data/README.md`](../eval/data/README.md).

**Target length**: ~10–12 minutes | **Tone**: technical but narrative — this is a detective story (build a measurement tool → it immediately finds a real bug) as much as an architecture walkthrough.

---

### 1. Cold Open — The Uncomfortable Question (0:00–0:45)

- Hook line: *"flowscope had shipped three phases of a taint-tracking scanner — single-function, intra-file, cross-file. All the tests were green. But nobody could answer one question: does it actually catch real vulnerabilities in real code?"*
- Visual: terminal showing `cargo test` — wall of green `ok`s.
- Beat: "Green tests prove the plumbing works. They don't prove the water's clean."

### 2. What flowscope Is (30 seconds, don't over-explain) (0:45–1:30)

- One-line description: a static analysis tool that traces untrusted data ("taint") from a source (user input) through code to a dangerous sink (`os.system`, SQL queries, etc.), across functions and files.
- Show the roadmap table (Phase 0 → 5) from `BETTER_SCANNER.md` — visual anchor for where we are.
- Land on: "Phases 1 through 3 were done. But every one of them was only ever validated against two things: a smoke-test corpus, and hand-written fixtures the developers wrote themselves."

### 3. The Gap, Named Precisely (1:30–2:30)

- Quote the project's own constitution on screen: *"The synth corpus MUST be treated only as an early smoke test... Primary validation MUST use a held-out, independently sourced real-world dataset that detection logic was never tuned against."*
- Punchline: **that primary validation had never been built.** Three shipped phases, zero real-world evidence.
- Visual metaphor: a scale/rubric that's been sitting empty since Phase 1.

### 4. Deciding What to Build (2:30–3:45)

- Walk through the spec-driven process briefly (this is a good "how we work" beat, not just "what we built"):
  - `/speckit-specify` → a formal spec: 4 user stories, prioritized (accuracy metrics → safe-code false-positive rate → performance regression detection → cross-phase reusability).
  - `/speckit-plan` → technical decisions, an ADR for the one new architectural choice.
  - `/speckit-tasks` → 36 concrete, ordered tasks.
  - `/speckit-implement` → build it.
- Key line: "This wasn't 'go write some Python.' Every requirement traces back to a specific line in the project's own constitution."

### 5. The One Real Architecture Decision — Python, on Purpose (3:45–5:00)

- Set up the tension: flowscope's engine is Rust. Why introduce a second language?
- Show the ADR scoring table (memory / speed / maintainability / domain fit) briefly on screen.
- The reasoning, in plain language: *"The harness's job is reading a SQLite database, doing arithmetic, and shelling out to a binary. Rust's speed and memory advantages don't apply to a job that's 99% waiting on a subprocess. Python's standard library already has everything this needs — sqlite3, json, statistics — for free."*
- Land the principle: *"The project has a rule: never default to one language out of habit — justify every choice in writing. This is that rule working as intended, not being bent."*

### 6. Architecture Walkthrough — Six Stages (5:00–7:00)

Narrate as a pipeline diagram animates stage by stage:

1. **Ingest** — read a CVEfixes-style database of real CVE fix commits; for each one, pull the *whole file* before the fix (vulnerable) and after the fix (safe) — not just the isolated snippet.
   - Callout: *"Why the whole file, not just the fixed function? Because flowscope needs to see cross-function and cross-file relationships to do its job. A snippet dataset would only ever test Phase 1's easiest case."*
2. **Materialize** — write those files to a real scratch directory flowscope can scan.
3. **Scan** — invoke the actual, compiled flowscope binary. No shortcuts, no internal hooks — treat it exactly like any external tool would.
4. **Classify** — compare flowscope's findings against the ground truth: six possible outcomes (true positive, false negative, false positive, true negative, parse gap, CWE-not-covered).
5. **Metrics** — precision, recall, F1, and a *separate* false-positive rate specifically on safe code.
6. **Report** — a structured, committed JSON file, timestamped and versioned, so any future run can compare against it.

### 7. The Moment of Truth — Running It for Real (7:00–8:30)

- This is the emotional peak of the video. Show the actual terminal output:
  ```
  overall: precision=1.000 recall=0.500 f1=0.667 ...
  ```
- Beat: *"Recall: 0.5. Half the vulnerabilities in this tiny slice were missed. The tool built to find gaps found one — immediately, on its first real run."*
- Dig into the specific bug: a SQL injection rule that looks for `cursor.execute(...)` — but only matches when the variable is literally named `cursor`. Rename it to `cur`, and the exact same vulnerability becomes invisible.
- Show the two near-identical code snippets side by side (`cursor.execute` flagged / `cur.execute` silent).

### 8. The Twist — Why We Didn't Just Fix It (8:30–9:45)

- This is the thematic core of the whole video — worth lingering on.
- Set up the temptation: *"The obvious move is to fix the rule right now. We know exactly what's wrong."*
- Reveal the constraint: the project's constitution has a rule *specifically for this moment* — a held-out finding can motivate a fix only if it's justified independently, by cited real-world behavior, never just because "this one sample happened to expose it."
  > **Correction (2026-11-19):** See top-of-file correction note regarding bundled synthetic smoke data vs. Phase 7 real-CVE ground truth.
- The resolution: cite PEP 249 (Python's DB-API spec) — cursor objects are never required to be named `cursor` anywhere in the standard. *That's* the independent justification. The finding itself just prompted asking the question.
- Land the principle in one sentence: *"A tool that measures itself has to resist the urge to grade its own homework."*
- Show the `FINDINGS.md` file — the bug is written down, justified, and deliberately left unfixed, tracked for later.

### 9. What Got Delivered vs. What's Deliberately Left Open (9:45–10:45)

- Quick, confident summary, not a wall of text:
  - ✅ Real precision/recall/F1 against held-out data — the primary gap, closed.
  > **Correction (2026-11-19):** See top-of-file correction note: bundled sample files are synthetic smoke data; real-CVE ground truth arrives in `v0.5.0` Phase 7.
  - ✅ Safe-code false-positive rate as its own number.
  - ✅ Automatic performance-regression detection against a committed baseline.
  - ✅ Verified to work unmodified across different builds — ready for Phase 4 and 5 before they even exist.
  - 🔜 Two supplemental datasets (DiverseVul, PrimeVul) built and tested, but deliberately not wired in yet — flagged as open follow-up, not silently left half-done.
  - 🔜 The CWE-089 bug — tracked, justified, unscheduled.

### 10. Close (10:45–11:30)

- Zoom back out to the roadmap table one more time.
- Closing line options (pick the tone that fits):
  - *"Every future phase of this scanner — Phase 4, Phase 5 — now has to answer to real evidence, not just its own test suite."*
  - Or, more punchy: *"The best thing a measurement tool can do is embarrass you a little on day one. This one did its job."*
- End card: repo name, commit hash, or roadmap diagram with Phase 4 highlighted as "next."

---

### Production notes (for whoever cuts this)

- **Visual anchors that would help**: the roadmap table (Section 2), the ADR scoring table (Section 5), the pipeline diagram (Section 6), the terminal output with `recall=0.500` (Section 7), the side-by-side `cursor` vs `cur` code diff (Section 7).
- **Recurring visual motif**: an empty "evidence" checkbox/scale that fills in over the course of the video, tied to the constitution quote from Section 3.
- **Tone guardrail**: avoid making this sound like a bug-fix video — the actual finding (CWE-089) is a supporting example, not the main subject. The main subject is *the discipline of building a measurement tool that isn't allowed to cheat*.
