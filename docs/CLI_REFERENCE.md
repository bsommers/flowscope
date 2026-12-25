# Flowscope CLI Reference Manual

Comprehensive command-line reference for the **Flowscope** static application security testing (SAST) engine.

---

## Command Overview

```text
flowscope [COMMAND] [OPTIONS]
```

### Available Subcommands

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| [`flowscope scan`](#1-flowscope-scan) | Run deep interprocedural taint analysis and invariant checks | `--format`, `--output`, `--baseline`, `--fail-on-findings` |
| [`flowscope report`](#2-flowscope-report) | Convert existing SARIF scan results into HTML or Markdown reports | `--format`, `--output` |
| [`flowscope coverage`](#3-flowscope-coverage) | Generate vulnerability and attack vector coverage matrices | `--format`, `--output`, `--models-dir` |
| [`flowscope init`](#4-flowscope-init) | Scaffold `.flowscope/` configuration and custom model packs | `--force` |
| [`flowscope fix`](#5-flowscope-fix) | Preview and automatically apply code remediation patches | `--sarif`, `--apply`, `--finding`, `--source-mode` |
| [`flowscope model`](#6-flowscope-model) | Validate and inspect declarative YAML framework model packs | `validate`, `list` |
| [`flowscope diagram`](#7-flowscope-diagram) | Render ASCII or Mermaid dataflow diagrams from findings | `--input`, `--finding`, `--format` |
| [`flowscope compare`](#8-flowscope-compare) | Multi-scanner comparative benchmark report generation | `--format`, `--output` |
| [`flowscope lsp`](#9-flowscope-lsp) | Language Server Protocol (LSP 3.17) daemon for IDE live linting | `--models-dir` |
| [`flowscope pr`](#10-flowscope-pr) | Automatically generate GitHub Pull Requests and verified patches for detected vulnerabilities | `--output-dir`, `--script`, `--create-pr`, `--dry-run`, `--per-finding`, `--cwe` |
| [`flowscope llm`](#flowscope-llm) | Opt-in cached verdicts, spec mining, semantic auth detection, and annotate-only FP triage. `scan` does not call it | `verdict`, `mine`, `detect`, `triage`, `--provider`, `--model`, `--cache-dir` |
| [`flowscope-eval power` / `stability`](#13-evaluation-harness-flowscope-eval) | Statistical power, Wilson CI, MDE, and measurement-stability analysis (Python eval harness) | `--report`, `--csv`, `--margin`, `--format`, `--fail-on-underpowered` |

---

## 1. `flowscope scan`

Analyze source code files, directories, or multi-package workspaces for vulnerabilities and invariant violations.

### Syntax
```bash
flowscope scan <PATH_OR_GIT_URL>... [OPTIONS]
```

### Positional Arguments
- `<PATH_OR_GIT_URL>...` *(required)*: One or more target files, directories, package roots, or remote Git repository URLs (HTTPS, SSH, git protocol, or `file://`) to scan. When a remote Git URL is passed, Flowscope shallow-clones the repository into an ephemeral sandbox, extracts commit SHA provenance, and cleans up upon exit with zero disk trace.

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-f, --format <FORMAT>` | String | `sarif` | Output format: `sarif` (SARIF v2.1.0 JSON), `html` (interactive air-gapped dashboard), or `markdown` (human-readable report). |
| `-o, --output <FILE>` | Path | `stdout` | Write output report to the specified file path instead of standard output. |
| `--ref <REF>`, `--branch <REF>` | String | `None` | Git branch, tag, or commit SHA to checkout when scanning a remote Git repository URL (Phase 18). |
| `--subpath <DIR>` | Path | `None` | Specific subdirectory within a remote Git repository to restrict the scan to (Phase 18). |
| `--baseline <FILE>` | Path | `None` | Path to a baseline SARIF report. Pre-existing findings in the baseline will be suppressed, allowing CI gates to focus strictly on new vulnerabilities. |
| `--fail-on-findings`, `--strict` | Flag | `false` | Return exit code `1` if any unsuppressed vulnerability is detected. Ideal for CI/CD pipelines and pre-commit hooks. |
| `--models-dir <DIR>` | Path | `embedded` | Directory containing custom YAML framework model packs (`*.yaml`). When omitted and no local `rules/` checkout is present, Flowscope automatically loads its 28 compile-time embedded default YAML rule packs and MITRE taxonomy catalog (`v0.4.3+`). |
| `--model <FILE>` | Path | `None` | Path to a specific custom framework model pack YAML file (repeatable). |
| `--contract <FILE>` | Path | `None` | Path to an OpenAPI (JSON/YAML) or Protobuf (`.proto`) microservice contract linking cross-service calls (repeatable). |
| `--work-budget <NUM>` | Integer | `auto` | Maximum interprocedural work budget iterations for summary fixed-point computation (Phase 25). Defaults to `max(1000, functions * 15 * cwes)`. |
| `--source-mode <MODE>` | String | `framework` | Where taint starts. `framework` (the default) seeds modeled request objects and route parameters: Flask, Django, FastAPI, Express, Koa, `net/http`, and gin. A bare function parameter is not a source. `all-params` treats every parameter as a source, for a library audit or the bare-parameter synth corpus. |
| `-h, --help` | Flag | — | Print command-line help and options. |

### Examples

```bash
# Scan current repository and emit SARIF to stdout
flowscope scan .

# Scan remote Git repository directly with zero local setup
flowscope scan https://github.com/org/payment-service --format sarif

# Scan specific branch and subpath of remote repo into an HTML dashboard
flowscope scan https://github.com/org/monorepo \
  --ref release/v2.1 \
  --subpath services/auth \
  --format html \
  --output auth-report.html

# Scan directory and generate an interactive self-contained HTML dashboard
flowscope scan src/ --format html --output dashboard.html

# Scan multi-package monorepo with cross-service contracts
flowscope scan ./services/auth ./services/billing \
  --contract ./contracts/auth_api.yaml \
  --format html \
  --output report.html

# Library audit: treat every function parameter as a source
flowscope scan ./pkg --source-mode all-params

# CI gate: fail build on newly introduced vulnerabilities
flowscope scan src/ --baseline .flowscope/baseline.sarif --fail-on-findings
```

---

## 2. `flowscope report`

Convert a previously generated SARIF v2.1.0 document into an interactive, self-contained HTML security dashboard or Markdown report offline.

### Syntax
```bash
flowscope report <SARIF_FILE> [OPTIONS]
```

### Positional Arguments
- `<SARIF_FILE>` *(required)*: Path to the input SARIF v2.1.0 JSON file.

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-f, --format <FORMAT>` | String | `html` | Output report format: `html` (default) or `markdown`. |
| `-o, --output <FILE>` | Path | `stdout` | Write rendered report to a file instead of stdout. |
| `-h, --help` | Flag | — | Print help information. |

### Examples

```bash
# Convert existing SARIF log into an interactive HTML dashboard
flowscope report findings.sarif --format html --output dashboard.html

# Convert SARIF log into a Markdown summary for PR descriptions
flowscope report findings.sarif --format markdown --output summary.md
```

---

## 3. `flowscope coverage`

Generate a comprehensive language vs. CWE and MITRE ATT&CK / CAPEC coverage matrix.

### Syntax
```bash
flowscope coverage [PATHS]... [OPTIONS]
```

### Positional Arguments
- `[PATHS]...`: Target directories or package roots to inspect for custom model packs.

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-f, --format <FORMAT>` | String | `html` | Output format: `html` (interactive heatmap dashboard), `markdown`, or `json`. |
| `-o, --output <FILE>` | Path | `stdout` | Write rendered report to a file instead of stdout. |
| `--models-dir <DIR>` | Path | `None` | Directory containing custom YAML framework model packs. |
| `--model <FILE>` | Path | `None` | Path to a specific custom model pack YAML file. |
| `-h, --help` | Flag | — | Print help information. |

### Examples

```bash
# Generate an interactive HTML coverage heatmap
flowscope coverage --format html --output coverage.html

# Emit a Markdown coverage summary table for documentation
flowscope coverage --format markdown

# Output structured JSON for CI compliance verification
flowscope coverage --format json --output coverage.json
```

---

## 4. `flowscope init`

Initialize Flowscope configuration and sample model templates in a target project.

### Syntax
```bash
flowscope init [PATH] [OPTIONS]
```

### Positional Arguments
- `[PATH]`: Target directory to initialize (default: current working directory `.`).

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--force` | Flag | `false` | Overwrite existing `.flowscope` configuration and model files if present. |
| `-h, --help` | Flag | — | Print help information. |

### Generated Artifacts
- `.flowscope/`: Configuration directory.
- `.flowscope/config.yaml`: Project scanning and baseline settings.
- `.flowscope/models/custom_models.yaml`: Starter template for custom sources, sinks, and sanitizers.

---

## 4. `flowscope fix`

Inspect findings and automatically apply recommended remediation patches (such as sanitization calls or authentication decorators).

### Syntax
```bash
flowscope fix [PATHS]... [OPTIONS]
```

### Positional Arguments
- `[PATHS]...`: Target source code files to patch (optional when `--sarif` is provided).

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--sarif <FILE>` | Path | `None` | Input SARIF file containing findings to remediate. |
| `--apply` | Flag | `false` | Directly modify target source code files. When omitted, runs in **dry-run preview mode** showing proposed diffs. A patch is skipped when its target line no longer matches the scanned source, and the command then exits `1`. Line endings (LF or CRLF) are preserved. |
| `--finding <INDEX>` | Integer | `None` | Apply remediation fix to a specific finding index only. |
| `--source-mode <MODE>` | String | `framework` | Same modes as `scan`. A library snippet needs `all-params`. |
| `-h, --help` | Flag | — | Print help information. |

### Examples

```bash
# Dry-run patch preview for findings
flowscope fix --sarif findings.sarif

# Apply patch directly to source code
flowscope fix src/ --sarif findings.sarif --apply
```

---

## 5. `flowscope model`

Validate and inspect declarative YAML framework model packs.

### Subcommands

#### `flowscope model validate`
Validate user-defined YAML framework model packs against the official schema:

```bash
flowscope model validate <PATH>...
```

#### `flowscope model list`
Display all active framework models, registered sources, sinks, sanitizers, and invariants:

```bash
flowscope model list [--format table|json] [--models-dir <DIR>] [--model <FILE>]
```

---

## 6. `flowscope diagram`

Render ASCII or Mermaid dataflow provenance diagrams directly from SARIF findings.

### Syntax
```bash
flowscope diagram --input <SARIF_FILE> --finding <INDEX> [OPTIONS]
```

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-i, --input <FILE>` | Path | *(required)* | Input SARIF file containing findings. |
| `-f, --finding <INDEX>` | Integer | `0` | Finding index (0-based) to render. |
| `--format <FORMAT>` | String | `ascii` | Diagram format: `ascii` or `mermaid`. |

---

## 7. `flowscope coverage`

Generate comprehensive vulnerability and attack vector coverage matrices across all supported languages, CWE classes, and MITRE ATT&CK / CAPEC techniques.

### Syntax
```bash
flowscope coverage [PATHS]... [OPTIONS]
```

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `[PATHS]...` | Path | `.` | Optional target paths to inspect for custom models. |
| `--models-dir <DIR>` | Path | `None` | Custom framework models directory. |
| `--model <FILE>` | Path | `None` | Specific framework model YAML file. |
| `--format <FORMAT>` | String | `html` | Output format: `html`, `markdown`, or `json`. |
| `-o, --output <FILE>` | Path | `None` | Write rendered report to a file instead of stdout. |

### Examples

```bash
# Generate interactive coverage matrix dashboard
flowscope coverage --format html --output coverage.html

# Emit Markdown table for documentation or PR comments
flowscope coverage --format markdown
```

---

## 8. `flowscope compare`

Generate multi-scanner empirical benchmark reports with embedded SVG scatter plots, boundary depth resilience charts, and latency metrics comparing Flowscope against CodeQL, Semgrep, Bearer, Bandit, gosec, and flawfinder.

### Syntax
```bash
flowscope compare [OPTIONS]
```

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--format <FORMAT>` | String | `html` | Output format: `html`, `markdown`, or `json`. |
| `-o, --output <FILE>` | Path | `None` | Write rendered report to a file instead of stdout. |
| `--score-flow-aware` | Flag | `false` | Score `--scan` SARIF against `--gold` with the shared flow-aware matcher instead of rendering the multi-scanner report. A hit is any `codeFlows` step on the gold file, CWE, and line. |
| `--gold <FILE>` | Path | `None` | Gold findings JSON: an array of `uri`, `start_line`, and `cwe_id` objects. Required with `--score-flow-aware`. |
| `--scan <FILE>` | Path | `None` | Scanner SARIF JSON. Required with `--score-flow-aware`. |
| `--tolerance <N>` | Integer | `3` | Line tolerance for `--score-flow-aware`. |
| `--source-mode <MODE>` | String | `all-params` | Source mode for `--verify-recall`. The synth gold corpus labels bare parameters, so the default is `all-params`. Pass `framework` to score only modeled request sources. `flowscope scan` itself still defaults to `framework`. |

### Examples

```bash
# Generate interactive benchmark report with SVG charts
flowscope compare --format html --output compare.html

# Emit comparative markdown table
flowscope compare --format markdown

# Score one SARIF file against gold findings
flowscope compare --score-flow-aware --gold gold.json --scan scan.sarif --tolerance 3
```

---

## 9. `flowscope lsp`

Launch the Flowscope Language Server Protocol (LSP 3.17) daemon over stdio for real-time IDE and editor live linting.

### Syntax
```bash
flowscope lsp [OPTIONS]
```

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--models-dir <DIR>` | Path | `None` | Optional directory containing custom framework model packs (`*.yaml`). |
| `-h, --help` | Flag | — | Print command-line help and options. |

### Features
- **JSON-RPC 2.0 / LSP 3.17**: Communicates via standard input/output with `Content-Length` framing.
- **In-Memory Buffers**: Sub-15ms taint analysis on `didOpen` and `didChange` events with zero disk I/O.
- **Diagnostics & Code Actions**: Real-time diagnostic reporting with multi-hop trace spans and `# flowscope: ignore[CWE-XXX]` quick-fix suppressions.

*See the comprehensive **[LSP How-To Guide](LSP_HOWTO.md)** for complete Cursor, VS Code, Neovim, Zed, and Helix configuration examples.*


---

## 10. `flowscope pr`

Automatically generate GitHub Pull Requests, verified remediation patches, multi-step taint dataflow provenance tables, and authoritative taxonomy citations for detected vulnerabilities. The PR scan treats every function parameter as a source (the `all-params` mode). `flowscope scan` and `flowscope fix` default to `framework` instead.

### Syntax
```bash
flowscope pr [TARGET] [OPTIONS]
```

### Positional Arguments
- `[TARGET]` *(optional, default: `.`)*: Target directory, local repository path, or remote Git URL (e.g. `https://github.com/org/repo.git`). When a remote Git URL is specified, Flowscope shallow-clones the repository into an ephemeral sandbox, executes the analysis and synthesis pipeline, and cleans up upon exit with zero disk trace.

### Options and Flags

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-o, --output-dir <DIR>` | Path | `None` | Directory to write generated PR artifacts (`PULL_REQUEST.md`, `remediation.patch`, `gh_pr.sh`). |
| `--script [PATH]` | Path | `None` | Emit a standalone POSIX-compliant bash script (`gh_pr.sh` by default) to execute branch checkout, patch application, and GitHub PR creation. |
| `--create-pr` | Flag | `false` | Execute branch creation, commit, push, and create PR via GitHub CLI (`gh`) or GitHub REST API (`GH_TOKEN`). |
| `--dry-run` | Flag | `false` | Perform scan and synthesis without altering Git state or making network calls. Emits PR markdown body to stdout if no `--output-dir` is specified. |
| `--per-finding` | Flag | `false` | Generate separate PRs/branches per vulnerability finding instead of a consolidated single PR. |
| `--cwe <CWE_ID>` | String | `None` | Filter findings to a specific CWE class (e.g. `CWE-089`, `CWE-079`, `CWE-022`). |
| `--branch-prefix <PREFIX>` | String | `flowscope/fix-` | Branch naming prefix for newly generated remediation branches. |
| `--base-branch <BRANCH>` | String | Auto-detected | Base target branch on remote (defaults to repository default branch). |
| `--ai` | Flag | `false` | Enable AI-assisted contextual patch synthesis (defaults to deterministic AST sanitizers). |
| `--provider <PROVIDER>` | String | `None` | AI provider for `--ai` (`mock`, `anthropic`, `openai`, `gemini`, `ollama`). |
| `--model <MODEL>` | String | `None` | Model override for selected `--provider`. |
| `--no-banner` | Flag | `false` | Suppress ASCII logo banner output. |
| `-h, --help` | Flag | — | Print command-line help and options. |

### Generated Artifacts
When executed with `-o, --output-dir <DIR>` or `--script`, `flowscope pr` produces:
1. **`PULL_REQUEST.md`**: Comprehensive GitHub Flavored Markdown PR body featuring:
   - Executive vulnerability summary, affected components, and risk levels.
   - Authoritative taxonomy cross-references: MITRE CWE, CAPEC, ATT&CK, ATLAS, and OWASP Top 10.
   - Step-by-step source-to-sink taint provenance trace tables (`SOURCE -> PROPAGATE -> SINK`).
   - Remediation rationale and patch explanation.
   - Language-specific reproduction guide and unit test templates (`pytest`, `jest`, Go `testing`).
2. **`remediation.patch`**: Clean, unified diff file containing verified vulnerability fixes.
3. **`gh_pr.sh`**: Standalone executable bash script automating Git branch checkout, staging, commit creation, and GitHub CLI / API dispatch with token authentication fallback.

### Exit Codes
- `0`: Success (PR created, script emitted, or clean scan with no vulnerabilities requiring remediation).
- `1`: Vulnerabilities detected or PR generation/dispatch error.
- `2`: Execution or Git error (invalid target, corrupted repository, missing dependencies).

### Examples

```bash
# Dry-run PR markdown generation to stdout for review
flowscope pr . --dry-run

# Generate PR markdown and patch files into a target directory
flowscope pr src/ --output-dir .flowscope/remediations/

# Emit standalone POSIX shell script for headless CI pipelines
flowscope pr . --output-dir .flowscope/remediations/ --script

# Automatically branch, commit, push, and open PR via GitHub CLI
flowscope pr . --create-pr --branch-prefix "flowscope/fix-"

# Generate separate branches and PRs for each individual finding
flowscope pr . --per-finding --output-dir .flowscope/remediations/

# Target a specific CWE class (e.g., SQL Injection)
flowscope pr . --cwe CWE-089 --output-dir .flowscope/remediations/ --create-pr

# Scan a remote Git repository and emit remediation artifacts
flowscope pr https://github.com/org/payment-service --output-dir /tmp/pr-artifacts/
```

---

## `flowscope llm`

Opt-in LLM commands. `flowscope scan` never runs them, and with this command omitted a scan makes no provider call and writes the same report it did before the layer existed. The default provider is local Ollama. See [`docs/LLM.md`](LLM.md).

### `flowscope llm verdict`

```bash
flowscope llm verdict --finding <ID> --context <FILE> [OPTIONS]
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--finding <ID>` | String | required | Finding id, for example `CWE-089:app.py:12`. |
| `--context <FILE>` | Path | required | File whose text is the code context. Only the first 32 KiB is read. |
| `--provider <NAME>` | String | `ollama` | `ollama` (local), `openai`, `anthropic`, `gemini`, or `mock`. |
| `--model <ID>` | String | provider default | Model id. A different id is a cache miss. |
| `--cache-dir <DIR>` | Path | `.flowscope/llm-cache` | Directory of cached verdicts. `FLOWSCOPE_LLM_CACHE_DIR` overrides the default. |

A second run with the same finding, context, model, and prompt version (`verdict-v1`) prints the cached JSON and does not call the provider. `from_cache` is `true` on that run.

### `flowscope llm mine`

```bash
flowscope llm mine --library <PATH> --out <DIR> [OPTIONS]
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--library <PATH>` | Path | required | Library file or directory. Names come from the Tree-sitter IR. |
| `--out <DIR>` | Path | required | Directory for the draft YAML. Refused when it is inside the rule pack. |
| `--provider <NAME>` | String | `ollama` | Same set as `verdict`. |
| `--model <ID>` | String | provider default | Model id. A different id is a cache miss. |
| `--cache-dir <DIR>` | Path | `.flowscope/llm-cache` | Shared with verdicts. Mining entries use prompt version `mine-v1`. |

The written file starts with `# flowscope-mined-unreviewed: true`. The rule loader skips it until that line is removed and the file is committed to a rule pack.

### `flowscope llm detect`

```bash
flowscope llm detect <PATH>... [OPTIONS]
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `<PATH>...` | Path | required | Source files or directories to slice per function via `context.rs`. |
| `-o, --output <FILE>` | Path | `stdout` | Write SARIF v2.1.0 output to file instead of stdout. |
| `--cwes <LIST>` | String | all 7 auth CWEs | Comma-separated subset of `CWE-862,CWE-863,CWE-306,CWE-287,CWE-269,CWE-352,CWE-276`. |
| `--provider <NAME>` | String | `ollama` | `ollama` (local), `openai`, `anthropic`, `gemini`, or `mock`. |
| `--model <ID>` | String | provider default | Model id. A different id is a cache miss (`semantic-v1`). |
| `--cache-dir <DIR>` | Path | `.flowscope/llm-cache` | Cache directory (`FLOWSCOPE_LLM_CACHE_DIR` overrides). |

### `flowscope llm triage`

```bash
flowscope llm triage --sarif <FILE> [OPTIONS]
```

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--sarif <FILE>` | Path | required | Input SARIF JSON from `flowscope scan`. |
| `--source-root <DIR>` | Path | `.` | Root directory to resolve artifact URIs for `context.rs` slicing. |
| `-o, --output <FILE>` | Path | `stdout` | Write annotated SARIF JSON to file instead of stdout. |
| `--provider <NAME>` | String | `ollama` | `ollama` (local), `openai`, `anthropic`, `gemini`, or `mock`. |
| `--model <ID>` | String | provider default | Model id. A different id is a cache miss (`triage-v1`). |
| `--cache-dir <DIR>` | Path | `.flowscope/llm-cache` | Cache directory (`FLOWSCOPE_LLM_CACHE_DIR` overrides). |

Triage never removes a finding; every result keeps its original fields and gains `properties["flowscope.llmTriage"]` (`verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, `fromCache`).

```bash
flowscope llm verdict --finding CWE-089:app.py:12 --context app.py
flowscope llm mine --library ./vendor/tinyorm --out ./mined-specs --provider ollama
flowscope llm detect src/ --provider ollama --model qwen2.5-coder:7b --output auth.sarif.json
flowscope llm triage --sarif scan.sarif --source-root . --provider ollama --model qwen2.5-coder:7b --output triaged.sarif.json
flowscope llm verdict --finding CWE-089:app.py:12 --context app.py --provider openai --model gpt-4o-mini
```

The last command sends the finding and the context file to OpenAI. The first two stay on the machine when Ollama is local.

---

## 11. Environment Variables

| Variable | Description |
| :--- | :--- |
| `FLOWSCOPE_RULES_DIR` | Override the default directory containing built-in detection rules. A path that does not exist is an error (`v0.4.4+`); only the default path falls back to the embedded packs. |
| `FLOWSCOPE_MAPPINGS_PATH` | Override the default path to MITRE ATT&CK and CAPEC mapping files. |
| `FLOWSCOPE_INVARIANTS_DIR` | Override the default directory for invariant policy rules. A path that does not exist prints a warning and the scan runs without invariant rules (`v0.4.4+`). |
| `FLOWSCOPE_CACHE_DIR` | Override the cache directory for function summary reuse. |
| `FLOWSCOPE_DEBUG_CACHE` | When set to `1`, prints debug summary cache hit/miss statistics to stderr. |
| `FLOWSCOPE_LLM_CACHE_DIR` | Override the directory for cached LLM verdicts and mined specs (default `.flowscope/llm-cache`). |
| `OLLAMA_HOST` | Ollama server for `--provider ollama` (default `http://localhost:11434`). |

---

## 12. Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | **Success**: Scan completed cleanly with zero unsuppressed findings (or findings found without `--fail-on-findings`). |
| `1` | **Vulnerabilities Found**: Scan completed and detected unsuppressed security findings under `--fail-on-findings`. |
| `2` | **Execution Error**: Invalid CLI arguments, unparseable configuration, or fatal file I/O error. |


---

## 13. Evaluation Harness (`flowscope-eval`)

The evaluation harness is a separate, standard-library-only Python CLI in [`eval/`](../eval/README.md). It supports external real-world CVE datasets supplied via `--dataset` as well as the deterministic Phase 7 repo-level CVE benchmark in `eval/real_cve.py` and [`eval/data/real_cve/`](../eval/data/real_cve/THIRD_PARTY_NOTICES.md) (24 pinned entries, 6 per language, scored via `flowscope compare --score-flow-aware`); the bundled `eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl` files are **synthetic smoke data** for harness plumbing checks (see [`eval/data/README.md`](../eval/data/README.md)). Besides `run` (scores a `flowscope` binary against a dataset), it provides statistical analysis and Phase 5 CI gate subcommands.

### `power`

Computes a per-stratum (overall + each covered CWE) power matrix over an evaluation report written by `run`.

```text
python3 eval/harness.py power --report <report.json> [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--report <path>` | *(required)* | Evaluation report JSON produced by `flowscope-eval run`. |
| `--confidence <f>` | `0.95` | Confidence level for Wilson score intervals (`alpha = 1 - confidence`). |
| `--power <f>` | `0.80` | Target statistical power for minimum detectable effect (MDE). |
| `--margin <f>` | `0.15` | Target CI half-width; derives `required_n` (worst case `p = 0.5`). |
| `--format <fmt>` | `markdown` | `markdown` or `json`. |
| `--out <path>` | stdout | Write output to a file. |
| `--fail-on-underpowered` | off | Exit `1` if any stratum is underpowered. |

For each stratum it reports precision, recall, and safe-code false-positive rate with 95% Wilson intervals, the recall MDE, and `additional_vulnerable_needed`. A stratum is **underpowered** when `n_vulnerable < required_n`, or when any metric's observed half-width exceeds `--margin`. `parse_coverage_gap` and `cwe_not_covered` samples are excluded from every denominator.

### `stability`

Computes mean, sample standard deviation, min/max, and coefficient of variation (CV) per numeric column of a repeated-measurement CSV (e.g. `eval/benchmark_data.csv`). Non-numeric columns are skipped.

```text
python3 eval/harness.py stability --csv <measurements.csv> [--cv-threshold 5.0] [--format markdown|json] [--out <path>] [--fail-on-unstable]
```

### `probes`

Runs the 60-probe frontend taint-fidelity gate across Python, JavaScript, and Go (`tests/fixtures/probes/`).

```text
python3 eval/harness.py probes [--flowscope-bin <path>] [--probes-dir <dir>] [--baseline <path>] [--language <langs>] [--format markdown|json] [--out <path>] [--check | --update-baseline]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--flowscope-bin <path>` | `target/release/flowscope` | Path to compiled `flowscope` binary. |
| `--probes-dir <dir>` | `tests/fixtures/probes` | Directory containing language probe fixtures. |
| `--baseline <path>` | `tests/fixtures/probes/baseline.json` | Committed probe baseline JSON. |
| `--language <langs>` | all | Comma-separated language filter (`python,javascript,go`). |
| `--format <fmt>` | `markdown` | `markdown` or `json`. |
| `--out <path>` | stdout | Write output to a file. |
| `--check` | off | Exit `1` if any baseline-passing probe regresses. |
| `--update-baseline` | off | Rewrite the committed baseline JSON from the current run. |

### `bench-summary`

Generates or verifies the deterministic synth-corpus summary (`eval/results/bench-summary.json`) against the pinned private `bsommers/synth` corpus.

```text
python3 eval/harness.py bench-summary [--flowscope-bin <path>] [--languages <csv>] [--corpus-dir <dir>] [--out <path>] [--check]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--flowscope-bin <path>` | `target/release/flowscope` | Path to compiled `flowscope` binary. |
| `--languages <csv>` | `python,javascript,typescript,go` | Comma-separated languages to evaluate. |
| `--corpus-dir <dir>` | `tests/fixtures/synth/corpus` | Path to the synth corpus directory. |
| `--out <path>` | `eval/results/bench-summary.json` | Output path for summary JSON. |
| `--check` | off | Exit `1` if freshly computed metrics drift from `--out`. |

### `bench-render`

Renders generated `bench:begin` / `bench:end` blocks in `README.md` and `docs/BENCHMARK_REPORT.md` from `eval/results/bench-summary.json`, or checks for drift.

```text
python3 eval/harness.py bench-render [--summary <path>] [--root <dir>] (--write | --check)
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--summary <path>` | `eval/results/bench-summary.json` | Summary JSON input. |
| `--root <dir>` | `.` | Repository root containing target Markdown files. |
| `--write` | — | Rewrite generated marker blocks in place. |
| `--check` | — | Exit `1` if any generated block differs from `--summary`. |

### `check-claims`

Scans `README.md`, `eval/README.md`, `.planning/CHECKPOINT.md`, and `docs/**/*.md` for unqualified benchmark claims (unlabelled synthetic-smoke datasets or unqualified 100% figures).

```text
python3 eval/harness.py check-claims [--root <dir>] [--format text|json]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--root <dir>` | `.` | Repository root to scan. |
| `--format <fmt>` | `text` | `text` or `json`. |

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Analysis or gate completed cleanly with no regression, drift, or violation. |
| `1` | Regression (`probes --check`), drift (`bench-summary --check` / `bench-render --check`), unqualified claim (`check-claims`), unreadable/malformed input, or `--fail-on-underpowered` / `--fail-on-unstable` tripped. |
| `2` | Cannot run (missing binary/corpus/file) or invalid CLI arguments (`argparse`). |

### Examples

```bash
python3 eval/harness.py power --report eval/results/diversevul-sample-v1__flowscope-0.2.0__2026-09-08T23-40-17.json
python3 eval/harness.py power --report report.json --format json --out power.json --fail-on-underpowered
python3 eval/harness.py stability --csv eval/benchmark_data.csv --cv-threshold 5.0
python3 eval/harness.py probes --check
python3 eval/harness.py bench-summary --check
python3 eval/harness.py bench-render --check
python3 eval/harness.py check-claims --root .
```
