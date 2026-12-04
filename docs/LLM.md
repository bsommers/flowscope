# Opt-in LLM layer

`flowscope scan` does not call a model. The taint engine stays local and air-gapped (Principle IV). Verdicts, spec mining, semantic authorization detection, and false-positive triage run only when you invoke `flowscope llm`. When the layer is off, `flowscope scan` SARIF output is bit-identical (optional result `properties` are omitted).

## What leaves the machine

| Provider | Where the prompt goes |
| :--- | :--- |
| `ollama` (the default) | The host in `OLLAMA_HOST`, which defaults to `http://localhost:11434`. Nothing is sent to a vendor. |
| `mock` | Nowhere. The process answers from a fixed offline response. |
| `openai`, `anthropic`, `gemini` | That vendor's API. The finding text and the code context in the prompt leave the machine. |

Pick a hosted provider only when you mean to send that text. The command prints a warning on stderr before it does. `flowscope fix --ai` and `flowscope pr --ai` are the same choice: they stay off unless you pass `--ai`, and the provider you name is the one that receives the remediation prompt.

## Cache

Entries are stored under `.flowscope/llm-cache`, or `FLOWSCOPE_LLM_CACHE_DIR` when that variable is set. The key is the kind, finding/slice identifier, code context, model id, and prompt version (`verdict-v1`, `mine-v1`, `semantic-v1`, or `triage-v1`).

A repeat run with the same values reads the cache and does not call the provider. Changing the model or the prompt version is a miss. A failed request is not stored.

## Spec mining

```bash
flowscope llm mine --library path/to/lib --out ./mined-specs --provider ollama
```

The miner reads the library through the Tree-sitter IR. A proposed source, sink, sanitizer, or propagator is kept only when its call or parameter was in that IR. Names the model invents are dropped. The file is a framework-model YAML draft. Its first lines include:

```yaml
# flowscope-mined-unreviewed: true
```

The rule loader skips any file that still has that marker, including a file under `.flowscope/models`. Passing the draft as `--model` is an error. After you review the YAML, delete the marker line and commit the file into a rule pack (`.flowscope/models/` or a `rules/` directory you pass explicitly). Until that commit, scans do not use the mined rules.

## Verdicts

```bash
flowscope llm verdict --finding CWE-089:app.py:12 --context app.py --provider ollama
```

The JSON result includes `verdict` (`true_positive`, `false_positive`, or `uncertain`), `rationale`, `model`, `prompt_version`, `cache_key`, and `from_cache`. This does not change SARIF.

## Semantic authorization detectors (`LLM-04`)

```bash
flowscope llm detect src/ --provider ollama --model qwen2.5-coder:7b --output auth.sarif.json
```

Slices functions using `remediation::context` and evaluates `CWE-862`, `CWE-863`, `CWE-306`, `CWE-287`, `CWE-269`, `CWE-352`, and `CWE-276` (selectable via `--cwes`). File paths are omitted from the prompt. Each SARIF result carries `properties["flowscope.llmSemantic"]` with `detector`, `rationale`, `model`, `promptVersion`, `cacheKey`, and `fromCache`.

Measured with local Ollama (`qwen2.5-coder:7b`) on the 14 Python authorization-family gold findings and 11 negative controls (with neutral filenames and `# GOLD:` markers stripped): **`9/14` (`0.6429`) detection rate** (`CWE-269` `2/2`, `CWE-276` `2/2`, `CWE-862` `2/2`, `CWE-287` `1/2`, `CWE-306` `1/2`, `CWE-352` `1/2`, `CWE-863` `0/2`), precision `0.2571`, file-level true negatives `4/11` (`MCC = -0.2584`), 100% cache hit on replay.

## Annotate-only false-positive triage (`LLM-05`)

```bash
flowscope llm triage --sarif scan.sarif --source-root . --provider ollama --model qwen2.5-coder:7b --output triaged.sarif.json
```

Reads each SARIF result, extracts `±15` lines around the finding via `remediation::context` alongside `codeFlows` trace steps, and writes `properties["flowscope.llmTriage"]` (`verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, `fromCache`). Findings are **never** deleted from SARIF.

Measured with local Ollama (`qwen2.5-coder:7b`) on the Phase 7 real-CVE feasibility sample (`n=6`, `sample_size_too_small_for_headline: true`): baseline precision `0.1667` / recall `0.3333` / MCC `-0.5000` vs triaged scoring view (excluding `false_positive` verdicts) precision `0.1818` (`+0.0151` gain) / recall `0.3333` (`0.0000` loss) / MCC `-0.4848` (`+0.0152`), 100% annotate-only and cache replay verified.
