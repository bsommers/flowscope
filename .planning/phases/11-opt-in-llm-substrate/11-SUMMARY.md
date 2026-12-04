# Phase 11 — Opt-in LLM Substrate & Spec Mining

`flowscope scan` does not call the layer. The entry points are `flowscope llm verdict` and `flowscope llm mine`.

- A verdict is cached by finding, code context, model id, and prompt version. A repeat run does not call the completer. Changing the model or the prompt version (`verdict-v1`) misses. A failed request is not stored.
- `create_completer` selects `ollama` beside `openai`, `anthropic`, and `gemini`. Ollama is the default and uses `OLLAMA_HOST` (default `http://localhost:11434`). Hosted providers send the prompt off the machine only when named. `docs/LLM.md` states that boundary. Principle IV for the scan engine is unchanged.
- `flowscope llm mine` reads a library through the Tree-sitter IR and writes framework-model YAML outside the rule pack. A proposed call or parameter is kept only when the IR observed it. The file starts with `flowscope-mined-unreviewed: true`. `load_rules` skips that file. `load_framework_model_file` rejects it. Discovery under `.flowscope/models` skips it until the marker is removed.

Phase 12 (semantic detectors and false-positive triage) is not in this change. Published bench numbers stay the Phase 9 all-params baseline.
