# Contract Addendum: Function Summary Cache File (Phase 3)

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`

Extends `specs/004-intrafile-function-summaries/contracts/summary-cache-schema.md` — read that
document first. Everything there is unchanged except the two items below.

## Cache key now includes the function's file path (research.md #4)

Phase 2's `<cache_key>` hashed the function's own parsed shape, its `cwe_id`, and its callees'
cache keys — never the function's own file path, because Phase 2 only ever cached one file's
functions at a time. This phase caches functions from every scanned file in one shared table, so
two different files that happen to define a structurally identical function (same name, same
body, same callee keys) would otherwise collide on the same cache key. The underlying boolean
facts would still be correct (identical shape really does mean identical facts), but the cached
entry's stored path templates carry each step's originating file/function
(`data-model.md`'s `CodeFlowStep` extension) — reusing one function's cached template to answer
for a different, unrelated function of the same shape would silently mislabel those steps.

**Fix**: the function's own file path (relative to the scan root, for stability across different
absolute working directories) is now a required additional input to the cache-key hash, alongside
the existing inputs. No JSON shape change — this only affects which key a given entry is stored
under, not the shape of an entry itself.

## Each stored entry now also carries `file` (new field)

```json
{
  "cache_version": 1,
  "summaries": {
    "<cache_key>": {
      "function_name": "validate_and_forward",
      "file": "pkg/utils.py",
      "cwe_id": "CWE-078",
      "param_reaches_sink": { "user_input": true, "config": false },
      "param_reaches_return": { "user_input": false, "config": false },
      "sink_path_template": [
        { "file": "pkg/utils.py", "function": "validate_and_forward", "line": 12, "message": "source: parameter 'user_input'" },
        { "file": "pkg/utils.py", "function": "validate_and_forward", "line": 14, "message": "sink: os.system(cmd)" }
      ],
      "return_path_template": []
    }
  }
}
```

- `file`: the path (relative to the scan root) of the file that defines this function — new at
  the entry level, alongside the existing `function_name`/`cwe_id`. Not itself part of what makes
  the key unique (the hash already covers that) — carried for the same reason `function_name`
  already was: so a human or tool inspecting the cache file directly doesn't have to reverse the
  opaque hash to know what an entry is for.
- Each `sink_path_template`/`return_path_template` step gains `file`, matching `CodeFlowStep`'s
  Phase 3 extension (`data-model.md`) — a template step already knows which function it's in
  (Phase 2); it now also knows which file, since a template can span more than one file once
  cross-file composition is in play.

## Load/write behavior

Unchanged from Phase 2's contract: a missing file, a `cache_version` mismatch, or invalid JSON are
still all a clean, full cache miss; the file is still rewritten in full at the end of a successful
scan, containing only entries relevant to the current scan's function set (now spanning every
scanned file, not one). `cache_version` is bumped from `1` in this phase specifically because the
key-derivation input changed (adding the file path) — an old-shape entry's key would never match a
newly-computed key anyway even without a version bump, but bumping it makes that explicit and lets
the loader skip attempting to parse old-shape entries it can't use, rather than loading them only
to find every lookup misses.
