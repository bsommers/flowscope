# Third-Party Notices — Real-World CVE Ground Truth (Phase 7, TRUTH-01)

Every file under `fixtures/<language>/{vuln,fix}/<entry-id>/` is the **unmodified** content of
one upstream file at one pinned commit, fetched over `https://raw.githubusercontent.com` (no
history, no other files from the same repository — "do not vendor whole upstream repositories").
Each is reproducible from `manifest.json` + `fetch.py`; see that script before assuming a
fixture is stale.

A permissive licence was confirmed for every upstream repository below (via each repo's GitHub
`license` API / `LICENSE` file) **before** any file was copied, per TRUTH-01's "confirm licence
before copying any file." No entry here required withholding the payload (contrast: a
copyleft/unclear-licence dataset would record only the pin + fetch script, per TRUTH-01).

| Entry id | Upstream repository | Licence | Licence source |
|---|---|---|---|
| `python-cpython-mailcap-cve-2015-20107` | https://github.com/python/cpython | PSF License Agreement (PSF-2.0), permissive | https://github.com/python/cpython/blob/main/LICENSE |
| `go-gogs-repo-cve-2017-14621` | https://github.com/gogs/gogs | MIT | https://github.com/gogs/gogs/blob/main/LICENSE (GitHub `license` API: `mit`) |
| `js-node-tar-cve-2018-20834` | https://github.com/npm/node-tar | Blue Oak Model License 1.0.0 (BlueOak-1.0.0), permissive | https://github.com/npm/node-tar/blob/main/LICENSE |
| `js-node-growl-cve-2017-16042` | https://github.com/tj/node-growl | MIT | `package.json` `"license": "MIT"` |
| `ts-logkitty-cve-2020-8149` | https://github.com/zamotany/logkitty | MIT | https://github.com/zamotany/logkitty/blob/master/LICENSE (GitHub `license` API: `mit`) |
| `ts-fs-git-cve-2017-16087` | https://github.com/vvakame/fs-git | MIT | https://github.com/vvakame/fs-git/blob/master/LICENSE (GitHub `license` API: `mit`) |

The CVE/commit/CWE/file/line metadata for the four `js-*`/`ts-*` entries was sourced from the
`ossf-cve-benchmark/ossf-cve-benchmark` GitHub repository (MIT licensed), not fabricated —
`CVEs/<CVE-ID>.json`'s own `prePatch.commit`/`postPatch.commit`/`prePatch.weaknesses[].location`/
`CWEs` fields were copied verbatim into `manifest.json`. That repository is metadata-only (it
does not itself vendor the vulnerable source); we independently fetched and license-checked the
one file each entry names from the *referenced* repository above.

No file in this directory was edited after fetching: line numbers in `manifest.json` match the
fetched file exactly, which is what the flow-aware matcher (TRUTH-02) scores against.
