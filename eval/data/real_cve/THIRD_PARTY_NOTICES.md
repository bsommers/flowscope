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
| `python-aiohttp-static-cve-2024-23334` | https://github.com/aio-libs/aiohttp | Apache-2.0 | https://github.com/aio-libs/aiohttp/blob/master/LICENSE.txt |
| `python-werkzeug-safejoin-cve-2024-49766` | https://github.com/pallets/werkzeug | BSD-3-Clause | https://github.com/pallets/werkzeug/blob/main/LICENSE.txt |
| `python-tornado-redirect-cve-2026-116578` | https://github.com/tornadoweb/tornado | Apache-2.0 | https://github.com/tornadoweb/tornado/blob/master/LICENSE |
| `python-ait-gui-tlm-cve-2026-77309` | https://github.com/NASA-AMMOS/AIT-GUI | MIT | https://github.com/NASA-AMMOS/AIT-GUI/blob/master/LICENSE |
| `python-flyto-core-slack-cve-2026-77316` | https://github.com/flytohub/flyto-core | Apache-2.0 | https://github.com/flytohub/flyto-core/blob/main/LICENSE |
| `go-gogs-repo-cve-2017-14621` | https://github.com/gogs/gogs | MIT | https://github.com/gogs/gogs/blob/main/LICENSE (GitHub `license` API: `mit`) |
| `go-kubeflow-pipelines-ssrf-cve-2026-88983` | https://github.com/kubeflow/pipelines | Apache-2.0 | https://github.com/kubeflow/pipelines/blob/master/LICENSE |
| `go-kubeflow-pipelines-sqli-cve-2026-88985` | https://github.com/kubeflow/pipelines | Apache-2.0 | https://github.com/kubeflow/pipelines/blob/master/LICENSE |
| `go-ddev-archive-cve-2026-108262` | https://github.com/ddev/ddev | Apache-2.0 | https://github.com/ddev/ddev/blob/main/LICENSE |
| `go-zzet-gortex-cve-2026-62964` | https://github.com/zzet/gortex | Apache-2.0 | https://github.com/zzet/gortex/blob/main/LICENSE |
| `go-sqlite-mcp-query-cve-2026-130008` | https://github.com/StacklokLabs/sqlite-mcp | Apache-2.0 | https://github.com/StacklokLabs/sqlite-mcp/blob/main/LICENSE |
| `js-node-tar-cve-2018-20834` | https://github.com/npm/node-tar | Blue Oak Model License 1.0.0 (BlueOak-1.0.0), permissive | https://github.com/npm/node-tar/blob/main/LICENSE |
| `js-node-growl-cve-2017-16042` | https://github.com/tj/node-growl | MIT | `package.json` `"license": "MIT"` |
| `js-windows-cpu-cve-2017-1000219` | https://github.com/KyleRoss/windows-cpu | MIT | https://github.com/KyleRoss/windows-cpu/blob/master/LICENSE |
| `js-hostr-cve-2017-16029` | https://github.com/henrytseng/hostr | MIT | https://github.com/henrytseng/hostr/blob/master/LICENSE |
| `js-pidusage-cve-2017-16034` | https://github.com/soyuka/pidusage | MIT | https://github.com/soyuka/pidusage/blob/master/LICENSE |
| `js-html-janitor-cve-2017-0931` | https://github.com/guardian/html-janitor | Apache-2.0 | https://github.com/guardian/html-janitor/blob/master/LICENSE |
| `ts-logkitty-cve-2020-8149` | https://github.com/zamotany/logkitty | MIT | https://github.com/zamotany/logkitty/blob/master/LICENSE (GitHub `license` API: `mit`) |
| `ts-fs-git-cve-2017-16087` | https://github.com/vvakame/fs-git | MIT | https://github.com/vvakame/fs-git/blob/master/LICENSE (GitHub `license` API: `mit`) |
| `ts-devalue-cve-2019-13506` | https://github.com/Rich-Harris/devalue | MIT | https://github.com/sveltejs/devalue/blob/main/LICENSE |
| `ts-status-board-cve-2019-15478` | https://github.com/jameswlane/status-board | MIT | https://github.com/status-board/status-board/blob/master/LICENSE |
| `ts-ant-design-pro-cve-2019-18350` | https://github.com/ant-design/ant-design-pro | MIT | https://github.com/ant-design/ant-design-pro/blob/master/LICENSE |
| `ts-confinit-cve-2020-7638` | https://github.com/davideicardi/confinit | MIT | https://github.com/davideicardi/confinit/blob/master/LICENSE |

The CVE/commit/CWE/file/line metadata for the `js-*`/`ts-*` entries was sourced from the
`ossf-cve-benchmark/ossf-cve-benchmark` GitHub repository (MIT licensed), not fabricated —
`CVEs/<CVE-ID>.json`'s own `prePatch.commit`/`postPatch.commit`/`prePatch.weaknesses[].location`/
`CWEs` fields were copied verbatim into `manifest.json`. That repository is metadata-only (it
does not itself vendor the vulnerable source); we independently fetched and license-checked the
one file each entry names from the *referenced* repository above.

No file in this directory was edited after fetching: line numbers in `manifest.json` match the
fetched file exactly, which is what the flow-aware matcher (TRUTH-02) scores against.
