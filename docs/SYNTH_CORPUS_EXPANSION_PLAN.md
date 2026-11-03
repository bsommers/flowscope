# Synth Ground-Truth Corpus Expansion Plan: Statistical Power & Structural Diversity

**Target Repository**: `bsommers/synth` (and vendored `tests/fixtures/synth/` mirror)  
**Statistical Target**: $n_{\text{vuln}} \ge 39$ and $n_{\text{safe}} \ge 39$ per evaluated stratum (worst-case $p=0.5$ 95% Wilson score half-width $\le \pm 0.15$, MDE $\le 0.22$ at $\alpha=0.05, 1-\beta=0.80$)  
**Anti-Duplication Mandate**: Zero copy-paste or identifier-renamed duplicates. Every fixture MUST introduce a distinct **source-to-sink dataflow topology**, **API/driver sink**, **language construct**, or **sanitization/validation mechanism**.

---

## 1. Current Baseline & Sample Deficits

| Corpus Slice | CWEs | Current $n_{\text{vuln}}$ | Current $n_{\text{safe}}$ | Aggregate Status (to $n \ge 39$) | Per-CWE Deficit (to $n \ge 39$) |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `corpus/python` | 17 | 50 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/javascript` | 17 | 50 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/typescript` | 17 | 50 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/php` | 17 | 50 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/go` | 20 | 57 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/java` | 20 | 57 | 39 | **0 (Powered — Phase 1 Complete)** | ~36 vuln / ~36 safe per CWE |
| `corpus/csharp` | 20 | 57 | 39 | **0 (Powered)** | ~36 vuln / ~37 safe per CWE |
| `corpus/c`, `cpp`, `rust`, `zig` | 23 | 65 | 39–44 | **0 (Powered)** | ~36 vuln / ~37 safe per CWE |
| `corpus/solidity` | 10 | 39 | 39 | **0 (Powered — Phase 1 Complete)** | ~35 vuln / ~35 safe per CWE |
| Framework Mirrors (`python-flask`, `go-gin`, `java-spring`, `javascript-express`, `csharp-aspnet`) | 10 | 32 | 19 | **+7 vuln / +20 safe each (Phase 2)** | ~36 vuln / ~37 safe per CWE |

---

## 2. Structural Diversity Taxonomy (Anti-Copy Matrix)

Every new fixture added to `synth` must occupy a unique coordinate in the **5-Dimensional Structural Matrix**:

$$\text{Fixture Coordinate} = (\text{CWE}, \text{Ingress Source}, \text{Carrier / Propagation Hop}, \text{Sink / Driver API}, \text{Sanitizer / Guard Idiom})$$

### Dimension A: Ingress Source Diversity (Entrypoints & DTOs)
Instead of relying solely on bare function parameters, distribute sources across realistic application boundaries:
1. **HTTP Route & Query Bindings**: FastAPI `Query`/`Header`/`Cookie`, Flask `request.args`/`request.json`, Express `req.query`/`req.body`/`req.params`, Gin `c.Query`/`c.Param`/`c.ShouldBindJSON`, Spring `@RequestParam`/`@RequestBody`, ASP.NET `[FromQuery]`/`[FromBody]`.
2. **Typed DTO & Schema Deserialization**: Pydantic `BaseModel` fields, TypeScript `class-transformer` / Zod-parsed DTOs, Go struct JSON tags (`json:"..."`), Java records/POJOs, C# record DTOs.
3. **CLI & Environment Ingress**: Python `argparse.Namespace` / `click` options / `os.environ.get`, Go `flag.String` / `cobra.Command` / `os.Getenv`, Node `process.argv` / `process.env`.
4. **RPC & Event Consumers**: gRPC protobuf generated request message fields, GraphQL resolver `args`, Kafka/SQS/RabbitMQ event payload handlers, WebSocket frame handlers.

### Dimension B: Carrier & Container Flow Depth
Vary how tainted values travel from source to sink:
1. **Collection & Comprehension Transformers**:
   - Python: List/dict/set comprehensions (`[f(x) for x in tainted]`), generator expressions, `map()`/`filter()`, tuple unpacking (`a, *b = tainted`), `dict.get()` / `.setdefault()`.
   - JS/TS: `.map()`, `.reduce()`, `.flatMap()`, object/array destructuring (`const { cmd, ...rest } = req.body`), spread operators (`{ ...defaults, ...userInput }`), `Promise.all` chains.
   - Go: Slice append loops, map lookups (`m[key]`), channel send/receive (`ch <- tainted; v := <-ch`), `strings.Join` / `bytes.Buffer` / `strings.Builder`.
2. **Class, Struct & Lifecycle State Mutations**:
   - Constructor initialization (`self.query = user_input` in `__init__`, consumed in `.execute_report()`), `@property` getters/setters, builder pattern fluent chains (`.with_host(u).build().run()`), Go pointer-receiver struct field mutations (`s.target = req.URL; s.dispatch()`).
3. **Dynamic Dispatch & Polymorphism**:
   - Abstract Base Classes (`abc.ABC`) & `typing.Protocol` implementations in Python, Go structural interfaces (`type Executor interface { Run(string) error }`) with multiple concrete structs, TypeScript interface dispatch & strategy maps, Java/C# interface injection.
4. **Cross-File & Cross-Module Boundaries**:
   - Re-exported barrel modules (`__init__.py`, `index.ts`), helper packages, middleware-to-controller context propagation, callback/closure capture across modules.

### Dimension C: Ecosystem Sink Breadth (Per-CWE API Diversity)
Each CWE must test distinct stdlib and third-party library sinks rather than repeating a single sink call:

| CWE | Distinct Sink Families to Cover (Across Python, JS/TS, Go, Java, C#) |
| :--- | :--- |
| **CWE-020** (Input Validation / Resource Allocation) | Unbounded list/slice allocation (`[0] * n`, `make([]byte, n)`, `Buffer.allocUnsafe(n)`), unvalidated regex compilation (ReDoS `re.compile(user_pat)`), negative/overflow pagination offset/limit, unvalidated type/float conversion (`float(x)` NaN/Inf injection). |
| **CWE-022** (Path Traversal & Archive Slip) | File read/write (`open`, `pathlib.Path.read_text`, `fs.readFileSync`, `os.ReadFile`), archive extraction Zip-Slip (`tarfile.extractall`, `zipfile.extract`, `adm-zip`, `archive/tar` header `Name` join), `send_file` / `http.ServeFile` / `res.sendFile`. |
| **CWE-078** (OS Command Injection) | Shell strings (`os.system`, `subprocess.Popen(..., shell=True)`, `child_process.exec`, `exec.Command("sh", "-c", ...)`), argument injection (`git`/`tar`/`rsync`/`find` flag injection via leading `-` in `execFile`/`subprocess.run([bin, user_arg])`), `os.popen`, `pty.spawn`. |
| **CWE-079** (Cross-Site Scripting) | Direct HTML response (`flask.make_response`, `res.send`, `fmt.Fprintf(w, ...)`), template bypasses (`jinja2.Markup`, `|safe` filter, `mark_safe`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `document.write`, `html/template.HTML(untrusted)` type cast). |
| **CWE-089** (SQL & NoSQL Injection) | DB-API `cursor.execute` (`+`, `%`, `.format()`, `f""`), SQLAlchemy `text(f"...")` / `.filter(text(...))`, Django `.raw()` / `.extra()`, Go `db.Query` / `gorm.Raw`, JS `sequelize.query` / `knex.raw` / `pg.query`, MongoDB `$where` / operator injection (`{"$ne": null}`). |
| **CWE-094** (Code & Template Injection) | Dynamic code execution (`eval`, `exec`, `compile`, `new Function()`, `vm.runInNewContext`), SSTI (`jinja2.Template(user_str).render()`, `mako.template.Template`, `pug.render`, `ejs.render`), dynamic `importlib.import_module` / `require(user_mod)`. |
| **CWE-327 / 798 / 862 / 352** (Crypto, Auth, Secrets, CSRF) | Weak hashes/ciphers (`md5`, `sha1`, `DES`, `ECB` mode, `Math.random` for tokens), hardcoded JWT/API/private keys in config/headers, missing route auth decorators/middleware on state-mutating `POST`/`DELETE` handlers, `@csrf_exempt` on session-authenticated views. |
| **CWE-434** (Unrestricted File Upload) | Multipart filename direct write (`file.filename` to `open(..., "wb")`, `multer` `originalname` storage, `c.SaveUploadedFile`), double-extension bypass (`shell.php.jpg`), MIME-type trust without extension allowlist, executable `.svg`/`.html`/`.phar` upload to webroot. |
| **CWE-502** (Unsafe Deserialization & XXE) | Python `pickle.loads`, `yaml.load` (`Loader=yaml.Loader`), `shelve`, `marshal`, `jsonpickle.decode`; JS `node-serialize`, `js-yaml.load` (v3); Java `ObjectInputStream.readObject`, `XMLDecoder`, `XStream`; Go `gob` / unsafe YAML unmarshaling into `interface{}`; C# `BinaryFormatter`. |
| **CWE-918** (Server-Side Request Forgery) | `urllib.request.urlopen`, `requests.get`, `httpx.AsyncClient.get`, `aiohttp.ClientSession.get`, `fetch`, `axios.get`, `http.Get`, `http.NewRequest`, redirect-following SSRF, cloud metadata (`169.254.169.254`) via partial URL host interpolation (`f"https://{user_host}/api"`). |

### Dimension D: Meaningful Safe Counterparts (`safe_*` / `neg_*`)
Every safe fixture must exercise a **realistic defensive pattern** that challenges static analyzers to avoid false positives (testing precision, not dead code):
1. **Structural Parameterization**: Prepared statements (`cursor.execute("... WHERE id = %s", (uid,))`, `db.Query("... WHERE id = $1", uid)`), argument-array process execution (`subprocess.run(["ping", "-c", "1", host], shell=False)` with validated hostname).
2. **Context-Specific Sanitizers**: `shlex.quote`, `html.escape`, `bleach.clean`, `DOMPurify.sanitize`, `os.path.basename` + `os.path.realpath` prefix containment guard (`if not real.startswith(base + os.sep): raise`), `werkzeug.utils.secure_filename`, `yaml.safe_load`, `ast.literal_eval`, `hmac.compare_digest`.
3. **Type Coercion & Scalar Neutralization**: Casting untrusted input through `int(x)`, `uuid.UUID(x)`, `strconv.Atoi(x)`, ` parseInt(x, 10)` with `Number.isNaN` check, or enum/allowlist membership guards (`if action not in ALLOWED_ACTIONS: raise ValueError`).
4. **Control-Flow Guard Clauses**: Early-return / exception-raising bounds checks (`if size < 0 or size > MAX_SIZE: raise`), URL hostname allowlist parsing (` urllib.parse.urlparse(u).hostname in ALLOWED_HOSTS`), Python 3.12+ `tar.extractall(filter="data")`.
5. **Decoy / Non-Tainted Flows**: Constant/config-sourced strings flowing into sinks while untrusted parameters flow only into structured logging or safe response headers.

---

## 3. Phased Execution Roadmap

### Phase 1: Close Aggregate Safe-Sample Deficits in Core Languages (Immediate)
Bring all core language corpora to $n_{\text{safe}} \ge 39$ so whole-language precision, safe-code FP rate, and MCC have Wilson margins $\le \pm 0.15$:
- **`corpus/python` (+13 safe fixtures across 13 distinct CWEs)**:
  - Add 13 non-trivial safe fixtures using guard clauses, type coercion (`uuid.UUID`, `int`), `tarfile.extractall(filter="data")`, SQLAlchemy bound `.params()`, `yaml.safe_load`, `urllib.parse` allowlist validation, and `hmac.compare_digest` verification before deserialization.
- **`corpus/go` (+9 safe fixtures)** and **`corpus/java` (+9 safe fixtures)**:
  - Add parameterized SQL (`db.QueryRow` with `$1`, `PreparedStatement.setString`), `filepath.Clean` + `strings.HasPrefix` containment, `html/template` auto-escaping, `strconv.Atoi` neutralization, and `http.NewRequest` against fixed base URLs with `url.PathEscape`.
- **`corpus/typescript` (+4 safe fixtures)**, **`corpus/php` (+4 safe fixtures)**, **`corpus/javascript` (+2 safe fixtures)**:
  - Add Zod/type-predicate guards, `path.basename` + `path.resolve` prefix checks, `child_process.execFile` with fixed binary and allowlisted args, PDO `prepare`/`execute`, and `DOMPurify.sanitize`.
- **`corpus/solidity` (+7 vuln, +12 safe fixtures)**:
  - Expand across Checks-Effects-Interactions (CEI) reentrancy guards (`nonReentrant`), OpenZeppelin `Ownable2Step` / `AccessControl`, `SafeERC20` return-value checks, EIP-712 signature replay protection (nonce + chainId), and oracle manipulation time-weighted average price (TWAP) guards.

### Phase 2: Expand Framework Mirrors to $n_{\text{vuln}} \ge 39, n_{\text{safe}} \ge 39$
Each of `python-flask`, `go-gin`, `java-spring`, `javascript-express`, and `csharp-aspnet` currently has 32 vulnerable and 19 safe fixtures across 10 CWEs.
- Add **+7 vulnerable** and **+20 safe** fixtures per framework mirror (2 new safe variants per CWE + 1 new interprocedural/DTO-bound vulnerable variant across 7 CWEs).
- Specifically exercise **Phase 23 recall dimensions** in each framework:
  1. Route handler $\rightarrow$ DTO / request model binding $\rightarrow$ service class field mutation $\rightarrow$ repository sink.
  2. Route handler $\rightarrow$ interface / abstract strategy dispatch $\rightarrow$ concrete implementation sink.
  3. Middleware / decorator authentication & CSRF protection on safe counterparts.

### Phase 3: Deepen Per-CWE Strata for the 9 Core Polyglot Taint CWEs
Target `CWE-020`, `CWE-022`, `CWE-078`, `CWE-079`, `CWE-089`, `CWE-094`, `CWE-434`, `CWE-502`, and `CWE-918` across `python`, `javascript`, `typescript`, and `go`:
- Expand each CWE directory from 3–5 vulnerable / 1–3 safe fixtures toward paired structural matrices covering:
  - `vuln_01_direct_sink` / `safe_01_direct_sanitizer`
  - `vuln_02_collection_comprehension` / `safe_02_collection_element_cast`
  - `vuln_03_class_field_lifecycle` / `safe_03_constructor_guard_clause`
  - `vuln_04_interface_dynamic_dispatch` / `safe_04_safe_implementer_dispatch`
  - `vuln_05_dto_schema_entrypoint` / `safe_05_validated_dto_ validator`
  - `vuln_06_cross_file_reexport_chain` / `safe_06_cross_file_sanitizer_wrapper`
  - `vuln_07_closure_callback_capture` / `safe_07_allowlist_closure_guard`
  - `vuln_08_secondary_ecosystem_driver` / `safe_08_parameterized_driver_api`

---

## 4. Verification & Quality Gates for Every Added Fixture

1. **Syntactic & Compiler Validity**:
   - Every fixture must pass `scripts/audit_compilation.sh` (`py_compile`, `node --check`, `esbuild`/`tsc`, `gofmt`, `gcc -fsyntax-only`, `cargo check`, `zig ast-check`).
2. **AST Structural Uniqueness Check**:
   - Normalized AST structural hashes (ignoring identifier names and string literals) must not collide with any existing fixture in the same CWE directory.
3. **Gold Standard SARIF & `codeFlows` Ground Truth**:
   - Every `vuln_*` fixture must have an exact entry in `<lang>/gold.sarif.json` with source line, sink line, and multi-step `codeFlows` threadFlowLocations.
   - Every `safe_*` fixture must produce **zero** findings in `gold.sarif.json`.
4. **Statistical Power Verification**:
   - Re-run `python3 eval/harness.py power --margin 0.15 --fail-on-underpowered` and `flowscope compare --verify-recall` after each phase.
