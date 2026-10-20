# Corpus Taxonomy

Authoritative source for which CWE Top 25 classes apply to which language, how many vulnerable
variants each class requires, and why any class is omitted for a language. Every
`corpus/<language>/cwe-<id>-<slug>/` directory name and variant count derives from this table.
See [research.md #1](../specs/001-java-go-python-corpus/research.md) (taxonomy edition) and
[research.md #4](../specs/001-java-go-python-corpus/research.md) (variant strategy).

**Edition**: CWE Top 25 Most Dangerous Software Weaknesses, 2023 (MITRE/CISA).

**Variant rule**: every applicable class requires exactly 2 vulnerable variants, plus 1 negative
sample, unless `needs_3rd_variant = yes`, in which case it requires exactly 3 vulnerable variants.

| CWE | Slug | Name | Java | Go | Python | needs_3rd_variant | Omission reason |
|---|---|---|---|---|---|---|---|
| CWE-787 | out-of-bounds-write | Out-of-bounds Write | omitted | omitted | omitted | — | No idiomatic equivalent in memory-managed runtimes; bounds violations throw/panic rather than corrupt memory. |
| CWE-079 | cross-site-scripting | Cross-Site Scripting | yes | yes | yes | yes | |
| CWE-089 | sql-injection | SQL Injection | yes | yes | yes | yes | |
| CWE-416 | use-after-free | Use After Free | omitted | omitted | omitted | — | Garbage-collected languages have no manual free; class doesn't apply. |
| CWE-078 | os-command-injection | OS Command Injection | yes | yes | yes | yes | |
| CWE-020 | improper-input-validation | Improper Input Validation | yes | yes | yes | no | |
| CWE-125 | out-of-bounds-read | Out-of-bounds Read | omitted | omitted | omitted | — | Bounds-checked collections throw/panic rather than allow an OOB read. |
| CWE-022 | path-traversal | Path Traversal | yes | yes | yes | no | |
| CWE-352 | csrf | Cross-Site Request Forgery | yes | yes | yes | no | |
| CWE-434 | unrestricted-file-upload | Unrestricted Upload of File with Dangerous Type | yes | yes | yes | no | |
| CWE-862 | missing-authorization | Missing Authorization | yes | yes | yes | no | |
| CWE-476 | null-pointer-dereference | NULL Pointer Dereference | yes | yes | omitted | no | Python's `None`-attribute errors aren't a canonical SAST-rule target the way Java NPE / Go nil-deref are. |
| CWE-287 | improper-authentication | Improper Authentication | yes | yes | yes | no | |
| CWE-190 | integer-overflow | Integer Overflow or Wraparound | yes | yes | omitted | no | Python ints are arbitrary-precision; silent fixed-width wraparound doesn't occur. |
| CWE-502 | deserialization-of-untrusted-data | Deserialization of Untrusted Data | yes | yes | yes | no | |
| CWE-077 | command-injection-general | Command Injection (general) | omitted | omitted | omitted | — | Subsumed by CWE-078's OS-command-injection samples in this corpus; not duplicated separately. |
| CWE-119 | memory-buffer-bounds | Improper Restriction of Operations within Memory Buffer Bounds | omitted | omitted | omitted | — | Parent category of CWE-787/125; memory-unsafe-only, no idiomatic equivalent. |
| CWE-798 | hardcoded-credentials | Use of Hard-coded Credentials | yes | yes | yes | no | |
| CWE-918 | ssrf | Server-Side Request Forgery | yes | yes | yes | no | |
| CWE-306 | missing-authentication-critical-function | Missing Authentication for Critical Function | yes | yes | yes | no | |
| CWE-362 | race-condition | Race Condition (Concurrent Execution, Improper Synchronization) | yes | yes | omitted | no | No canonical static-analysis rule for this in mainstream Python SAST tools (e.g. Bandit has no such check), unlike Java/Go. |
| CWE-269 | improper-privilege-management | Improper Privilege Management | yes | yes | yes | no | |
| CWE-094 | code-injection | Code Injection | yes | yes | yes | no | |
| CWE-863 | incorrect-authorization | Incorrect Authorization | yes | yes | yes | no | |
| CWE-276 | incorrect-default-permissions | Incorrect Default Permissions | yes | yes | yes | no | |

**Totals**: Java 20 applicable classes, Go 20, Python 17 (57 total). Three CWEs are flagged
`needs_3rd_variant: yes` — CWE-079, CWE-089, CWE-078 — each applicable in all 3 languages, so 9
of the 57 class-instances require 3 vulnerable variants; the remaining 48 require 2.
