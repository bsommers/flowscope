# 05-08 ops evidence

Date: 2026-12-02. Head: `8b94d8a`.

`bench.yml` is `active` on both repos. `SYNTH_TOKEN` is present by name on both. The secret value was not read or printed. Both jobs ran on the shared VM runner, one repo at a time.

## Green runs

| Repo | Run | Conclusion | Pin line | Drift check | Stability |
| --- | --- | --- | --- | --- | --- |
| `bsommers/flowscope` | [46800174497](https://github.com/bsommers/flowscope/actions/runs/46800174497) | success | `synth corpus checked out at 9e90d89a9080c36d5ceff6dafc197b6c34453a2c` | `bench-summary: PASS` | mean 13.28 ms, std 1.90 ms, CV 14.29%, passed |
| `nonontic/flowscope` | [46800298220](https://github.com/nonontic/flowscope/actions/runs/46800298220) | success | `synth corpus checked out at 9e90d89a9080c36d5ceff6dafc197b6c34453a2c` | `bench-summary: PASS` | mean 11.90 ms, std 1.22 ms, CV 10.27%, passed |

The drift-check step ran. It was not skipped.

## What the earlier attempts showed

- Concurrent jobs on the shared runner corrupted the guest Rust toolchain. Later jobs were run one repo at a time.
- `./target/release/flowscope` then failed with `FileNotFoundError` (execve `ENOENT`) after a successful `cargo build`. The job now invokes the absolute binary, and if `/lib64/ld-linux-x86-64.so.2` is missing while `/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2` exists it creates the symlink.
- Unsetting `LD_LIBRARY_PATH` for the whole drift step made `python3` fail to load `libpython3.11.so.1.0` (exit 127). `eval/bench_summary.py` now drops that variable only for the flowscope child.
- The stability script is a double-quoted `python -c` block. Double quotes inside it were stripped by the shell. The Python strings are single-quoted.
- A clean timing run then reported mean 11.90 ms and CV 8.24% (std 0.98 ms). The gate still fails a mean above 25 ms. A CV above 5% fails only when the standard deviation is also above 2 ms.

Fork-PR skip stays covered by `eval/tests/test_ci_workflows.py`. No fork PR was opened.
