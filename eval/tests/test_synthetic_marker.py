"""Completeness test for `eval/data/SYNTHETIC_SMOKE_DATA.json`."""

import json
import os


def test_synthetic_smoke_marker_covers_all_jsonl_files():
    data_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data",
    )
    marker_path = os.path.join(data_dir, "SYNTHETIC_SMOKE_DATA.json")
    readme_path = os.path.join(data_dir, "README.md")

    with open(marker_path, "r", encoding="utf-8") as f:
        marker = json.load(f)

    assert marker["synthetic"] is True
    listed = set(marker["files"])
    on_disk = {fn for fn in os.listdir(data_dir) if fn.endswith(".jsonl")}
    assert listed == on_disk

    expected_count = marker["record_count"]
    for fn in sorted(listed):
        full = os.path.join(data_dir, fn)
        assert os.path.isfile(full)
        with open(full, "r", encoding="utf-8") as f:
            count = sum(1 for _ in f)
        assert count == expected_count, f"{fn}: {count} != {expected_count}"

    with open(readme_path, "r", encoding="utf-8") as f:
        readme_text = f.read().lower()
    assert "synthetic" in readme_text
