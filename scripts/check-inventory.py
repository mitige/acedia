#!/usr/bin/env python3
"""verify the declared upstream mapping without testing feature behavior itself."""
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parent.parent
inventory = json.loads((root / "docs/feature-inventory.json").read_text())
commit = inventory.get("upstream_commit")
assert commit == "e847595863762a17a5772f5601dc235c467f15b2", commit
rows = inventory["rows"]
assert inventory["subsystem_count"] == len(rows) == 142
assert len({row["id"] for row in rows}) == len(rows)
assert len({row["upstream"] for row in rows}) == len(rows)
for row in rows:
    for field in ("upstream", "behavior", "invariants", "integrations", "acedia"):
        assert row.get(field), (row["id"], field)
    if row["state"] == "implemented":
        assert (root / row["acedia"]).is_file(), row
        assert row["verification"], f"implemented row {row['id']} has no evidence"

llm_manifest = (root / "crates/acedia-llm/Cargo.toml").read_text()
assert "dsh" not in llm_manifest.lower()
for source in (root / "crates/acedia-llm/src").glob("*.rs"):
    text = source.read_text().lower()
    assert "dsh" not in text and "deepseek harness" not in text, source

completed = sum(row["state"] == "implemented" for row in rows)
present = sum(row["state"] != "planned" for row in rows)
print(f"inventory: 142 mapped; {present} destinations exist; {completed} rows marked implemented")
