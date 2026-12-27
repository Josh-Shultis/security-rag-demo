"""Compare the demo's existing search modes on a fixed fictional corpus."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import store
from .demo import demo_environment, require


DOCUMENTS = {
    "bakery-hours.txt": "Alder Bakery opens at 7 a.m. on Saturdays.",
    "library-returns.txt": "Clover Library accepts returns at the north book drop.",
    "garden-watering.txt": "Willow Garden waters seedlings on Tuesdays.",
    "garden-tools.txt": "Willow Garden lends hand trowels from the tool shed.",
    "pool-schedule.txt": "Harbor Pool holds lap swimming at noon on Fridays.",
}
CASES = {
    "bakery-hours": ("Alder Bakery", "bakery-hours.txt"),
    "book-drop": ("north book drop", "library-returns.txt"),
    "garden-watering": ("Willow Garden seedlings Tuesdays", "garden-watering.txt"),
    "garden-tools": ("Willow Garden trowels shed", "garden-tools.txt"),
    "lap-swimming": ("lap swimming", "pool-schedule.txt"),
    "unrelated": ("volcano seismograph", None),
    "related-but-unanswered": ("Willow Garden admission price", None),
}
CASE_ID = "BENCH-ORDINARY"
TOP_K = 3


def run_benchmark() -> dict:
    with TemporaryDirectory(prefix="security-rag-benchmark-") as directory:
        root = Path(directory).resolve()
        with demo_environment(root):
            store.init_project(root)
            store.init_case(CASE_ID, title="Fictional ordinary documents")
            corpus = root / "cases" / CASE_ID / "raw"
            for name, content in DOCUMENTS.items():
                source = corpus / name
                source.write_text(content + "\n", encoding="utf-8")
                record = store.ingest_path(str(source), CASE_ID)[0]
                require(record["status"] == "ingested", f"benchmark ingested {name}")

            results = []
            for label, (query, expected) in CASES.items():
                actual = {}
                for mode in ("exact", "hybrid"):
                    rows = store.search(query, case_id=CASE_ID, limit=TOP_K, mode=mode)
                    actual[mode] = [
                        Path(row["source_path"]).relative_to(corpus).as_posix()
                        for row in rows
                    ]
                results.append({
                    "case": label,
                    "query": query,
                    "expected_source": expected,
                    "actual_sources": actual,
                })

    known = [row for row in results if row["expected_source"] is not None]
    unknown = [row for row in results if row["expected_source"] is None]
    scores = {}
    for mode in ("exact", "hybrid"):
        scores[mode] = {
            "known_answer_hit_at_1": {
                "hits": sum(row["actual_sources"][mode][:1] == [row["expected_source"]] for row in known),
                "total": len(known),
            },
            "known_answer_hit_at_3": {
                "hits": sum(row["expected_source"] in row["actual_sources"][mode] for row in known),
                "total": len(known),
            },
            "no_result_correct_empty": {
                "hits": sum(not row["actual_sources"][mode] for row in unknown),
                "total": len(unknown),
            },
        }
    return {
        "document_count": len(DOCUMENTS),
        "baseline": "exact",
        "candidate": "hybrid (demo default)",
        "scores": scores,
        "queries": results,
    }


def main() -> int:
    print(json.dumps(run_benchmark(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
