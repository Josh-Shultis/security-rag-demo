from security_rag.benchmark import run_benchmark


def test_benchmark_reports_misses_and_unanswered_queries(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_RAG_ROOT", str(tmp_path))
    report = run_benchmark()

    assert not list(tmp_path.iterdir())
    assert report["document_count"] == 5
    assert len(report["queries"]) == 7
    assert report["scores"]["exact"]["known_answer_hit_at_1"] == {"hits": 3, "total": 5}
    assert report["scores"]["hybrid"]["known_answer_hit_at_1"] == {"hits": 5, "total": 5}
    assert report["scores"]["exact"]["no_result_correct_empty"] == {"hits": 2, "total": 2}
    assert report["scores"]["hybrid"]["no_result_correct_empty"] == {"hits": 1, "total": 2}
    unanswered = next(row for row in report["queries"] if row["case"] == "related-but-unanswered")
    assert unanswered["expected_source"] is None
    assert unanswered["actual_sources"] == {
        "exact": [],
        "hybrid": ["garden-watering.txt", "garden-tools.txt"],
    }
