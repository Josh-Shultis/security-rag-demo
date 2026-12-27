# Offline retrieval benchmark

Can the demo find the right source when the query wording changes? What does it return when the documents contain no answer?

Run `python -m security_rag.benchmark` after installing the demo. The runner builds a temporary index from [five fictional documents](../src/security_rag/benchmark.py) and prints each query, its expected source, and the ranked sources it actually retrieved. Exact search is the baseline. Hybrid search is the demo default and adds local term-weight matching.

| Metric | Exact baseline | Hybrid |
| --- | ---: | ---: |
| Correct source ranked first | 3/5 | 5/5 |
| Correct source in the first three results | 3/5 | 5/5 |
| No results when the corpus has no answer | 2/2 | 1/2 |

One row from the actual output shows where hybrid overreaches:

```json
{
  "case": "related-but-unanswered",
  "query": "Willow Garden admission price",
  "expected_source": null,
  "actual_sources": {
    "exact": [],
    "hybrid": [
      "garden-watering.txt",
      "garden-tools.txt"
    ]
  }
}
```

Hybrid found two garden sources because they share words with the query. Neither contains a price. A useful follow-up would measure whether an answer can abstain when retrieved sources lack the requested fact.

This is a hand-labeled, seven-query benchmark with one expected source per answerable query. It measures source retrieval on these documents. Answer generation, citation accuracy, and generalization to larger corpora were outside this run. Josh Shultis developed the source project. Codex implemented the benchmark and drafted this write-up.
