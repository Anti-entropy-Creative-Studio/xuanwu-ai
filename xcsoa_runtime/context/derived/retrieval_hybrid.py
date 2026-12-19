"""Bounded candidate fusion for F0, evaluated before any default changes.

The committed product ranking is the W1..W7 baseline: lexical rows first, then
exact-vector rows, distinct logical threads, first `limit`. Nothing here changes
that unless a caller explicitly selects another strategy, and the alternative is
only adopted after a measured comparison (`tests/r3_m5_*` benchmark evidence).

Two strategies, both bounded:

* `LEXICAL_THEN_EXACT_VECTOR_DISTINCT_THREAD` — the untouched baseline. It is
  reproduced exactly so an A/B run compares one variable, not two.
* `THREAD_DIVERSIFIED_LEXICAL_DENSE_RRF_V1` — reciprocal-rank fusion over the
  two channels' chunk rankings, then a per-thread cap so one long thread cannot
  occupy every output slot.

`rrf_score` and the thread cap are pure functions of the candidate rows: no
randomness, no clock, no model, no storage access.
"""
RANKING_LEXICAL_THEN_DENSE = "LEXICAL_THEN_EXACT_VECTOR_DISTINCT_THREAD"
RANKING_THREAD_DIVERSIFIED = "THREAD_DIVERSIFIED_LEXICAL_DENSE_RRF_V1"

RANKING_STRATEGIES = (RANKING_LEXICAL_THEN_DENSE, RANKING_THREAD_DIVERSIFIED)

# Bounded depth: never let an experimental strategy turn Top-K into a scan.
MAX_CANDIDATE_DEPTH = 50
DEFAULT_DEPTH_FACTOR = 4
DEFAULT_RRF_K = 60
DEFAULT_PER_THREAD_CAP = 2


def candidate_depth(limit, *, factor=DEFAULT_DEPTH_FACTOR):
    """How many rows a diversified run may look at for `limit` output slots."""
    if type(limit) is not int or limit < 1:
        raise ValueError("CANDIDATE_LIMIT_INVALID")
    return min(max(limit * factor, limit), MAX_CANDIDATE_DEPTH)


def _row_key(row):
    return row["chunk_id"]


def rrf_scores(channels, *, k=DEFAULT_RRF_K):
    """Reciprocal rank fusion over ordered channel rankings of chunk ids.

    `channels` is a sequence of `(name, rows)`. A chunk appearing in both
    channels sums both contributions. Ties break on the first channel that saw
    the chunk, then on the chunk id, so the order is deterministic.
    """
    if type(k) is not int or k < 1:
        raise ValueError("RRF_K_INVALID")
    scores, first_seen, by_key = {}, {}, {}
    for index, (name, rows) in enumerate(channels):
        seen = set()
        for position, row in enumerate(rows, start=1):
            key = _row_key(row)
            if key in seen:
                # A channel cannot legitimately rank the same chunk twice; if a
                # caller hands us that, count it once at its best position.
                continue
            seen.add(key)
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + position)
            first_seen.setdefault(key, index)
            by_key.setdefault(key, row)
    ordered = sorted(scores, key=lambda key: (-scores[key], first_seen[key], key))
    return ordered, by_key, scores


def thread_diversified(channels, *, thread_of, limit, rr_k=DEFAULT_RRF_K,
                       per_thread_cap=DEFAULT_PER_THREAD_CAP):
    """RRF order with a per-thread cap, then a second pass to fill the slots.

    Output length is `min(limit, rows that fit the cap)`. Rows dropped by the
    cap are counted in `cap_skipped` rather than silently refilling the output
    with the same thread; a caller that wants them can raise the cap.
    """
    if type(limit) is not int or limit < 1:
        raise ValueError("CANDIDATE_LIMIT_INVALID")
    if type(per_thread_cap) is not int or per_thread_cap < 1:
        raise ValueError("PER_THREAD_CAP_INVALID")
    ordered, by_key, scores = rrf_scores(channels, k=rr_k)
    selected = []
    counts = {}
    skipped = 0
    for key in ordered:
        if len(selected) >= limit:
            break
        row = by_key[key]
        thread = thread_of(row)
        if thread is None:
            thread = "source:" + row["source_ref"]
        used = counts.get(thread, 0)
        if used >= per_thread_cap:
            # Already represented at the cap: keep it out of the output instead
            # of refilling the slot with the same thread. Losing a duplicate
            # row is honest; claiming breadth we do not have is not.
            skipped += 1
            continue
        counts[thread] = used + 1
        selected.append(row)
    trace = dict(strategy=RANKING_THREAD_DIVERSIFIED,
                 rrf_k=rr_k, per_thread_cap=per_thread_cap,
                 candidates=len(ordered), cap_skipped=skipped,
                 per_thread_counts=counts,
                 top_rrf=scores[ordered[0]] if ordered else None)
    return selected, trace


def baseline(lexical_rows, dense_rows, *, limit):
    """The untouched W1..W7 concatenation, reproduced verbatim.

    The historical path never truncated the concatenation before thread
    deduplication: both channels were already store-limited, so up to twice
    `limit` rows reached F0 and the caller applied its own cap. `limit` is
    accepted for symmetry with the diversified strategy and does not slice.
    """
    rows = list(lexical_rows) + list(dense_rows)
    trace = dict(strategy=RANKING_LEXICAL_THEN_DENSE,
                 per_thread_counts={}, candidates=len(rows), top_rrf=None)
    return rows, trace


def distinct_threads(rows, *, thread_of):
    """Ordered distinct logical threads; the only shape F0 ever returned."""
    seen, threads = set(), []
    for row in rows:
        thread = thread_of(row)
        if thread is None or thread in seen:
            continue
        seen.add(thread)
        threads.append(thread)
    return threads


def fuse_four_channel_rrf(
    lexical_rows,
    dense_rows,
    workspace_rows,
    ltm_rows,
    *,
    thread_of,
    limit,
    rr_k=DEFAULT_RRF_K,
    per_thread_cap=DEFAULT_PER_THREAD_CAP,
):
    """WP-44.0-5: Bounded 4-channel RRF reusing `thread_diversified` (`k=60`, `cap=2`, `depth<=50`)."""
    channels = (
        ("lexical_fts", list(lexical_rows or ())[:MAX_CANDIDATE_DEPTH]),
        ("dense_f0_768d", list(dense_rows or ())[:MAX_CANDIDATE_DEPTH]),
        ("workspace_epoch_hl_cbr", list(workspace_rows or ())[:MAX_CANDIDATE_DEPTH]),
        ("l5_ltm_facets", list(ltm_rows or ())[:MAX_CANDIDATE_DEPTH]),
    )
    selected, trace = thread_diversified(
        channels,
        thread_of=thread_of,
        limit=max(1, int(limit)),
        rr_k=rr_k,
        per_thread_cap=per_thread_cap,
    )
    trace["channel_counts"] = {name: len(rows) for name, rows in channels}
    return selected, trace
