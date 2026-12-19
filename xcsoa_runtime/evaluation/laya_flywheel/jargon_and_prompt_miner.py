"""Pure-CPU, zero-GPU statistical jargon/slang miner and stable prompt facet pattern miner."""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import math
import unicodedata
from typing import Any, Iterable

JARGON_CANDIDATES_SCHEMA = "LAYA_JARGON_CANDIDATES_V1"
PROMPT_PATTERNS_SCHEMA = "LAYA_PROMPT_PATTERNS_V1"


def _is_cjk_char(ch: str) -> bool:
    if not ch or not ch.isalpha():
        return False
    return unicodedata.east_asian_width(ch) in ("W", "F")


def _extract_cjk_runs(text: str) -> list[str]:
    runs: list[str] = []
    buf: list[str] = []
    for ch in str(text or ""):
        if _is_cjk_char(ch):
            buf.append(ch)
        else:
            if len(buf) >= 2:
                runs.append("".join(buf))
            buf = []
    if len(buf) >= 2:
        runs.append("".join(buf))
    return runs


def _extract_ascii_terms(text: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    for ch in str(text or ""):
        if ch.isascii() and (ch.isalnum() or ch in ("_", "-")):
            buf.append(ch)
        else:
            if len(buf) >= 3:
                tok = "".join(buf).strip("-_")
                if len(tok) >= 3 and any(c.isalpha() for c in tok):
                    tokens.append(tok)
            buf = []
    if len(buf) >= 3:
        tok = "".join(buf).strip("-_")
        if len(tok) >= 3 and any(c.isalpha() for c in tok):
            tokens.append(tok)
    return tokens


def _shannon_entropy(counter: Counter[str]) -> float:
    total = sum(counter.values())
    if total <= 0:
        return 0.0
    ent = 0.0
    for count in counter.values():
        p = count / total
        if p > 0.0:
            ent -= p * math.log2(p)
    return ent


def mine_jargon_candidates(
    records: Iterable[dict[str, Any]],
    *,
    existing_terms: Iterable[str] = (),
    min_freq: int = 3,
    min_len: int = 2,
    max_len: int = 5,
    max_candidates: int = 20,
) -> dict[str, Any]:
    """Discover high-frequency studio jargon via PMI + Left/Right Entropy + Laya abstain lift (pure CPU)."""
    known = {str(t).strip().lower() for t in existing_terms if str(t).strip()}
    corpus: list[tuple[str, bool]] = []
    for rec in records:
        txt = str(rec.get("state_text") or rec.get("text") or "").strip()
        if not txt:
            continue
        is_uncertain = bool(rec.get("abstained")) or (float(rec.get("min_margin", 1.0)) < 0.15)
        corpus.append((txt, is_uncertain))

    if not corpus:
        return {"schema": JARGON_CANDIDATES_SCHEMA, "corpus_size": 0, "candidates": []}

    char_counts: Counter[str] = Counter()
    ngram_counts: Counter[str] = Counter()
    ngram_uncertain: Counter[str] = Counter()
    left_neighbors: dict[str, Counter[str]] = defaultdict(Counter)
    right_neighbors: dict[str, Counter[str]] = defaultdict(Counter)
    kwic_map: dict[str, list[str]] = defaultdict(list)

    total_chars = 0
    total_uncertain_docs = sum(1 for _, u in corpus if u)
    base_uncertain_rate = total_uncertain_docs / max(1, len(corpus))

    for txt, is_uncertain in corpus:
        seen_in_doc: set[str] = set()
        for run in _extract_cjk_runs(txt):
            rlen = len(run)
            total_chars += rlen
            for ch in run:
                char_counts[ch] += 1
            for n in range(max(2, min_len), min(max_len, rlen) + 1):
                for i in range(0, rlen - n + 1):
                    gram = run[i : i + n]
                    ngram_counts[gram] += 1
                    if is_uncertain:
                        ngram_uncertain[gram] += 1
                    left_ch = run[i - 1] if i > 0 else "<BOS>"
                    right_ch = run[i + n] if i + n < rlen else "<EOS>"
                    left_neighbors[gram][left_ch] += 1
                    right_neighbors[gram][right_ch] += 1
                    if gram not in seen_in_doc and len(kwic_map[gram]) < 5:
                        seen_in_doc.add(gram)
                        kwic_map[gram].append(txt[:140])

        for tok in _extract_ascii_terms(txt):
            key = tok
            ngram_counts[key] += 1
            if is_uncertain:
                ngram_uncertain[key] += 1
            if key not in seen_in_doc and len(kwic_map[key]) < 5:
                seen_in_doc.add(key)
                kwic_map[key].append(txt[:140])

    total_chars = max(1, total_chars)
    raw_candidates: list[dict[str, Any]] = []
    for term, freq in ngram_counts.items():
        if freq < max(2, int(min_freq)) or term.lower() in known:
            continue
        is_cjk = _is_cjk_char(term[0])
        if is_cjk:
            # PMI cohesion: minimum split point ratio P(term) / (P(left) * P(right))
            p_term = freq / total_chars
            min_pmi = float("inf")
            for split in range(1, len(term)):
                p_l = (ngram_counts.get(term[:split], char_counts.get(term[:split], 1))) / total_chars
                p_r = (ngram_counts.get(term[split:], char_counts.get(term[split:], 1))) / total_chars
                pmi = math.log2(max(p_term, 1e-12) / max(p_l * p_r, 1e-12))
                if pmi < min_pmi:
                    min_pmi = pmi
            le = _shannon_entropy(left_neighbors[term])
            re_val = _shannon_entropy(right_neighbors[term])
            boundary_entropy = min(le, re_val)
            if min_pmi < 0.8:
                continue
        else:
            min_pmi = 2.0
            boundary_entropy = 1.0

        uncertain_rate = ngram_uncertain[term] / freq
        abstain_lift = round(uncertain_rate / max(base_uncertain_rate, 0.05), 3) if total_uncertain_docs > 0 else 1.0
        score = round(
            math.log2(freq + 1.0) * (1.0 + 0.35 * max(0.0, min_pmi)) * (1.0 + 0.4 * boundary_entropy) * (1.0 + 0.25 * max(0.0, abstain_lift - 1.0)),
            4,
        )
        raw_candidates.append(
            {
                "term": term,
                "freq": freq,
                "pmi": round(min_pmi, 3),
                "boundary_entropy": round(boundary_entropy, 3),
                "uncertain_rate": round(uncertain_rate, 3),
                "abstain_lift": abstain_lift,
                "score": score,
                "kwic_examples": kwic_map[term][:5],
            }
        )

    # Suppress strict sub-fragments when a super-term covers >= 80% of the sub-term's occurrences.
    raw_candidates.sort(key=lambda c: (-c["score"], -len(c["term"])))
    pruned: list[dict[str, Any]] = []
    for cand in raw_candidates:
        subsumed = False
        for kept in pruned:
            if cand["term"] in kept["term"] and kept["freq"] >= 0.8 * cand["freq"]:
                subsumed = True
                break
        if not subsumed:
            pruned.append(cand)
        if len(pruned) >= max_candidates:
            break

    return {
        "schema": JARGON_CANDIDATES_SCHEMA,
        "corpus_size": len(corpus),
        "uncertain_doc_count": total_uncertain_docs,
        "candidates": pruned,
    }


def mine_stable_prompt_patterns(
    shadow_rows: Iterable[dict[str, Any]],
    outcome_rows: Iterable[dict[str, Any]],
    *,
    min_occurrences: int = 5,
    min_zero_correction_rate: float = 0.90,
) -> dict[str, Any]:
    """Aggregate `(prompt_facet_ids)` fingerprints against Gold/Silver outcomes to find stable vs unstable combos."""
    shadow_by_key: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for s in shadow_rows:
        wid = str(s.get("work_id") or "").strip()
        rev = int(s.get("work_revision") or 1)
        if wid:
            shadow_by_key[(wid, rev)].append(s)

    stats: dict[str, dict[str, Any]] = {}
    for out in outcome_rows:
        wid = str(out.get("work_id") or "").strip()
        rev = int(out.get("work_revision") or 1)
        facets = list(out.get("prompt_facet_ids") or ())
        if not facets and (wid, rev) in shadow_by_key:
            for s in shadow_by_key[(wid, rev)]:
                if s.get("prompt_facet_ids"):
                    facets = list(s["prompt_facet_ids"])
                    break
        norm_facets = tuple(sorted({str(f).strip() for f in facets if str(f).strip()}))
        if not norm_facets:
            continue
        fp = hashlib.sha256("|".join(norm_facets).encode("utf-8")).hexdigest()[:16]
        bucket = stats.setdefault(
            fp,
            {
                "fingerprint": fp,
                "prompt_facet_ids": list(norm_facets),
                "total": 0,
                "gold_total": 0,
                "gold_positive": 0,
                "corrections": 0,
                "escalations": 0,
            },
        )
        bucket["total"] += 1
        if out.get("had_correction"):
            bucket["corrections"] += 1
        if out.get("escalated_to_deep"):
            bucket["escalations"] += 1
        if out.get("tier") == "GOLD":
            bucket["gold_total"] += 1
            if str((out.get("labels") or {}).get("utility_rubric") or "0") in ("2", "3"):
                bucket["gold_positive"] += 1

    stable: list[dict[str, Any]] = []
    unstable: list[dict[str, Any]] = []
    for b in stats.values():
        total = b["total"]
        zero_corr_rate = round(1.0 - (b["corrections"] / max(1, total)), 4)
        gold_pos_rate = round(b["gold_positive"] / b["gold_total"], 4) if b["gold_total"] > 0 else None
        entry = {
            **b,
            "zero_correction_rate": zero_corr_rate,
            "gold_positive_rate": gold_pos_rate,
        }
        if total >= int(min_occurrences) and zero_corr_rate >= float(min_zero_correction_rate) and (gold_pos_rate is None or gold_pos_rate >= 0.75):
            stable.append(entry)
        elif total >= max(2, int(min_occurrences) // 2) and (zero_corr_rate < 0.70 or (gold_pos_rate is not None and gold_pos_rate < 0.50)):
            unstable.append(entry)

    stable.sort(key=lambda x: (-x["total"], -x["zero_correction_rate"]))
    unstable.sort(key=lambda x: (x["zero_correction_rate"], -x["total"]))
    return {
        "schema": PROMPT_PATTERNS_SCHEMA,
        "pattern_count": len(stats),
        "stable_patterns": stable,
        "unstable_patterns": unstable,
    }
