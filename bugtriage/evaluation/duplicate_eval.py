"""Duplicate-detection and ranking evaluation.

PAIRS below is a SMALL ILLUSTRATIVE set so the script runs.  For your report,
replace it with real, hand-labelled bug-report pairs (aim for 100+), and report
those numbers.  Do not quote the output of this toy set as a result.
"""
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.services.duplicates import prf  # noqa: E402

PAIRS = [
    ("Checkout crashes when paying by card", "Card payment causes crash at checkout", True),
    ("Login page shows blank screen on Safari", "Safari renders empty login page", True),
    ("CSV export misses final row", "Exported CSV is missing the last record", True),
    ("Checkout crashes when paying by card", "Typo in settings header", False),
    ("Search is slow with large data", "Profile picture upload fails", False),
    ("Email notifications not sent", "Dark mode colours wrong on dashboard", False),
]


def precision_at_k(ranked_ids, relevant_ids, k):
    return sum(1 for i in ranked_ids[:k] if i in relevant_ids) / k


def ndcg_at_k(ranked_ids, gains, k):
    dcg = sum(gains.get(i, 0) / math.log2(n + 2) for n, i in enumerate(ranked_ids[:k]))
    ideal = sorted(gains.values(), reverse=True)[:k]
    idcg = sum(g / math.log2(n + 2) for n, g in enumerate(ideal))
    return dcg / idcg if idcg else 0.0


if __name__ == "__main__":
    for t in (0.1, 0.2, 0.3, 0.4, 0.5):
        p, r, f = prf(PAIRS, t)
        print(f"threshold={t:.1f} precision={p} recall={r} f1={f}")
    # Ranking: compare the system queue with an expert ranking (1 = most urgent).
    system = [1, 3, 2, 6, 4, 5]
    expert_gain = {1: 5, 2: 4, 3: 4, 4: 2, 5: 1, 6: 3}
    print("Precision@2 (critical):", precision_at_k(system, {1, 2}, 2), "NDCG@5:", round(ndcg_at_k(system, expert_gain, 5), 3))
