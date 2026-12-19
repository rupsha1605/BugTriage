"""TF-IDF + cosine-similarity duplicate suggestions.  Never merges automatically."""
import re

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


def clean(text):
    text = re.sub(r"0x[0-9a-f]+|\b\d{3,}\b", " ", (text or "").lower())
    return re.sub(r"[^a-z\s]", " ", text)


def find_similar(query, candidates, threshold=0.30, top_n=5):
    """candidates: iterable of (id, text).  Returns [{'id', 'score'}] best first."""
    candidates = [(i, t) for i, t in candidates if clean(t).strip()]
    if not candidates or not clean(query).strip():
        return []
    docs = [clean(query)] + [clean(t) for _, t in candidates]
    try:
        m = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True).fit_transform(docs)
    except ValueError:  # empty vocabulary
        return []
    sims = cosine_similarity(m[0:1], m[1:]).ravel()
    ranked = sorted(zip((i for i, _ in candidates), sims), key=lambda x: -x[1])
    return [{"id": i, "score": round(float(s), 3)} for i, s in ranked if s >= threshold][:top_n]


def prf(pairs, threshold):
    """pairs: [(text_a, text_b, is_duplicate)] -> precision, recall, f1."""
    tp = fp = fn = 0
    for a, b, label in pairs:
        pred = bool(find_similar(a, [(1, b)], threshold))
        tp += pred and label
        fp += pred and not label
        fn += (not pred) and label
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return round(p, 3), round(r, 3), round(2 * p * r / (p + r), 3) if p + r else 0.0
