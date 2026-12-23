"""Flag domain names that look generated. Trains on one file, scores another.

The score supports a review. Do not block on it: legitimate CDN names look
random too.
"""
from __future__ import annotations

import argparse
import math
from collections import Counter

from common import KIT, labels, rate, read_csv, report, run, threshold_for, write_csv


def entropy(text: str) -> float:
    n = len(text) or 1
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def main_label(domain: str) -> str:
    """The longest part of the name, ignoring the ending (such as .com).

    "learn.microsoft.com" gives "microsoft". For exact registered domains, use
    the Public Suffix List instead.
    """
    parts = domain.strip().lower().rstrip(".").split(".")
    return max(parts[:-1] or parts, key=len)


def lexical(domains: list[str]) -> list[list[float]]:
    rows = []
    for s in map(main_label, domains):
        n = max(len(s), 1)
        rows.append([n, entropy(s), sum(c in "aeiou" for c in s) / n,
                     sum(c.isdigit() for c in s) / n, len(set(s)) / n])
    return rows


def build_model():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline, make_union
    from sklearn.preprocessing import FunctionTransformer, StandardScaler

    return make_pipeline(
        make_union(TfidfVectorizer(preprocessor=main_label, analyzer="char", ngram_range=(1, 3), min_df=2),
                   make_pipeline(FunctionTransformer(lexical), StandardScaler())),
        LogisticRegression(max_iter=2000, class_weight="balanced"))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--train", default=KIT / "data/domains_train.csv", help="columns: domain, label")
    p.add_argument("--input", default=KIT / "data/domains_test.csv", help="column: domain (label is optional)")
    p.add_argument("--output", default=KIT / "reports/dga_review.csv")
    p.add_argument("--max-fpr", type=rate, default=0.02, help="share of harmless names you accept as alerts")
    a = p.parse_args()

    train, rows = read_csv(a.train, ["domain", "label"]), read_csv(a.input, ["domain"])
    overlap = {r["domain"] for r in train} & {r["domain"] for r in rows}
    if overlap:
        print(f"WARNING: {len(overlap)} names are in both files, so the results below are too good.")
    x, y = [r["domain"] for r in train], labels(train, needed=True)
    model = build_model()
    cut = threshold_for(model, x, y, a.max_fpr)
    scores = model.fit(x, y).predict_proba([r["domain"] for r in rows])[:, 1]
    out = [{**r, "score": f"{s:.4f}", "entropy": f"{entropy(main_label(r['domain'])):.2f}",
            "review_status": "review" if s >= cut else "normal"} for r, s in zip(rows, scores)]
    write_csv(a.output, out)
    print(f"Threshold {cut:.3f}, chosen on training data only")
    report(labels(rows), [s >= cut for s in scores])
    return 0


if __name__ == "__main__":
    run(main)
