"""Classify network flows from metadata only. Trains on one file, scores another.

Put earlier flows in --train and later flows in --input. IP addresses are left
out on purpose, because a model would memorise them.
"""
from __future__ import annotations

import argparse

from common import KIT, labels, number, rate, read_csv, report, run, threshold_for, write_csv

NUMERIC = ["duration_ms", "src_bytes", "dst_bytes", "src_packets", "dst_packets", "tls_ext_count"]
CATEGORICAL = ["protocol", "tls_version", "cipher_family", "direction"]


def features(rows: list[dict]) -> list[dict]:
    return [{**{c: number(r, c, i) for c in NUMERIC}, **{c: r[c] or "missing" for c in CATEGORICAL}}
            for i, r in enumerate(rows, 2)]


def build_model():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.pipeline import make_pipeline

    return make_pipeline(DictVectorizer(sparse=False),
                         RandomForestClassifier(200, min_samples_leaf=3, class_weight="balanced", random_state=0))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--train", default=KIT / "data/flows_train.csv")
    p.add_argument("--input", default=KIT / "data/flows_test.csv")
    p.add_argument("--output", default=KIT / "reports/flow_review.csv")
    p.add_argument("--max-fpr", type=rate, default=0.01, help="share of harmless flows you accept as alerts")
    a = p.parse_args()

    columns = ["flow_id", *NUMERIC, *CATEGORICAL]
    train, rows = read_csv(a.train, [*columns, "label"]), read_csv(a.input, columns)
    x, y = features(train), labels(train, needed=True)
    model = build_model()
    cut = threshold_for(model, x, y, a.max_fpr)
    scores = model.fit(x, y).predict_proba(features(rows))[:, 1]
    out = [{**r, "score": f"{s:.4f}", "review_status": "review" if s >= cut else "normal"}
           for r, s in zip(rows, scores)]
    write_csv(a.output, out)
    print(f"Threshold {cut:.3f}, chosen on training data only")
    report(labels(rows), [s >= cut for s in scores])
    return 0


if __name__ == "__main__":
    run(main)
