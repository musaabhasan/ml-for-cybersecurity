"""Lab 7: the same phishing model, tested two ways. (Chapter 7)

Phishing arrives in campaigns that reuse a layout. A random split puts pieces of
one campaign in both training and test data, so the test is too easy.
"""
import zlib

import numpy as np

from mlsec import LogisticRegression

LURES = "login verify secure account invoice parcel payroll support document share".split()
PATHS = "news docs team product help blog about jobs report login account support".split()
CHARS = list("abcdefghijklmnopqrstuvwxyz0123456789")


def urls(campaigns: int, per_campaign: int, benign: int, seed: int):
    rng = np.random.default_rng(seed)
    text, y, group = [], [], []

    def token(k):
        return "".join(rng.choice(CHARS, k))

    for c in range(campaigns):
        lure, kit, depth = rng.choice(LURES), token(6), rng.integers(1, 4)
        for _ in range(per_campaign):
            text.append(f"{lure}-{token(4)}.example/{kit}/" + "/".join(rng.choice(PATHS, depth)))
            y.append(1)
            group.append(c)
    for i in range(benign):
        host = rng.choice(["www", "app", "portal", "login", "support"]) + "-" + token(4)
        text.append(f"{host}.example/{token(6)}/" + "/".join(rng.choice(PATHS, rng.integers(1, 4))))
        y.append(0)
        group.append(campaigns + i)
    return text, np.array(y, float), np.array(group)


def features(text: list[str], size: int = 512) -> np.ndarray:
    """Hashed character 4-grams: did this fragment appear?"""
    x = np.zeros((len(text), size))
    for i, t in enumerate(text):
        for j in range(len(t) - 3):
            x[i, zlib.crc32(t[j:j + 4].encode()) % size] = 1
    return x


def run() -> dict:
    text, y, group = urls(40, 40, 1600, seed=1)
    x, rng = features(text), np.random.default_rng(2)
    held = rng.choice(40, 12, replace=False)
    splits = {
        "random split": rng.random(len(y)) < 0.3,
        "whole campaigns held out": np.isin(group, held) | ((y == 0) & (rng.random(len(y)) < 0.3)),
    }
    out = {}
    for name, test in splits.items():
        p = LogisticRegression(steps=200, l2=0.01).fit(x[~test], y[~test]).predict(x[test]) >= 0.5
        out[name] = {"recall": float(p[y[test] == 1].mean()), "false_positive_rate": float(p[y[test] == 0].mean())}
    return out


if __name__ == "__main__":
    for name, r in run().items():
        print(f"{name:26s} recall {r['recall']:.2f}  false positive rate {r['false_positive_rate']:.2f}")
