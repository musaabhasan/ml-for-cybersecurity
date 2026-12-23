"""Shared code for the labs: synthetic data, small models, and metrics.

Only NumPy is needed. The models are short on purpose, so that readers can see
how they work. For production, use a maintained library such as scikit-learn.
All data is synthetic: no real hosts, users, domains, or vulnerabilities.
"""
from __future__ import annotations

import math
from collections import Counter

import numpy as np

# ---------------------------------------------------------------- metrics


def confusion(y, flagged) -> dict[str, int]:
    y, flagged = np.asarray(y, bool), np.asarray(flagged, bool)
    return {
        "tp": int((y & flagged).sum()), "fp": int((~y & flagged).sum()),
        "fn": int((y & ~flagged).sum()), "tn": int((~y & ~flagged).sum()),
    }


def precision_recall(y, flagged) -> tuple[float, float]:
    c = confusion(y, flagged)
    p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else float("nan")
    r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else float("nan")
    return p, r


def top_k(scores, k: int) -> np.ndarray:
    """Flag exactly the k highest scores: a fixed analyst review budget."""
    flagged = np.zeros(len(scores), bool)
    flagged[np.argsort(-np.asarray(scores), kind="stable")[:k]] = True
    return flagged


def psi(baseline, current, bins: int = 10) -> float:
    """Population Stability Index, using baseline quantiles as bin edges."""
    edges = np.quantile(baseline, np.linspace(0, 1, bins + 1)[1:-1])
    b = np.bincount(np.searchsorted(edges, baseline), minlength=bins) / len(baseline)
    c = np.bincount(np.searchsorted(edges, current), minlength=bins) / len(current)
    b, c = np.clip(b, 1e-4, None), np.clip(c, 1e-4, None)
    return float(((c - b) * np.log(c / b)).sum())


# ----------------------------------------------------------------- models


def _c(n: float) -> float:
    """Average path length of an unsuccessful binary-search-tree lookup."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


class IsolationForest:
    """Isolation Forest (Liu, Ting and Zhou, 2008). Higher score = more unusual."""

    def __init__(self, trees: int = 100, sample: int = 256, seed: int = 0):
        self.trees, self.sample, self.seed = trees, sample, seed

    def fit(self, x: np.ndarray) -> "IsolationForest":
        rng = np.random.default_rng(self.seed)
        self.n = min(self.sample, len(x))
        depth = math.ceil(math.log2(max(self.n, 2)))
        self.forest = [
            self._grow(x[rng.choice(len(x), self.n, replace=False)], depth, rng)
            for _ in range(self.trees)
        ]
        return self

    def _grow(self, x, depth, rng):
        usable = np.flatnonzero(x.max(0) > x.min(0)) if len(x) > 1 else []
        if depth == 0 or len(usable) == 0:
            return len(x)                       # leaf: remember its size
        f = rng.choice(usable)
        cut = rng.uniform(x[:, f].min(), x[:, f].max())
        left = x[:, f] < cut
        return f, cut, self._grow(x[left], depth - 1, rng), self._grow(x[~left], depth - 1, rng)

    def score(self, x: np.ndarray) -> np.ndarray:
        total = np.zeros(len(x))

        def walk(node, rows, depth):
            if len(rows) == 0:
                return
            if isinstance(node, int):
                total[rows] += depth + _c(node)
                return
            f, cut, lo, hi = node
            left = x[rows, f] < cut
            walk(lo, rows[left], depth + 1)
            walk(hi, rows[~left], depth + 1)

        for tree in self.forest:
            walk(tree, np.arange(len(x)), 0)
        return 2 ** (-(total / self.trees) / _c(self.n))


class LogisticRegression:
    """L2-regularised logistic regression trained by gradient descent."""

    def __init__(self, steps: int = 400, lr: float = 0.5, l2: float = 1e-3):
        self.steps, self.lr, self.l2 = steps, lr, l2

    def fit(self, x: np.ndarray, y: np.ndarray) -> "LogisticRegression":
        self.mu, self.sd = x.mean(0), x.std(0) + 1e-9
        z = (x - self.mu) / self.sd
        self.w, self.b = np.zeros(z.shape[1]), 0.0
        for _ in range(self.steps):
            err = self._sigmoid(z @ self.w + self.b) - y
            self.w -= self.lr * (z.T @ err / len(y) + self.l2 * self.w)
            self.b -= self.lr * err.mean()
        return self

    def predict(self, x: np.ndarray) -> np.ndarray:
        return self._sigmoid((x - self.mu) / self.sd @ self.w + self.b)

    @staticmethod
    def _sigmoid(v):
        return 1 / (1 + np.exp(-np.clip(v, -35, 35)))


# --------------------------------------------------------- endpoint data

ENDPOINT_FEATURES = ["cpu_percent", "rss_mb", "write_mb", "threads", "sockets"]
# Typical (median) values per host role for one five-minute process window.
ROLES = {
    "workstation": [4, 200, 5, 20, 5],
    "database": [35, 6000, 900, 150, 60],
    "build": [70, 1500, 1500, 60, 10],
}


def endpoint_windows(n_per_role: int, attacks_per_role: int, seed: int):
    """Return (log features, role names, labels). Attacks shift a few features."""
    rng = np.random.default_rng(seed)
    xs, roles, ys = [], [], []
    for role, median in ROLES.items():
        x = np.log(median) + rng.normal(0, 0.5, (n_per_role, len(median)))
        y = np.zeros(n_per_role, int)
        for i in range(attacks_per_role):
            if i % 2 == 0:      # miner-like: sustained CPU plus extra threads
                x[i, 0], x[i, 3] = np.log(95), x[i, 3] + 1.5
            else:               # staging-like: heavy writes plus many sockets
                x[i, 2] += 3.0
                x[i, 4] += 2.0
            y[i] = 1
        x[:, 0] = np.minimum(x[:, 0], np.log(100))      # CPU cannot exceed 100%
        xs.append(x)
        ys.append(y)
        roles += [role] * n_per_role
    return np.vstack(xs), np.array(roles), np.concatenate(ys)


# ------------------------------------------------------------- DNS data

WORDS = ("north apple window region cloud market paper green river stone light "
         "garden silver table music travel health design school coffee summer "
         "bridge forest signal orange planet report studio update service").split()


def entropy(text: str) -> float:
    n = len(text) or 1
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def domain_names(kind: str, n: int, rng) -> list[str]:
    """Synthetic names under the reserved .example TLD, so none can resolve."""
    letters, hexes = list("abcdefghijklmnopqrstuvwxyz0123456789"), list("0123456789abcdef")
    out = []
    for _ in range(n):
        if kind == "benign_words":
            name = "".join(rng.choice(WORDS, rng.integers(1, 3)))
        elif kind == "benign_cdn":          # legitimate but random-looking
            name = "cdn" + "".join(rng.choice(hexes, rng.integers(6, 12)))
        elif kind == "dga_random":
            name = "".join(rng.choice(letters, rng.integers(10, 18)))
        elif kind == "dga_words":           # word-list family
            name = "".join(rng.choice(WORDS, rng.integers(3, 5)))
        else:
            raise ValueError(kind)
        out.append(name + ".example")
    return out


def lexical_features(domains: list[str]) -> np.ndarray:
    rows = []
    for domain in domains:
        s = domain.split(".")[0]
        n = max(len(s), 1)
        rows.append([len(s), entropy(s), sum(c in "aeiou" for c in s) / n,
                     sum(c.isdigit() for c in s) / n, len(set(s)) / n])
    return np.array(rows, float)


# ------------------------------------------------------------ flow data


def beacon_times(period: float, jitter: float, hours: float, rng) -> np.ndarray:
    """Call-home times. jitter=0.2 means each gap varies by up to +/-20%."""
    gaps = period * (1 + rng.uniform(-jitter, jitter, int(hours * 3600 / period)))
    return np.cumsum(gaps)


def human_times(sessions: int, hours: float, rng) -> np.ndarray:
    """Bursty, irregular browsing: clusters of requests separated by idle time."""
    starts = rng.uniform(0, hours * 3600, sessions)
    return np.sort(np.concatenate([s + np.cumsum(rng.exponential(8, rng.integers(3, 20))) for s in starts]))


def regularity(times: np.ndarray) -> float:
    """Coefficient of variation of the gaps. Near 0 = clockwork, about 1+ = bursty."""
    gaps = np.diff(times)
    return float(gaps.std() / gaps.mean()) if len(gaps) >= 5 else float("nan")
