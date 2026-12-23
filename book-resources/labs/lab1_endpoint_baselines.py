"""Lab 1: does one endpoint baseline fit every host role? (Chapter 4)"""
import numpy as np

from mlsec import IsolationForest, endpoint_windows, precision_recall, top_k


def run(budget: int = 60) -> dict:
    train_x, train_role, _ = endpoint_windows(2000, 0, seed=1)      # clean baseline
    test_x, test_role, y = endpoint_windows(2000, 20, seed=2)       # later period

    global_scores = IsolationForest(seed=0).fit(train_x).score(test_x)

    role_scores = np.zeros(len(test_x))
    for role in np.unique(train_role):
        base = train_x[train_role == role]
        model = IsolationForest(seed=0).fit(base)
        rows = test_role == role
        # Rank against the role's own baseline so that roles are comparable.
        ref = np.sort(model.score(base))
        s = model.score(test_x[rows])
        role_scores[rows] = np.searchsorted(ref, s) / len(ref) + s * 1e-3

    out = {}
    for name, s in (("one global baseline", global_scores), ("one baseline per role", role_scores)):
        flagged = top_k(s, budget)
        p, r = precision_recall(y, flagged)
        by_role = {str(k): int((flagged & (y == 1) & (test_role == k)).sum()) for k in np.unique(test_role)}
        out[name] = {"precision": p, "recall": r, "caught_by_role": by_role}
    return out


if __name__ == "__main__":
    print("6,000 windows, 60 attacks (20 per role), review budget 60")
    for name, r in run().items():
        print(f"{name:24s} precision {r['precision']:.2f}  recall {r['recall']:.2f}  caught {r['caught_by_role']}")
