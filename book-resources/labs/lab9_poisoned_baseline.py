"""Lab 9: what if the attacker is already in the baseline? (Chapter 14)"""
import numpy as np

from mlsec import IsolationForest, endpoint_windows, precision_recall, top_k


def run(shares=(0.0, 0.01, 0.05, 0.10, 0.20, 0.30)) -> dict:
    out = {}
    for share in shares:
        recalls = []
        for seed in range(5):
            clean, role, _ = endpoint_windows(2000, 0, seed=10 + seed)
            dirty, drole, bad = endpoint_windows(2000, 600, seed=20 + seed)
            test, trole, y = endpoint_windows(2000, 20, seed=30 + seed)
            clean, test, y = clean[role == "workstation"], test[trole == "workstation"], y[trole == "workstation"]
            poison = dirty[(drole == "workstation") & (bad == 1)][: int(2000 * share)]
            model = IsolationForest(seed=seed).fit(np.vstack([clean, poison]))
            recalls.append(precision_recall(y, top_k(model.score(test), 20))[1])
        out[share] = float(np.mean(recalls))
    return out


if __name__ == "__main__":
    print("Workstations, 20 attacks, 20 reviews, average of five runs")
    for share, recall in run().items():
        print(f"attack activity in baseline {share:4.0%}: recall {recall:.2f}")
