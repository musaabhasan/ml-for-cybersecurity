"""Lab 6: is "impossible travel" enough to find stolen accounts? (Chapter 5)"""
import numpy as np


def logins(n: int, stolen: int, seed: int):
    """One row per login: impossible travel, new device, MFA failed."""
    rng = np.random.default_rng(seed)
    y = np.zeros(n, bool)
    y[:stolen] = True
    vpn_user = rng.random(n) < 0.05                     # VPN exits look like travel
    travel = np.where(y, rng.random(n) < 0.6, vpn_user & (rng.random(n) < 0.5))
    device = np.where(y, rng.random(n) < 0.9, rng.random(n) < 0.03)
    mfa = np.where(y, rng.random(n) < 0.5, rng.random(n) < 0.02)
    return np.column_stack([travel, device, mfa]).astype(float), y


def run() -> dict:
    x, y = logins(50_000, 50, seed=2)
    signals = x[:, :3].sum(1)
    rules = {
        "impossible travel alone": x[:, 0] == 1,
        "any one signal": signals >= 1,
        "any two signals": signals >= 2,
    }
    return {name: {"alerts": int(f.sum()), "precision": float(y[f].mean()), "recall": float(f[y].mean())}
            for name, f in rules.items()}


if __name__ == "__main__":
    print("50,000 logins, 50 from stolen accounts")
    for name, r in run().items():
        print(f"{name:26s}{r['alerts']:6d} alerts  precision {r['precision']:.2f}  recall {r['recall']:.2f}")
