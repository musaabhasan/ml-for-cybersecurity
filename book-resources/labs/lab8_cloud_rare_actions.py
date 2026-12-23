"""Lab 8: combine "new for this identity" with "sensitive". (Chapter 9)

Every simulated attack here is a sensitive action the identity has never used, so
the combined rule catches all of them by design. The lab is about false alarms.
"""
import numpy as np

ACTIONS = [f"Read{i}" for i in range(30)] + [f"Write{i}" for i in range(15)] + [
    "MakeStoragePublic", "AttachAdminPolicy", "DisableAuditLog", "CreateAccessKey", "OpenFirewallToAll"]
SENSITIVE = np.array([not a.startswith(("Read", "Write")) for a in ACTIONS])


def run(principals: int = 200, seed: int = 0) -> dict:
    rng = np.random.default_rng(seed)
    popularity = 1 / np.arange(1, len(ACTIONS) + 1)
    popularity[SENSITIVE] = 0.0005
    habits = rng.gamma(0.3, 1, (principals, len(ACTIONS))) * popularity
    habits /= habits.sum(1, keepdims=True)

    def day_counts(days):
        return np.array([rng.multinomial(150 * days, h) for h in habits])

    history, today = day_counts(30), day_counts(1)
    attack = np.zeros_like(today, bool)
    for p in rng.choice(principals, 10, replace=False):     # ten misused identities
        a = rng.choice(np.flatnonzero(SENSITIVE & (history[p] == 0)))
        today[p, a] += 1
        attack[p, a] = True

    first_time = (today > 0) & (history == 0)
    rules = {"first time for this identity": first_time,
             "sensitive action": (today > 0) & SENSITIVE,
             "first time and sensitive": first_time & SENSITIVE}
    return {k: {"alerts": int(f.sum()), "caught": int((f & attack).sum())} for k, f in rules.items()}


if __name__ == "__main__":
    print("One day of audit logs, 200 identities, 10 misused")
    for name, r in run().items():
        print(f"{name:30s}{r['alerts']:5d} alerts, {r['caught']} of 10 caught")
