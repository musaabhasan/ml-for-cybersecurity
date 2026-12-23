"""Recreate the synthetic files in data/. No real hosts, users, or domains."""
from __future__ import annotations

import numpy as np

from common import KIT, write_csv

NAME_SEED = 4

ROLES = {   # typical cpu, rss, vms, read, write, threads, sockets
    "workstation": ([4, 200, 500, 8, 5, 20, 5], ["browser.exe", "mail.exe", "office.exe", "agent.exe"]),
    "database": ([35, 6000, 9000, 800, 900, 150, 60], ["sqlservr.exe", "backup-agent.exe"]),
    "build": ([70, 1500, 3000, 900, 1500, 60, 10], ["compiler.exe", "linker.exe", "test-runner.exe"]),
}
WORDS = ("north apple window region cloud market paper green river stone light garden silver table music "
         "travel health design school coffee summer bridge forest signal yellow planet report studio "
         "update check service account portal learn secure data").split()


def processes(n: int, attacks: int, rng) -> list[dict]:
    rows = []
    for role, (usual, names) in ROLES.items():
        x = np.exp(np.log(usual) + rng.normal(0, 0.5, (n, 7)))
        for i in range(attacks):
            if i % 2 == 0:
                x[i, 0], x[i, 5] = 97, x[i, 5] * 5          # miner-like
            else:
                x[i, 4], x[i, 6] = x[i, 4] * 20, x[i, 6] * 8    # staging-like
        x[:, 0] = np.minimum(x[:, 0], 100)
        for i in rng.permutation(n):
            c, rss, vms, rd, wr, th, so = x[i]
            rows.append({"host": f"{role[:2]}-{rng.integers(1, 40):02d}", "host_role": role,
                         "process_name": "unknown-worker.exe" if i < attacks else str(rng.choice(names)),
                         "cpu_percent": round(c, 1), "rss_mb": round(rss), "vms_mb": round(max(vms, rss)),
                         "read_mb": round(rd, 1), "write_mb": round(wr, 1), "num_threads": max(round(th), 1),
                         "socket_count": round(so), "label": int(i < attacks)})
    return rows


def domains(n: int, seen: set, rng) -> list[dict]:
    """Harmless names match generated ones in length, so length alone is no clue."""
    chars, hexes, out = list("abcdefghjklmnpqrstvwxyz0123456789"), list("0123456789abcdef"), []

    def words(low, high, sep):
        return sep.join(rng.choice(WORDS, rng.integers(low, high)))

    def brand():        # invented but pronounceable, as many company names are
        parts = [rng.choice(list("dfklrvz")) + rng.choice(list("aeo"))
                 + rng.choice(["", "", "n", "r", "l", "ft"]) for _ in range(rng.integers(2, 6))]
        return "".join(parts)

    kinds = [("words", 0, 3, lambda: words(1, 4, str(rng.choice(["", "-"])))),
             ("brand", 0, 2, brand),
             ("cdn", 0, 1, lambda: "cdn" + "".join(rng.choice(hexes, rng.integers(6, 12)))),
             ("dga_random", 1, 2, lambda: "".join(rng.choice(chars, rng.integers(9, 18))))]
    for kind, label, share, make in kinds:
        made = 0
        while made < n * share // 8:
            name = make() + ".example"
            if name not in seen:
                seen.add(name)
                out.append({"domain": name, "kind": kind, "label": label})
                made += 1
    return [out[i] for i in rng.permutation(len(out))]


def flows(n: int, first: int, rng) -> list[dict]:
    rows = []
    for i in range(n):
        bad = rng.random() < 0.05
        old = rng.random() < (0.4 if bad else 0.05)
        size = lambda usual, spread: int(np.exp(np.log(usual) + rng.normal(0, spread)))
        src = size(60_000 if bad else 4_000, 1.4)
        dst = size(6_000 if bad else 30_000, 1.4)
        rows.append({"flow_id": f"f{first + i}", "protocol": "tcp" if bad or rng.random() < 0.85 else "udp",
                     "duration_ms": size(30_000 if bad else 3_000, 1.3), "src_bytes": src, "dst_bytes": dst,
                     "src_packets": src // 900 + 3, "dst_packets": dst // 1100 + 3,
                     "tls_version": str(rng.choice(["TLS1.0", "unknown"])) if old else str(rng.choice(["TLS1.2", "TLS1.3"])),
                     "tls_ext_count": int(rng.integers(0, 5) if old else rng.integers(8, 16)),
                     "cipher_family": "legacy" if old else "modern",
                     "direction": "egress" if bad or rng.random() < 0.7 else "internal", "label": int(bad)})
    return rows


VULNERABILITIES = [     # CVE-0000-* cannot be a real identifier
    ("vpn-gateway", "CVE-0000-0001", "10", "0.92", "true", "internet", "critical", "partial"),
    ("vpn-gateway-shielded", "CVE-0000-0001", "10", "0.92", "true", "internet", "critical", "strong"),
    ("hr-app", "CVE-0000-0002", "10", "0.97", "true", "internal", "critical", "partial"),
    ("partner-cluster", "CVE-0000-0003", "8.8", "0.35", "false", "partner", "high", "partial"),
    ("dev-web", "CVE-0000-0004", "7.1", "0.08", "false", "internal", "medium", "strong"),
    ("new-finding", "CVE-0000-0005", "9.1", "", "false", "internal", "high", "none"),
]


def main() -> None:
    rng, data, seen = np.random.default_rng(7), KIT / "data", set()
    # Random letters can spell unfortunate words, so the generators use few vowels,
    # and this seed was checked. Check the names again if you change it.
    names_rng = np.random.default_rng(NAME_SEED)
    base = processes(600, 0, rng)
    write_csv(data / "process_baseline.csv", [{k: v for k, v in r.items() if k != "label"} for r in base])
    write_csv(data / "process_events.csv", processes(400, 6, rng))
    write_csv(data / "domains_train.csv", domains(3200, seen, names_rng))
    write_csv(data / "domains_test.csv", domains(1600, seen, names_rng))
    write_csv(data / "flows_train.csv", flows(3000, 1, rng))
    write_csv(data / "flows_test.csv", flows(1500, 3001, rng))
    names = ["asset", "cve", "cvss", "epss", "kev", "exposure", "criticality", "compensating_control"]
    write_csv(data / "vulnerabilities.csv", [dict(zip(names, v)) for v in VULNERABILITIES])


if __name__ == "__main__":
    main()
