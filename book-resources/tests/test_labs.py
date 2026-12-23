"""Checks that the labs still show what the workbook says they show."""
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "labs"))

import lab1_endpoint_baselines as lab1
import lab2_dga_unseen_family as lab2
import lab3_beaconing as lab3
import lab4_vulnerability_priority as lab4
import lab5_thresholds_and_drift as lab5
import lab6_identity_risk as lab6
import lab7_url_split as lab7
import lab8_cloud_rare_actions as lab8
import lab9_poisoned_baseline as lab9
from mlsec import IsolationForest, precision_recall, psi, top_k


def test_isolation_forest_ranks_an_obvious_outlier_first():
    x = np.random.default_rng(0).normal(size=(500, 3))
    x[7] = [12, 12, 12]
    assert IsolationForest(seed=0).fit(x).score(x).argmax() == 7


def test_precision_recall_and_top_k():
    flagged = top_k([0.9, 0.1, 0.8, 0.2], 2)
    assert flagged.tolist() == [True, False, True, False]
    assert precision_recall([1, 1, 0, 0], flagged) == (0.5, 0.5)


def test_psi_is_zero_without_change():
    x = np.random.default_rng(0).normal(size=5000)
    assert psi(x, x) == pytest.approx(0)


def test_role_baselines_beat_a_global_baseline():
    r = lab1.run()
    assert r["one baseline per role"]["recall"] > r["one global baseline"]["recall"] + 0.1


def test_cdn_names_cause_most_dga_false_positives():
    for r in lab2.run().values():
        assert r["benign_cdn"] > 10 * r["benign_words"]


def test_timing_detector_misses_high_jitter_and_flags_pollers():
    r = lab3.run()
    assert r["beacon, jitter 20%"] == 1
    assert r["beacon, jitter 90%"] < 0.05
    assert r["benign software poller"] == 1


def test_priority_override():
    gateway = lab4.FINDINGS[0][1:]
    assert lab4.book_sla(lab4.book_score(*gateway)) == "7d"
    assert lab4.revised_sla(*gateway) == "24h"


def test_deadlines_match_the_kit():
    scripts = ROOT.parent / "ml-cybersecurity-kit/scripts"
    if not scripts.exists():
        pytest.skip("kit not present")
    sys.path.insert(0, str(scripts))
    import vulnerability_prioritizer as kit
    for name, *f in lab4.FINDINGS:
        row = dict(zip(kit.COLUMNS, map(str, [name, "CVE-0000-0000", *f])))
        assert kit.priority_score(row) == lab4.book_score(*f)
        assert kit.decide(row)["recommended_sla"] == lab4.revised_sla(*f)


def test_precision_falls_with_base_rate_but_recall_does_not():
    r = lab5.base_rate_table()
    assert r[0]["precision"] > 0.99 and r[-1]["precision"] < 0.3
    assert abs(r[0]["recall"] - r[-1]["recall"]) < 0.05


def test_psi_catches_drift_a_simple_monitor_misses():
    r = lab5.drift_example()
    assert not r["simple_monitor_alerts"]
    assert r["psi"] > 0.25 > r["psi_no_change"]


def test_two_signals_beat_impossible_travel():
    r = lab6.run()
    assert r["any two signals"]["precision"] > 5 * r["impossible travel alone"]["precision"]
    assert r["any two signals"]["recall"] > r["impossible travel alone"]["recall"]


def test_random_split_flatters_the_phishing_model():
    r = lab7.run()
    assert r["random split"]["recall"] > r["whole campaigns held out"]["recall"] + 0.3


def test_combined_cloud_rule_has_fewest_alerts():
    r = lab8.run()
    assert r["first time and sensitive"]["alerts"] < min(
        r["sensitive action"]["alerts"], r["first time for this identity"]["alerts"])


def test_heavy_poisoning_hides_attacks():
    r = lab9.run((0.0, 0.05, 0.30))
    assert r[0.05] > r[0.0] > r[0.30] + 0.2


# ------------------------------------------------ numbers printed in the book


def chapter(name):
    path = ROOT.parent / "manuscript" / f"{name}.md"
    if not path.exists():
        pytest.skip("manuscript not present")
    return path.read_text(encoding="utf-8")


def test_book_tables_match_the_labs():
    ch3, ch4, ch5 = chapter("03-evaluation-and-alert-economics"), chapter("04-endpoint"), chapter("05-identity")
    for r in lab5.threshold_table():
        assert "| {:.2f} | {:,} | {:.2f} | {:.2f} |".format(r["threshold"], r["alerts"], r["precision"], r["recall"]) in ch3
    for r in lab5.base_rate_table():
        assert "| {:.2f} | {:.2f} |".format(r["precision"], r["recall"]) in ch3
    a, b = lab1.run().values()
    assert "| Precision | {:.2f} | {:.2f} |".format(a["precision"], b["precision"]) in ch4
    for role in ("workstation", "database", "build"):
        row = "caught | {} of 20 | {} of 20 |".format(a["caught_by_role"][role], b["caught_by_role"][role])
        assert f"{role.capitalize()} attacks {row}" in ch4
    for r in lab6.run().values():
        assert "| {:,} | {:.2f} | {:.2f} |".format(r["alerts"], r["precision"], r["recall"]) in ch5


def test_more_book_tables_match_the_labs():
    ch6, ch7, ch8 = chapter("06-dns-and-dga"), chapter("07-phishing-and-web"), chapter("08-network-flow")
    a, b = lab2.run().values()
    for kind in a:
        assert f"| {a[kind]:.1%} | {b[kind]:.1%} |" in ch6
    for r in lab7.run().values():
        assert "| {:.2f} | {:.2f} |".format(r["recall"], r["false_positive_rate"]) in ch7
    assert f"{lab3.run()['beacon, jitter 50%']:.1%}" in ch8
    ch9, ch10, ch13 = chapter("09-cloud"), chapter("10-vulnerabilities-and-patching"), chapter("13-monitoring-and-release")
    for r in lab8.run().values():
        assert f"| {r['alerts']} | {r['caught']} of 10 |" in ch9
    for i in (0, 1, 2, 4):
        assert f"| {lab4.book_score(*lab4.FINDINGS[i][1:]):.2f} |" in ch10
    drift = lab5.drift_example()
    for key in ("mean_delta", "p95_delta", "psi"):
        assert f"| {drift[key]:.3f} |" in ch13


def test_poisoning_table_matches_the_lab():
    ch14 = chapter("14-attacks-privacy-governance")
    for share, recall in lab9.run().items():
        assert f"| {share:.0%} | {recall:.2f} |" in ch14
