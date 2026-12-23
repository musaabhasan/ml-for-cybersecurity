"""Run with: python -m pytest tests"""
import csv
import json
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "scripts"))

import intent
import model_monitoring as monitoring
import vulnerability_prioritizer as vuln
from common import KitError


def script(name, *args):
    return subprocess.run([sys.executable, str(KIT / "scripts" / f"{name}.py"), *map(str, args)],
                          capture_output=True, text=True)


def rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def save(path, items):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, list(items[0]))
        w.writeheader()
        w.writerows(items)
    return path


def rates(items):
    bad = [r["review_status"] == "review" for r in items if r["label"] == "1"]
    good = [r["review_status"] == "review" for r in items if r["label"] == "0"]
    return sum(bad) / len(bad), sum(good) / len(good)


# ------------------------------------------------------------ endpoint

OLD_EXAMPLE = {"host": "lab-02", "host_role": "workstation", "process_name": "unknown-worker.exe", "cpu_percent": 91,
               "rss_mb": 1300, "vms_mb": 3200, "read_mb": 2400, "write_mb": 7600, "num_threads": 96, "socket_count": 190}


def test_endpoint_flags_an_obvious_outlier(tmp_path):
    pytest.importorskip("sklearn")
    odd = {**OLD_EXAMPLE, "host_role": "kiosk"}
    r = script("edr_isolation_forest", "--input", save(tmp_path / "in.csv", [OLD_EXAMPLE, odd]), "--output", tmp_path / "o.csv")
    assert r.returncode == 0, r.stderr
    first, second = rows(tmp_path / "o.csv")
    assert first["review_status"] == "review" and "usual for workstation" in first["reason"]
    assert second["review_status"] == "not_scored" and "WARNING" in r.stdout


def test_endpoint_on_sample_data(tmp_path):
    pytest.importorskip("sklearn")
    assert script("edr_isolation_forest", "--output", tmp_path / "o.csv").returncode == 0
    recall, fpr = rates(rows(tmp_path / "o.csv"))
    assert recall >= 0.5 and fpr <= 0.02


# ------------------------------------------------------ supervised models


def test_dga_sorts_obvious_names(tmp_path):
    pytest.importorskip("sklearn")
    names = ["xj38aqqp91d.net", "r5k2m9zqa4f.biz", "update-check-service.com", "learn.microsoft.com", "nist.gov"]
    r = script("dga_lexical_classifier", "--input", save(tmp_path / "in.csv", [{"domain": n} for n in names]),
               "--output", tmp_path / "o.csv")
    assert r.returncode == 0, r.stderr
    assert [x["review_status"] for x in rows(tmp_path / "o.csv")] == ["review", "review", "normal", "normal", "normal"]


@pytest.mark.parametrize("name", ["dga_lexical_classifier", "flow_model_training"])
def test_supervised_models_on_unseen_sample_data(name, tmp_path):
    pytest.importorskip("sklearn")
    assert script(name, "--output", tmp_path / "o.csv").returncode == 0
    recall, fpr = rates(rows(tmp_path / "o.csv"))
    assert recall >= 0.6 and fpr <= 0.04      # results vary by sample


def test_sample_train_and_test_names_do_not_overlap():
    train, test = ({r["domain"] for r in rows(KIT / f"data/domains_{p}.csv")} for p in ("train", "test"))
    assert not train & test


# --------------------------------------------------------- failing loudly


@pytest.mark.parametrize("name", ["edr_isolation_forest", "dga_lexical_classifier", "flow_model_training"])
def test_missing_library_stops_without_output(name, tmp_path):
    code = ("import sys, runpy; sys.modules['sklearn'] = None; sys.path.insert(0, r'%s'); "
            "sys.argv = ['x', '--output', r'%s']; runpy.run_path(r'%s', run_name='__main__')"
            % (KIT / "scripts", tmp_path / "o.csv", KIT / "scripts" / f"{name}.py"))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 2 and "ERROR" in r.stderr
    assert not (tmp_path / "o.csv").exists()


@pytest.mark.parametrize("change", [{"cpu_percent": ""}, {"write_mb": "nan"}, {"rss_mb": "-1"}])
def test_bad_values_stop_the_endpoint_script(change, tmp_path):
    r = script("edr_isolation_forest", "--input", save(tmp_path / "in.csv", [{**OLD_EXAMPLE, **change}]),
               "--output", tmp_path / "o.csv")
    assert r.returncode == 2 and "row 2" in r.stderr
    assert not (tmp_path / "o.csv").exists()


# ------------------------------------------------------- vulnerabilities

GATEWAY = dict(zip(vuln.COLUMNS, ["gw", "CVE-0000-0001", "10", "0.92", "true", "internet", "critical", "partial"]))


@pytest.mark.parametrize("change,expected", [
    ({}, "24h"),
    ({"compensating_control": "strong"}, "24h"),
    ({"epss": ""}, "24h"),
    ({"exposure": "internal", "compensating_control": "strong"}, "7d"),
    ({"kev": "false", "epss": ""}, "needs_data"),
    ({"kev": "false", "epss": "0.01", "cvss": "3", "exposure": "internal", "criticality": "low"}, "next_cycle"),
])
def test_deadlines(change, expected):
    assert vuln.decide({**GATEWAY, **change})["recommended_sla"] == expected


@pytest.mark.parametrize("change", [{"exposure": "intrenet"}, {"cvss": "11"}, {"kev": "maybe"}])
def test_typing_errors_are_not_guessed(change):
    with pytest.raises(KitError):
        vuln.decide({**GATEWAY, **change})


# ------------------------------------------------------------ monitoring


def test_monitoring_exit_codes(tmp_path):
    base = save(tmp_path / "a.csv", [{"score": i / 1000} for i in range(1000)])
    split = save(tmp_path / "b.csv", [{"score": 0.25 + i / 5000 if i % 2 else 0.75 - i / 5000} for i in range(1000)])
    few = save(tmp_path / "c.csv", [{"score": 0.5}] * 5)
    assert script("model_monitoring", "--baseline", base, "--current", base).returncode == 0
    assert script("model_monitoring", "--baseline", base, "--current", split).returncode == 1
    assert script("model_monitoring", "--baseline", base, "--current", few).returncode == 2


def test_shape_change_is_caught_when_the_mean_is_not():
    base = [i / 1000 for i in range(1000)]
    now = sorted([0.2 + i / 5000 for i in range(500)] + [0.7 + i / 5000 for i in range(500)])
    r = monitoring.compare(base, now)
    assert abs(r["mean_change"]) < 0.15 and abs(r["p95_change"]) < 0.2 and r["psi"] > 0.25


# ----------------------------------------------------------- containment


@pytest.mark.parametrize("name,args", [
    ("propose_block", ["--block-ip", "192.0.2.10"]), ("propose_quarantine", ["--vm-id", "vm-1042"])])
def test_proposals_expire_and_need_approval(name, args):
    r = script(name, *args)
    proposal = json.loads(r.stdout)
    assert r.returncode == 0 and proposal["approval"] is None
    assert proposal["expires"] and proposal["rollback"] and "nothing was changed" in proposal["mode"]


@pytest.mark.parametrize("name,args", [
    ("propose_block", ["--block-ip", "10.0.0.7"]), ("propose_block", ["--block-ip", "0.0.0.0"]),
    ("propose_block", ["--block-ip", "192.0.2.0/24"]), ("propose_quarantine", ["--vm-id", "DC-01"]),
    ("propose_quarantine", ["--vm-id", "vm-1", "--hours", "9999"])])
def test_dangerous_targets_are_refused(name, args):
    r = script(name, *args)
    assert r.returncode == 2 and not r.stdout


def test_missing_protected_list_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setattr(intent, "KIT", tmp_path)
    with pytest.raises(KitError):
        intent.check_name("vm-1")
