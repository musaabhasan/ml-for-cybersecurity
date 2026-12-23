"""Propose moving one virtual machine into quarantine. It cannot contact any platform."""
import argparse

from common import run
from intent import check_name, propose


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vm-id", required=True)
    p.add_argument("--evidence", default="", help="case or ticket number")
    p.add_argument("--label", default="SecurityState")
    p.add_argument("--value", default="Quarantine")
    p.add_argument("--normal-value", default="Normal", help="value to restore afterwards")
    p.add_argument("--hours", type=float, default=24, help="when the quarantine should end")
    a = p.parse_args()
    propose("quarantine_vm", check_name(a.vm_id), a.evidence, f"restore label {a.label}={a.normal_value}",
            a.hours, label=f"{a.label}={a.value}")


if __name__ == "__main__":
    run(main)
