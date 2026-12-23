"""Propose blocking one address. It cannot contact any controller."""
import argparse

from common import run
from intent import check_address, propose


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--block-ip", required=True)
    p.add_argument("--evidence", default="", help="case or ticket number")
    p.add_argument("--canary-site", default="", help="the one site to try first")
    p.add_argument("--hours", type=float, default=24, help="when the block should end")
    a = p.parse_args()
    propose("block_address", check_address(a.block_ip), a.evidence, "remove the address from the block list",
            a.hours, canary_site=a.canary_site or "NOT CHOSEN")


if __name__ == "__main__":
    run(main)
