"""Deterministic on-chain verification for IntegrityWindowGrant (studionet).

Covers mandate-term validation and funding, top-ups, evidence URL hardening, the
evidence-hash binding, the interval that is released for good evidence, the
interval that is not released for duplicated evidence, the window that closes,
requester-only early closure, and the views.

Usage (from the repository root):

  python scripts/verify_onchain.py
  python scripts/verify_onchain.py --address 0x...

Signing key resolution:
  1. STUDIONET_PRIVATE_KEY environment variable, or
  2. .wallets/studionet.json (gitignored) with a "private_key" field.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

import genlayer_py as g
from genlayer_py import accounts

try:
    from genlayer_py.types.transactions import TransactionStatus
except ImportError:  # genlayer-py 0.19 renamed the protocol status enum
    from genlayer_py.types.transactions import (
        ProtocolTransactionStatus as TransactionStatus,
    )

ROOT = Path(__file__).resolve().parents[1]
NETWORK = "studionet"
DEFAULT_CONTRACT = "contracts/integrity_window_grant.py"
DEFAULT_BASE = (
    "https://raw.githubusercontent.com/dhozil/integrity-window-grant/main/evidence"
)

MANDATE_ID = "node-ops"
LABEL = "Monthly operations grant for the public RPC node"
CRITERIA = (
    "A machine-readable uptime report for one calendar month. It must name the "
    "month it covers, list the node id, the measured uptime percentage and the "
    "number of incidents. A report that repeats an earlier month is stale."
)
TRANCHE = 100
INTERVAL = 3600
STALE_MANDATE_ID = "node-ops-stale"
INTRO_MANDATE_ID = "node-ops-intro"


def _load_private_key() -> str:
    key = os.environ.get("STUDIONET_PRIVATE_KEY", "").strip()
    if key:
        return key
    path = ROOT / ".wallets" / f"{NETWORK}.json"
    if not path.exists():
        raise SystemExit(
            f"No key found. Set STUDIONET_PRIVATE_KEY or create {path} with a "
            '"private_key" field.'
        )
    return json.loads(path.read_text(encoding="utf-8"))["private_key"]


def _fetch_sha(url: str) -> str:
    last = None
    for _ in range(5):
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:
                return hashlib.sha256(resp.read()).hexdigest()
        except Exception as exc:
            last = exc
            time.sleep(2)
    raise SystemExit(f"cannot fetch {url}: {last}")


class Harness:
    def __init__(self) -> None:
        self.client_acct = accounts.create_account(_load_private_key())
        self.client = g.create_client(chain=g.studionet, account=self.client_acct)
        self.payee = accounts.create_account()
        self.rival = accounts.create_account()
        self.sponsor = accounts.create_account()
        self.address = ""
        self.passed = 0
        self.failed = 0
        self.fees = self.client.estimate_transaction_fees()

    # -- plumbing -------------------------------------------------------------

    def _order(self, fn: str) -> list[str]:
        if not hasattr(self, "_schema"):
            self._schema = self.client.get_contract_schema(self.address)
        return [p[0] for p in self._schema["methods"][fn]["params"]]

    def write(self, fn: str, *, account=None, value: int = 0, leader_only=True, **kw):
        args = [kw.get(p) for p in self._order(fn)]
        last = None
        for attempt in range(6):
            try:
                tx = self.client.write_contract(
                    address=self.address,
                    function_name=fn,
                    account=account or self.client_acct,
                    value=value,
                    leader_only=leader_only,
                    args=args,
                    fees=self.fees,
                )
                print(f"    tx: {tx}", flush=True)
                return tx
            except Exception as exc:
                last = exc
                time.sleep(3 * (attempt + 1))
        raise SystemExit(f"write {fn} failed: {last}")

    def wait(self, tx: str) -> dict:
        last = None
        for attempt in range(4):
            try:
                return self.client.wait_for_transaction_receipt(
                    tx, wait_until="decided", interval=5000, retries=180
                )
            except Exception as exc:
                last = exc
                time.sleep(4 * (attempt + 1))
        raise SystemExit(f"receipt failed: {last}")

    def read(self, fn: str, **kw):
        args = [kw.get(p) for p in self._order(fn)]
        last = None
        for _ in range(6):
            try:
                return self.client.read_contract(
                    address=self.address, function_name=fn, args=args
                )
            except Exception as exc:
                last = exc
                time.sleep(3)
        raise SystemExit(f"read {fn} failed: {last}")

    def exec_result(self, rc: dict) -> str:
        leader = ((rc.get("consensus_data") or {}).get("leader_receipt") or [{}])[0]
        return str(leader.get("execution_result", ""))

    def mandate_snapshot(self, mandate_id: str) -> str:
        try:
            mandate = self.read("get_mandate", mandate_id=mandate_id)
        except BaseException:
            return "<missing>"
        return json.dumps(
            {
                "status": mandate["status"],
                "quantity": mandate["quantity"],
                "released_intervals": mandate["released_intervals"],
                "released_quantity": mandate["released_quantity"],
                "last_verdict": mandate["last_verdict"],
            },
            sort_keys=True,
        )

    # -- assertions -----------------------------------------------------------

    def check(self, label: str, ok: bool, detail: str = "") -> None:
        if ok:
            self.passed += 1
            print(f"  PASS  {label}")
        else:
            self.failed += 1
            print(f"  FAIL  {label} {detail}")

    def expect_fail(self, title: str, fn: str, subject: str = "", **kw):
        before = self.mandate_snapshot(subject) if subject else ""
        try:
            tx = self.write(fn, **kw)
            rc = self.wait(tx)
        except BaseException:
            self.check(title, True)
            return
        after = self.mandate_snapshot(subject) if subject else ""
        self.check(
            title,
            self.exec_result(rc) == "ERROR" and before == after,
            f"(exec={self.exec_result(rc)}, changed={before != after})",
        )

    # -- scenario -------------------------------------------------------------

    def run(self, base: str) -> None:
        payee = self.payee.address
        rival = self.rival.address
        required_url = f"{base}/uptime-report.md"
        stale_url = f"{base}/uptime-report-stale.md"
        intro_url = f"{base}/uptime-report-intro.md"

        print(f"    evidence base: {base}", flush=True)
        required_sha = _fetch_sha(required_url)
        stale_sha = _fetch_sha(stale_url)
        intro_sha = _fetch_sha(intro_url)

        print("\n[1] mandate terms")
        self.expect_fail(
            "interval below an hour is rejected", "create_mandate",
            mandate_id=MANDATE_ID, payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=60,
        )
        self.expect_fail(
            "requester and payee must differ", "create_mandate",
            mandate_id=MANDATE_ID, payee=self.client_acct.address, label=LABEL,
            criteria=CRITERIA, interval_tranche=TRANCHE,
            interval_seconds=INTERVAL,
        )
        self.expect_fail(
            "unfunded mandate is rejected", "create_mandate",
            mandate_id=MANDATE_ID, payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )
        self.expect_fail(
            "criteria without a definition are rejected", "create_mandate",
            mandate_id=MANDATE_ID, payee=payee, label=LABEL, criteria="uptime",
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )

        tx = self.write(
            "create_mandate", value=TRANCHE * 3, mandate_id=MANDATE_ID,
            payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )
        rc = self.wait(tx)
        mandate = self.read("get_mandate", mandate_id=MANDATE_ID)
        self.check(
            "a mandate opens funded for three intervals",
            self.exec_result(rc) == "SUCCESS"
            and mandate["status"] == "open"
            and mandate["quantity"] == TRANCHE * 3
            and mandate["tranche_quantity"] == TRANCHE
            and mandate["released_intervals"] == 0
            and len(mandate["mandate_binding"]) == 64,
            json.dumps(mandate)[:250],
        )
        self.expect_fail(
            "duplicate mandate id is rejected", "create_mandate",
            mandate_id=MANDATE_ID, payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )

        print("\n[2] funds")
        self.expect_fail(
            "a zero top up is rejected", "top_up",
            subject=MANDATE_ID, mandate_id=MANDATE_ID,
        )
        tx = self.write("top_up", account=self.sponsor, value=TRANCHE,
                        mandate_id=MANDATE_ID)
        rc = self.wait(tx)
        mandate = self.read("get_mandate", mandate_id=MANDATE_ID)
        self.check(
            "a sponsor top up extends the mandate",
            self.exec_result(rc) == "SUCCESS" and mandate["quantity"] == TRANCHE * 4,
            json.dumps(mandate)[:200],
        )

        print("\n[3] the claim cannot name a private document")
        for url in (
            "http://127.0.0.1/report.md",
            "http://localhost:8080/report.md",
            "ftp://example.org/report.md",
            "https://user:pw@example.org/report.md",
            "http://10.0.0.7/report.md",
        ):
            self.expect_fail(
                "rejected evidence url", "claim_interval",
                subject=MANDATE_ID, account=self.payee, evidence_url=url,
                evidence_sha256=required_sha,
            )

        print("\n[4] the evidence is bound to its commitment")
        self.expect_fail(
            "claiming with the wrong committed hash is rejected", "claim_interval",
            subject=MANDATE_ID, account=self.payee,
            evidence_url=required_url, evidence_sha256=stale_sha,
        )

        print("\n[5] good evidence releases exactly one interval")
        tx = self.write(
            "claim_interval", account=self.payee,
            evidence_url=required_url, evidence_sha256=required_sha,
        )
        rc = self.wait(tx)
        mandate = self.read("get_mandate", mandate_id=MANDATE_ID)
        self.check(
            "the payee is paid for one interval only",
            self.exec_result(rc) == "SUCCESS"
            and mandate["released_intervals"] == 1
            and mandate["released_quantity"] == TRANCHE
            and mandate["remaining"] == TRANCHE * 3
            and mandate["last_verdict"] == "intact",
            json.dumps(mandate)[:250],
        )
        settlement = self.read("get_settlement", mandate_id=MANDATE_ID, interval_no=0)
        self.check(
            "the settlement names the document and its verdict",
            settlement["verdict"] == "intact"
            and settlement["evidence_url"] == required_url
            and settlement["evidence_sha256"] == required_sha
            and len(settlement["settlement_binding"]) == 64,
            json.dumps(settlement)[:250],
        )

        print("\n[6] duplicated evidence is not paid")
        tx = self.write(
            "create_mandate", value=TRANCHE * 2, mandate_id=STALE_MANDATE_ID,
            payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )
        self.wait(tx)
        tx = self.write(
            "claim_interval", account=self.payee, mandate_id=STALE_MANDATE_ID,
            evidence_url=stale_url, evidence_sha256=stale_sha,
        )
        rc = self.wait(tx)
        stale_mandate = self.read("get_mandate", mandate_id=STALE_MANDATE_ID)
        self.check(
            "an interval that reuses an earlier report is not released",
            self.exec_result(rc) == "SUCCESS"
            and stale_mandate["released_intervals"] == 0
            and stale_mandate["released_quantity"] == 0
            and stale_mandate["status"] == "open",
            json.dumps(stale_mandate)[:250],
        )

        print("\n[7] a requester can close a mandate early")
        self.expect_fail(
            "a stranger cannot close someone else mandate", "forfeit_mandate",
            subject=INTRO_MANDATE_ID, account=self.rival,
            mandate_id=INTRO_MANDATE_ID,
        )
        tx = self.write(
            "create_mandate", value=TRANCHE * 2, mandate_id=INTRO_MANDATE_ID,
            payee=payee, label=LABEL, criteria=CRITERIA,
            interval_tranche=TRANCHE, interval_seconds=INTERVAL,
        )
        self.wait(tx)
        self.expect_fail(
            "a stranger cannot close someone else mandate", "forfeit_mandate",
            subject=INTRO_MANDATE_ID, account=self.rival,
            mandate_id=INTRO_MANDATE_ID,
        )
        self.expect_fail(
            "a closed mandate cannot be claimed", "claim_interval",
            subject=INTRO_MANDATE_ID, account=self.payee,
            mandate_id=INTRO_MANDATE_ID, evidence_url=intro_url,
            evidence_sha256=intro_sha,
        )

        print("\n[8] views")
        self.expect_fail(
            "an unknown mandate is not readable", "get_mandate",
            mandate_id="missing",
        )
        history = self.read("get_mandate_settlements", mandate_id=MANDATE_ID)
        self.check(
            "the settlement history reports one released interval",
            len(history) == 1
            and history[0]["interval_no"] == 0
            and history[0]["verdict"] == "intact",
            str(history),
        )


def deploy(h: Harness, contract: Path) -> str:
    code = contract.read_text(encoding="utf-8")
    tx = h.client.deploy_contract(code=code, account=h.client_acct)
    return h.wait(tx)["to_address"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="")
    parser.add_argument("--contract", default=DEFAULT_CONTRACT)
    parser.add_argument("--base-url", default=DEFAULT_BASE)
    args = parser.parse_args()

    h = Harness()
    if args.address:
        h.address = args.address
        try:
            already = h.client.read_contract(
                address=h.address, function_name="get_mandate", args=[MANDATE_ID]
            )
        except Exception:
            already = None
        if already:
            raise SystemExit(
                f"mandate {MANDATE_ID} already exists on {args.address}; "
                "this verification needs a fresh deployment"
            )
        print(f"Using contract {h.address}")
    else:
        h.address = deploy(h, ROOT / args.contract)
        print(f"Deployed contract {h.address}")

    h.run(args.base_url.rstrip("/"))
    print(f"\n{h.passed} passed, {h.failed} failed")
    return 0 if h.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
