"""Studionet regression and real consensus checks. RPC errors are failures."""
from pathlib import Path
import argparse, hashlib, json, os
import genlayer_py as g
from genlayer_py import accounts
ROOT=Path(__file__).resolve().parents[1]

def load_key():
    key=os.environ.get("STUDIONET_PRIVATE_KEY", "").strip()
    if key: return key
    for p in (ROOT/".wallets/studionet.json", ROOT.parent/".wallets/studionet.json"):
        if p.exists(): return json.loads(p.read_text())["private_key"]
    raise RuntimeError("Set STUDIONET_PRIVATE_KEY or .wallets/studionet.json")

class Harness:
    def __init__(self):
        self.owner=accounts.create_account(load_key())
        self.client=g.create_client(chain=g.studionet,account=self.owner)
        self.fees=self.client.estimate_transaction_fees()
        self.records=[]; self.passed=0; self.address=""
    def save(self):
        (ROOT/"evidence/verification.json").write_text(json.dumps({
            "address":self.address,"chain_id":int(g.studionet.id),"passed":self.passed,
            "source_sha256":hashlib.sha256((ROOT/CONTRACT).read_bytes()).hexdigest(),
            "transactions":self.records},indent=2)+"\n",encoding="utf-8",newline="\n")
    def check(self,label,ok):
        assert ok,label
        self.passed+=1; print("PASS",label,flush=True); self.save()
    def receipt(self,tx):
        return self.client.wait_for_transaction_receipt(tx,wait_until="decided",interval=5000,retries=120)
    def write(self,fn,*,actor=None,value=0,consensus=False,error=None,**kwargs):
        tx=self.client.write_contract(address=self.address,function_name=fn,kwargs=kwargs,
            account=actor or self.owner,value=value,leader_only=not consensus,fees=self.fees)
        print(fn,tx,flush=True); rc=self.receipt(tx)
        cd=rc.get("consensus_data") or {}; leader=(cd.get("leader_receipt") or [{}])[0]
        result=leader.get("result"); gv=leader.get("genvm_result") or {}
        self.records.append({"function":fn,"tx":tx,"execution":leader.get("execution_result"),
            "result":result,"votes":cd.get("votes"),"stderr":gv.get("stderr"),"consensus":consensus})
        self.save()
        if error:
            self.check(fn+" rejects: "+error,leader.get("execution_result")=="ERROR" and error in str(result)+str(gv.get("stderr")))
        else:
            self.check(fn+" executes",leader.get("execution_result")=="SUCCESS")
            if consensus:
                votes=cd.get("votes") or {}
                agree=sum(str(v).lower()=="agree" for v in votes.values())
                self.check(fn+" validator majority",agree>=3 and 2*agree>len(votes))
        return rc
    def read(self,fn,**kwargs):
        return self.client.read_contract(address=self.address,function_name=fn,kwargs=kwargs)
    def deploy(self):
        tx=self.client.deploy_contract(code=(ROOT/CONTRACT).read_bytes(),account=self.owner,fees=self.fees,leader_only=True)
        print("deploy",tx,flush=True); rc=self.receipt(tx)
        leader=(rc.get("consensus_data") or {}).get("leader_receipt",[{}])[0]
        assert leader.get("execution_result")=="SUCCESS",str(leader.get("result"))
        self.address=rc["to_address"]; print("address",self.address,flush=True)
        self.records.append({"function":"deploy","tx":tx,"execution":"SUCCESS"}); self.save()
    def verify_messages(self):
        for record in self.records:
            if record.get("execution") != "SUCCESS": continue
            fn=record["function"]
            if fn not in ("claim_interval","forfeit_mandate","close_mandate"): continue
            payload=(record.get("result") or {}).get("payload") or {}
            assert isinstance(payload,dict) and "readable" in payload,fn+" missing result"
            result=json.loads(payload["readable"])
            expected=result["paid"] if fn=="claim_interval" else result["returned_quantity"]
            transaction=self.client.get_transaction(record["tx"])
            messages=transaction.get("messages") or []
            record["messages"]=messages
            record["lifecycle"]=transaction.get("lifecycle")
            if record.get("consensus"):
                self.check(fn+" accepted by network",(record["lifecycle"] or {}).get("outcome")=="accepted")
            self.check(fn+" emits exact transfer total",sum(int(m["value"]) for m in messages)==expected)
            if fn=="claim_interval" and expected:
                mandate=self.read("get_mandate",mandate_id=result["mandate_id"])
                self.check("payment targets fixed payee",len(messages)==1 and
                    messages[0]["recipient"].lower()==mandate["payee"].lower())
            if fn in ("forfeit_mandate","close_mandate") and expected:
                self.check("refund targets original requester",len(messages)==1 and
                    messages[0]["recipient"].lower()==result["returned_to"].lower())

    def verify_code(self):
        import base64
        response=self.client.provider.make_request("gen_getContractCode",[self.address])
        code=base64.b64decode(response["result"])
        self.check("deployed source matches local bytes",bytes(code)==(ROOT/CONTRACT).read_bytes())

def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--address",default=""); args=parser.parse_args()
    h=Harness()
    if args.address:
        h.address=args.address
        previous=ROOT/"evidence/verification.json"
        if previous.exists():
            old=json.loads(previous.read_text())
            if old.get("address")==args.address:
                h.records=old["transactions"]; h.passed=old["passed"]
    else: h.deploy()
    h.verify_code(); scenario(h); h.verify_messages(); print(f"{h.passed} passed, 0 failed",flush=True); h.save()

CONTRACT="contracts/integrity_window_grant.py"
BASE="https://raw.githubusercontent.com/dhozil/integrity-window-grant/523814c33d15f3cc84046c3e1308b209de4a8f1a/evidence"
CRITERIA=("Review one archival uptime report for node-eu-1 for April 2025. It must name April 2025, "
          "measured uptime and incident count. March 2025 is the wrong reporting period. The claim "
          "window is when the report is reviewed, not when uptime occurred.")

def scenario(h):
    payee,bad=accounts.create_account(),accounts.create_account()
    try:
        run_claims(h,payee,bad)
    except Exception:
        # The test payee is ephemeral. Surrender any open grants before exit.
        for mid in ("wrong-month","node-ops"):
            try:
                m=h.read("get_mandate",mandate_id=mid)
                if m["payee"].lower()==payee.address.lower() and m["status"]=="open":
                    h.write("forfeit_mandate",actor=payee,mandate_id=mid)
            except Exception as exc:
                print("Cleanup check",mid,type(exc).__name__,flush=True)
        raise

def run_claims(h,payee,bad):
    import urllib.request
    def verify_settlement(mid, month, digest, mandate):
        settled=h.read("get_settlement",mandate_id=mid,interval_no=0)
        h.records[-1]["settlement"]=settled
        report_key="node-eu-1:"+month
        expected=[f"Report: {report_key}",f"Verdict: {mandate['last_verdict']}",f"SHA-256: {digest}"]
        h.check(mid+" stored report and digest",settled["report_key"]==report_key and
                settled["evidence_sha256"]==digest and settled["verdict"]==mandate["last_verdict"])
        h.check(mid+" deterministic findings",settled["findings"]==mandate["last_findings"]==expected)
    def fund(mid,amount=300):
        h.write("create_mandate",value=amount,mandate_id=mid,payee=payee.address,
            label="Archival monthly node report review",criteria=CRITERIA,interval_tranche=100,interval_seconds=3600)
    fund("node-ops")
    h.write("create_mandate",value=100,mandate_id="zero-tranche",payee=payee.address,
            label="Invalid tranche",criteria=CRITERIA,interval_tranche=0,interval_seconds=3600,error="Tranche must be")
    h.write("top_up",value=100,mandate_id="node-ops")
    h.write("activate_mandate",actor=bad,mandate_id="node-ops",error="Only the payee")
    h.write("activate_mandate",actor=payee,mandate_id="node-ops")
    h.write("forfeit_mandate",mandate_id="node-ops",error="cannot be cancelled")
    good=BASE+"/uptime-report.md"
    sha=hashlib.sha256(urllib.request.urlopen(good,timeout=30).read()).hexdigest()
    h.write("claim_interval",actor=bad,mandate_id="node-ops",evidence_url=good,evidence_sha256=sha,error="Only the payee")
    h.write("claim_interval",actor=payee,mandate_id="node-ops",evidence_url="http://127.0.0.1/x",evidence_sha256=sha,error="public hostname")
    h.write("claim_interval",actor=payee,mandate_id="node-ops",evidence_url=good,evidence_sha256="0"*64,error="committed hash")
    h.write("claim_interval",actor=payee,consensus=True,mandate_id="node-ops",evidence_url=good,evidence_sha256=sha)
    m=h.read("get_mandate",mandate_id="node-ops")
    h.check("exactly one tranche recorded",m["released_quantity"]==100 and m["released_intervals"]==1 and m["remaining"]==300)
    verify_settlement("node-ops","2025-04",sha,m)
    h.write("claim_interval",actor=payee,mandate_id="node-ops",evidence_url=good,evidence_sha256=sha,error="already used")
    h.write("claim_interval",actor=payee,mandate_id="node-ops",evidence_url=good,evidence_sha256="1"*64,error="has not opened")
    stale=BASE+"/uptime-report-stale.md"
    stale_sha=hashlib.sha256(urllib.request.urlopen(stale,timeout=30).read()).hexdigest()
    fund("wrong-month",100)
    h.write("activate_mandate",actor=payee,mandate_id="wrong-month")
    h.write("claim_interval",actor=payee,consensus=True,mandate_id="wrong-month",evidence_url=stale,evidence_sha256=stale_sha)
    m=h.read("get_mandate",mandate_id="wrong-month")
    h.check("wrong reporting period never pays",m["released_quantity"]==0 and m["last_verdict"] in ("repaired","unresolved"))
    verify_settlement("wrong-month","2025-03",stale_sha,m)
    if m["status"]=="open": h.write("forfeit_mandate",actor=payee,mandate_id="wrong-month")
    else: h.write("close_mandate",mandate_id="wrong-month")
    h.write("forfeit_mandate",actor=payee,mandate_id="node-ops")
    m=h.read("get_mandate",mandate_id="node-ops")
    h.check("refund separate from payee accounting",m["released_quantity"]==100 and m["refunded_quantity"]==300 and m["remaining"]==0)
    h.write("close_mandate",mandate_id="node-ops",error="Nothing is left")
    fund("unused",100); h.write("forfeit_mandate",mandate_id="unused")
    h.check("unused mandate cancellation refunds",h.read("get_mandate",mandate_id="unused")["refunded_quantity"]==100)

if __name__=="__main__": main()
