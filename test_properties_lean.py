"""E4 - the 18 properties + challenge soundness + replay, on EduChainHybridLean (one slot per batch).
Verdicts are derived from the observed result: "enforced" only if the attack reverted.
Output: results/properties_lean.json
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eth_abi import encode
from web3 import Web3, EthereumTesterProvider
import merkle as M

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "build", "EduChainHybridLean.json")) as fh:
    ART = json.load(fh)
ERR = {bytes(Web3.keccak(text=f"{e['name']}()")[:4]): e["name"] for e in ART["abi"] if e["type"] == "error"}
R = lambda: os.urandom(32)
res = []


class Env:
    def __init__(self):
        self.w3 = Web3(EthereumTesterProvider()); a = self.w3.eth.accounts
        self.admin, self.engine, self.other, self.newadmin = a[0], a[1], a[2], a[4]
        self.student = Web3.to_checksum_address("0x" + "ab" * 20)
        r = self.w3.eth.get_transaction_receipt(self.w3.eth.contract(abi=ART["abi"], bytecode=ART["bytecode"]).constructor().transact({"from": self.admin}))
        self.c = self.w3.eth.contract(address=r.contractAddress, abi=ART["abi"])
        self.course, self.hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
        self.c.functions.setAIEngine(self.engine, True).transact({"from": self.admin})
        self.c.functions.configureCourse(self.course, self.hM, 40, True).transact({"from": self.admin})

    def tx(self, fn, s):
        return self.w3.eth.get_transaction_receipt(fn.transact({"from": s}))

    def rv(self, fn, s):
        try:
            fn.transact({"from": s}); return None
        except Exception as e:
            for sel, n in ERR.items():
                if str(sel) in str(e) or sel.hex() in str(e):
                    return n
            raise

    def op(self, score=70, model=None, course=None):
        return (self.student, course or self.course, score, model or self.hM, R(), R(), R())

    def batch(self, ops, model=None, sender=None, course=None):
        leaves = [M.prediction_leaf(*o) for o in ops]; root, lv = M.build(leaves)
        bd = (root, course or self.course, model or self.hM, sender or self.engine)
        err = self.rv(self.c.functions.submitPredictionBatch(bd[1], root, bd[2], len(leaves)), sender or self.engine)
        return err, (None if err else self.c.functions.nPredictionBatches().call() - 1), bd, leaves, lv


def rec(n, goal, prop, outcome, ev):
    if outcome == "enforced" and (ev is None or "None" in str(ev)):
        outcome = "FAILS: expected revert"
    res.append(dict(n=n, goal=goal, property=prop, outcome=outcome, evidence=str(ev)))
    print(f"{n:2d} {goal} {outcome:14s} {prop}  [{ev}]")


def challenge_case(label, bad_kw):
    e = Env(); bad = e.op(**bad_kw); ops = [e.op() for _ in range(3)] + [bad]
    err, bid, bd, leaves, lv = e.batch(ops)
    ok = e.c.functions.verifyPrediction(bid, bd, leaves[3], M.proof(lv, 3)).call()
    rc = e.tx(e.c.functions.challengePrediction(bid, bd, *bad, M.proof(lv, 3)), e.other)
    inv, deauth = e.c.functions.batchInvalid(bid).call(), not e.c.functions.isAIEngine(e.engine).call()
    return ("challengeable" if ok and inv and deauth else "fails"), f"accepted; {label} proven by third party ({rc.gasUsed:,} gas) -> batch invalid, engine de-authorised"


e = Env(); rec(1, "G1", "Only authorised engines submit", "enforced", e.batch([e.op()], sender=e.other)[0])
e = Env(); a = e.batch([e.op()], model=R())[0]; oc, ev = challenge_case("wrong model", {"model": R()})
rec(2, "G1", "Only the approved model hash is accepted", oc, f"batch-level {a}; leaf-level: {ev}")
oc, ev = challenge_case("score 1030", {"score": 1030}); rec(3, "G1", "Scores bounded to [0, 100]", oc, ev)
e = Env(); a = e.batch([e.op()], course=bytes(Web3.keccak(text="XXX")))[0]
e.tx(e.c.functions.configureCourse(e.course, e.hM, 40, False), e.admin); b = e.batch([e.op()])[0]
rec(4, "G1", "Unknown or inactive course rejected", "enforced" if a and b else "fails", f"{a}, {b}")
e = Env(); e.tx(e.c.functions.setAIEngine(e.engine, False), e.admin); rec(5, "G1", "Revoked engine can no longer submit", "enforced", e.batch([e.op()])[0])
e = Env(); _, bid, bd, leaves, lv = e.batch([e.op()])
fake = (bd[0], bd[1], bd[2], e.other)   # claim another engine produced the batch
rec(6, "G2", "Engine address committed for each prediction batch",
    "holds" if e.c.functions.verifyPrediction(bid, bd, leaves[0], []).call() and not e.c.functions.verifyPrediction(bid, fake, leaves[0], []).call() else "fails",
    "engine bound in batchCommit; a wrong engine makes verification fail")
e = Env(); e.tx(e.c.functions.closeCourse(e.course), e.admin)
rec(7, "G3", "No credential without official grade", "enforced", e.rv(e.c.functions.issueCredential(e.student, e.course), e.admin))
rec(8, "G3", "Only the registrar enters grades", "enforced", e.rv(e.c.functions.recordOfficialGrade(e.student, e.course, 90), e.engine))
e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 39), e.admin)
rec(9, "G3", "Threshold read from storage, not from the call", "enforced", e.rv(e.c.functions.issueCredential(e.student, e.course), e.admin))
e = Env(); e.batch([e.op(85)]); e.tx(e.c.functions.closeCourse(e.course), e.admin); e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 85), e.admin)
rec(10, "G4", "Record frozen after grading", "enforced", e.batch([e.op(5)])[0])
e.tx(e.c.functions.issueCredential(e.student, e.course), e.admin)
rec(11, "G4", "Record frozen after issuance", "enforced", f"{e.batch([e.op(5)])[0]}, {e.rv(e.c.functions.recordOfficialGrade(e.student, e.course, 5), e.admin)}")
rec(12, "G5", "No duplicate issuance", "enforced", e.rv(e.c.functions.issueCredential(e.student, e.course), e.admin))
e = Env(); e.tx(e.c.functions.closeCourse(e.course), e.admin); e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 80), e.admin)
rc = e.tx(e.c.functions.issueCredential(e.student, e.course), e.admin)
h = e.c.events.CredentialIssued().process_receipt(rc)[0]["args"]["credentialHash"]; r = e.c.functions.records(e.student, e.course).call()
rh = Web3.keccak(encode(["uint256", "address", "address", "bytes32", "uint8", "uint64"], [e.w3.eth.chain_id, e.c.address, e.student, e.course, r[0], r[2]]))
rec(13, "G5", "Credential hash recomputable from state", "holds" if rh == h else "fails", "")
rec(14, "G5", "Genuine credential verifies", "holds" if e.c.functions.verifyCredential(e.student, e.course, h).call() else "fails", "")
rec(15, "G5", "Forged hash rejected", "holds" if not e.c.functions.verifyCredential(e.student, e.course, R()).call() else "fails", "")
e.tx(e.c.functions.revokeCredential(e.student, e.course), e.admin)
rec(16, "G5", "Revoked credential no longer verifies", "holds" if not e.c.functions.verifyCredential(e.student, e.course, h).call() else "fails", "")
e = Env(); e.tx(e.c.functions.transferAdmin(e.newadmin), e.admin); still = e.c.functions.admin().call() == e.admin
pend = e.rv(e.c.functions.configureCourse(e.course, e.hM, 0, True), e.newadmin); e.tx(e.c.functions.acceptAdmin(), e.newadmin)
rec(17, "G6", "Two-step admin transfer", "holds" if still and e.c.functions.admin().call() == e.newadmin else "fails", "")
rec(18, "G6", "Pending admin cannot act before accepting", "enforced", pend)
# challenge soundness and replay
e = Env(); ops = [e.op() for _ in range(4)]; _, bid, bd, leaves, lv = e.batch(ops)
honest = e.rv(e.c.functions.challengePrediction(bid, bd, *ops[2], M.proof(lv, 2)), e.other)
forged = e.rv(e.c.functions.challengePrediction(bid, bd, *e.op(1030), M.proof(lv, 2)), e.other)
wrongdata = e.rv(e.c.functions.challengePrediction(bid, (bd[0], bd[1], bd[2], e.other), *ops[2], M.proof(lv, 2)), e.other)
rec(19, "--", "Honest leaf cannot be challenged", "holds" if honest == "NoViolation" else "fails", honest)
rec(20, "--", "Forged opening not in the batch is rejected", "holds" if forged == "NotInBatch" else "fails", forged)
rec(21, "--", "Wrong batch data (e.g. framing another engine) is rejected", "holds" if wrongdata == "WrongBatchData" else "fails", wrongdata)
e = Env(); bad = e.op(1030); _, bid, bd, leaves, lv = e.batch([e.op(), bad])
e.tx(e.c.functions.challengePrediction(bid, bd, *bad, M.proof(lv, 1)), e.other); e.tx(e.c.functions.setAIEngine(e.engine, True), e.admin)
rp = e.rv(e.c.functions.challengePrediction(bid, bd, *bad, M.proof(lv, 1)), e.other)
rec(22, "--", "Challenge replay rejected; re-authorised engine stays authorised",
    "holds" if rp == "AlreadyInvalid" and e.c.functions.isAIEngine(e.engine).call() else "fails", rp)

with open(os.path.join(HERE, "results", "properties_lean.json"), "w") as fh:
    json.dump({"status": "NEW experiment E4 (STSE study), 2026-12-21", "results": res}, fh, indent=1)
cnt = {}
for r in res:
    if r["n"] <= 18:
        cnt[r["outcome"]] = cnt.get(r["outcome"], 0) + 1
print("D2-lean", cnt, "| extra checks:", [r["outcome"] for r in res if r["n"] > 18])
