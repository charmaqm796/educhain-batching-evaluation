"""The 18 EduChain security properties, re-examined for the two NEW designs of the STSE study.

For every property and design, an executable scenario establishes one of:
  enforced       the attack transaction reverts
  challengeable  the attack is accepted, but anyone holding the leaf opening can prove it on-chain;
                 the proof invalidates the batch and de-authorises the engine
  audit-only     the attack is accepted and the contract offers no on-chain way to prove it;
                 only an off-chain audit with the institution's data can detect it
  holds          a verification property behaves as required
Usage: python test_properties_designs.py   -> results/properties_designs.json
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M
HYBRID = os.environ.get("HYBRID", "EduChainHybrid")  # set HYBRID=EduChainHybridFixed for the audited fix

HERE = os.path.dirname(os.path.abspath(__file__))
ART = {n: json.load(open(os.path.join(HERE, "build", n + ".json"))) for n in ["EduChainBatch", HYBRID]}
R = lambda: os.urandom(32)


class Env:
    def __init__(self, name):
        self.name = name
        self.w3 = Web3(EthereumTesterProvider())
        a = self.w3.eth.accounts
        self.admin, self.engine, self.other, self.newadmin = a[0], a[1], a[2], a[4]
        self.student = Web3.to_checksum_address("0x" + "ab" * 20)
        art = ART[name]
        C = self.w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        r = self.w3.eth.get_transaction_receipt(C.constructor().transact({"from": self.admin}))
        self.c = self.w3.eth.contract(address=r.contractAddress, abi=art["abi"])
        self.errors = {bytes(Web3.keccak(text=f"{e['name']}()")[:4]): e["name"] for e in art["abi"] if e["type"] == "error"}
        self.course, self.hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
        self.tx(self.c.functions.setAIEngine(self.engine, True), self.admin)
        self.tx(self.c.functions.configureCourse(self.course, self.hM, 40, True), self.admin)

    def tx(self, fn, sender):
        return self.w3.eth.get_transaction_receipt(fn.transact({"from": sender}))

    def reverts(self, fn, sender):
        try:
            fn.transact({"from": sender}); return None
        except Exception as e:
            for sel, name in self.errors.items():
                if str(sel) in str(e) or sel.hex() in str(e):
                    return name
            raise

    # one prediction batch; returns (batch id, openings, levels)
    def pred_batch(self, openings, declared_model=None, sender=None, course=None):
        leaves = [M.prediction_leaf(*o) for o in openings]
        root, lv = M.build(leaves)
        fn = self.c.functions.submitPredictionBatch(course or self.course, root, declared_model or self.hM, len(leaves))
        err = self.reverts(fn, sender or self.engine)
        bid = None if err else self.c.functions.nPredictionBatches().call() - 1
        # D2-att only: the registrar accepts the batch (in the protocol, after registrar_check.py).
        # Here it accepts unconditionally, to test what remains on-chain if the registrar errs.
        if bid is not None and any(f.get("name") == "acceptBatch" for f in self.c.abi):
            self.c.functions.acceptBatch(bid).transact({"from": self.admin})
        return err, bid, leaves, lv

    def opening(self, score=70, model=None, course=None, student=None):
        return (student or self.student, course or self.course, score, model or self.hM, R(), R(), R())

    def challenge(self, bid, o, leaves, lv, idx, sender=None):
        return self.c.functions.challengePrediction(bid, *o, M.proof(lv, idx))


res = []
def record(design, n, goal, prop, outcome, evidence):
    # AUDIT FIX (21/12): a verdict "enforced" is accepted only if the attack actually reverted
    if outcome == "enforced" and (evidence is None or "None" in str(evidence)):
        outcome = "FAILS: expected revert"
    res.append(dict(design=design, n=n, goal=goal, property=prop, outcome=outcome, evidence=evidence))
    print(f"{design:7s} {n:2d} {goal} {outcome:14s} {prop}  [{evidence}]")


def challenge_outcome(e, o_bad, label):
    """Bad leaf hidden among honest ones; returns outcome for the hybrid design."""
    ops = [e.opening() for _ in range(3)] + [o_bad]
    err, bid, leaves, lv = e.pred_batch(ops)
    if err:
        return "enforced", f"batch reverted {err}"
    ok_before = e.c.functions.verifyPrediction(bid, leaves[3], M.proof(lv, 3)).call()
    rc = e.tx(e.challenge(bid, o_bad, leaves, lv, 3), e.other)  # challenged by a third party
    ev = e.c.events.ViolationProven().process_receipt(rc)[0]["args"]
    invalid = e.c.functions.batchInvalid(bid).call(); deauth = not e.c.functions.isAIEngine(e.engine).call()
    assert ok_before and invalid and deauth
    return "challengeable", f"accepted; {label} proven by third party (reason {ev['reason']}, {rc.gasUsed:,} gas) -> batch invalid, engine de-authorised"


# ============================================================ D1: pure batching
D = "D1"
e = Env("EduChainBatch")
record(D, 1, "G1", "Only authorised engines submit", "enforced", e.pred_batch([e.opening()], sender=e.other)[0])
e = Env("EduChainBatch"); err = e.pred_batch([e.opening()], declared_model=R())[0]
e2 = Env("EduChainBatch"); err2, _, _, _ = e2.pred_batch([e2.opening(), e2.opening(model=R())])
record(D, 2, "G1", "Only the approved model hash is accepted", "audit-only" if (err and err2 is None) else "unexpected",
       f"declared model checked per batch ({err}); a leaf with another model inside a valid batch is accepted ({'reverted' if err2 else 'no revert'})")
e = Env("EduChainBatch"); err, _, _, _ = e.pred_batch([e.opening(), e.opening(score=1030)])
record(D, 3, "G1", "Scores bounded to [0, 100]", "audit-only" if err is None else "enforced", "leaf with score 1030 accepted" if err is None else err)
e = Env("EduChainBatch"); a = e.pred_batch([e.opening()], course=bytes(Web3.keccak(text="XXX")))[0]
e.tx(e.c.functions.configureCourse(e.course, e.hM, 40, False), e.admin); b = e.pred_batch([e.opening()])[0]
record(D, 4, "G1", "Unknown or inactive course rejected", "enforced" if a and b else "audit-only", f"{a}, {b}")
e = Env("EduChainBatch"); e.tx(e.c.functions.setAIEngine(e.engine, False), e.admin)
record(D, 5, "G1", "Revoked engine can no longer submit", "enforced", e.pred_batch([e.opening()])[0])
e = Env("EduChainBatch"); _, bid, _, _ = e.pred_batch([e.opening()])
record(D, 6, "G2", "Engine address stored for each prediction", "holds" if e.c.functions.predictionBatches(bid).call()[3] == e.engine else "fails", "stored once per batch")
# Same attacker as for V2b and D2: the registrar issues a credential although no official grade was recorded.
e = Env("EduChainBatch"); leaf = M.credential_leaf(e.student, e.course, 85, R())
err = e.reverts(e.c.functions.submitCredentialBatch(e.course, leaf, 1), e.admin)
ok = err is None and e.c.functions.verifyCredential(0, leaf, []).call()
record(D, 7, "G3", "No credential without official grade", "audit-only" if ok else "enforced",
       "credential accepted and verifies although no official grade was recorded" if ok else err)
record(D, 8, "G3", "Only the registrar enters grades", "enforced", e.reverts(e.c.functions.submitCredentialBatch(e.course, R(), 1), e.other))
e = Env("EduChainBatch"); leaf = M.credential_leaf(e.student, e.course, 0, R()); root, lv = M.build([leaf])
ok = e.reverts(e.c.functions.submitCredentialBatch(e.course, root, 1), e.admin) is None and e.c.functions.verifyCredential(0, leaf, []).call()
record(D, 9, "G3", "Threshold read from storage, not from the call", "audit-only" if ok else "enforced", "credential leaf with grade 0 (threshold 40) accepted and verifies")
for n, prop in [(10, "Record frozen after grading"), (11, "Record frozen after issuance")]:
    e = Env("EduChainBatch"); o = e.opening(85); _, bid, leaves, lv = e.pred_batch([o])
    cl = M.credential_leaf(e.student, e.course, 85, R()); e.tx(e.c.functions.submitCredentialBatch(e.course, cl, 1), e.admin)
    err, bid2, _, _ = e.pred_batch([e.opening(5)])
    old_ok = e.c.functions.verifyPrediction(bid, leaves[0], []).call()
    record(D, n, "G4", prop, "audit-only" if err is None else "enforced",
           f"new prediction (score 5) accepted after issuance; append-only: old leaf still verifies ({old_ok}), nothing overwritten")
e = Env("EduChainBatch")
l1, l2 = M.credential_leaf(e.student, e.course, 80, R()), M.credential_leaf(e.student, e.course, 95, R())
e.tx(e.c.functions.submitCredentialBatch(e.course, l1, 1), e.admin); e.tx(e.c.functions.submitCredentialBatch(e.course, l2, 1), e.admin)
both = e.c.functions.verifyCredential(0, l1, []).call() and e.c.functions.verifyCredential(1, l2, []).call()
record(D, 12, "G5", "No duplicate issuance", "audit-only" if both else "enforced", "two credentials for the same student both verify")
e = Env("EduChainBatch"); salt = R(); leaves = [M.credential_leaf(e.student, e.course, 80, salt)] + [R() for _ in range(5)]
root, lv = M.build(leaves); e.tx(e.c.functions.submitCredentialBatch(e.course, root, 6), e.admin)
recomputed = M.credential_leaf(e.student, e.course, 80, salt)
record(D, 13, "G5", "Credential hash recomputable from state", "holds" if M.verify(recomputed, M.proof(lv, 0), root) else "fails", "leaf recomputed from the holder's opening + proof")
record(D, 14, "G5", "Genuine credential verifies", "holds" if e.c.functions.verifyCredential(0, recomputed, M.proof(lv, 0)).call() else "fails", "Merkle proof, 3 siblings")
record(D, 15, "G5", "Forged hash rejected", "holds" if not e.c.functions.verifyCredential(0, R(), M.proof(lv, 0)).call() else "fails", "")
e.tx(e.c.functions.revokeCredential(recomputed), e.admin)
record(D, 16, "G5", "Revoked credential no longer verifies", "holds" if not e.c.functions.verifyCredential(0, recomputed, M.proof(lv, 0)).call() else "fails", "revocation list keyed by leaf")
e = Env("EduChainBatch"); e.tx(e.c.functions.transferAdmin(e.newadmin), e.admin); still = e.c.functions.admin().call() == e.admin
pend = e.reverts(e.c.functions.configureCourse(e.course, e.hM, 0, True), e.newadmin)
e.tx(e.c.functions.acceptAdmin(), e.newadmin)
record(D, 17, "G6", "Two-step admin transfer", "holds" if still and e.c.functions.admin().call() == e.newadmin else "fails", "")
record(D, 18, "G6", "Pending admin cannot act before accepting", "enforced" if pend else "fails", pend)

# ============================================================ D2: hybrid
D = "D2"
H = lambda: Env(HYBRID)
e = H(); record(D, 1, "G1", "Only authorised engines submit", "enforced", e.pred_batch([e.opening()], sender=e.other)[0])
e = H(); err = e.pred_batch([e.opening()], declared_model=R())[0]
e2 = H(); oc, ev = challenge_outcome(e2, e2.opening(model=R()), "wrong model")
record(D, 2, "G1", "Only the approved model hash is accepted", oc, f"declared model checked per batch ({err}); leaf-level: {ev}")
e = H(); oc, ev = challenge_outcome(e, e.opening(score=1030), "score 1030")
record(D, 3, "G1", "Scores bounded to [0, 100]", oc, ev)
e = H(); a = e.pred_batch([e.opening()], course=bytes(Web3.keccak(text="XXX")))[0]
e.tx(e.c.functions.configureCourse(e.course, e.hM, 40, False), e.admin); b = e.pred_batch([e.opening()])[0]
record(D, 4, "G1", "Unknown or inactive course rejected", "enforced" if a and b else "fails", f"{a}, {b}")
e = H(); e.tx(e.c.functions.setAIEngine(e.engine, False), e.admin)
record(D, 5, "G1", "Revoked engine can no longer submit", "enforced", e.pred_batch([e.opening()])[0])
e = H(); _, bid, _, _ = e.pred_batch([e.opening()])
record(D, 6, "G2", "Engine address stored for each prediction", "holds" if e.c.functions.predictionBatches(bid).call()[3] == e.engine else "fails", "stored once per batch")
e = H(); e.tx(e.c.functions.closeCourse(e.course), e.admin)
record(D, 7, "G3", "No credential without official grade", "enforced", e.reverts(e.c.functions.issueCredential(e.student, e.course), e.admin))
record(D, 8, "G3", "Only the registrar enters grades", "enforced", e.reverts(e.c.functions.recordOfficialGrade(e.student, e.course, 90), e.engine))
e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 39), e.admin)
record(D, 9, "G3", "Threshold read from storage, not from the call", "enforced", e.reverts(e.c.functions.issueCredential(e.student, e.course), e.admin))
e = H(); e.pred_batch([e.opening(85)]); e.tx(e.c.functions.closeCourse(e.course), e.admin)
e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 85), e.admin)
record(D, 10, "G4", "Record frozen after grading", "enforced", e.pred_batch([e.opening(5)])[0])
e.tx(e.c.functions.issueCredential(e.student, e.course), e.admin)
record(D, 11, "G4", "Record frozen after issuance", "enforced", f"{e.pred_batch([e.opening(5)])[0]}, {e.reverts(e.c.functions.recordOfficialGrade(e.student, e.course, 5), e.admin)}")
record(D, 12, "G5", "No duplicate issuance", "enforced", e.reverts(e.c.functions.issueCredential(e.student, e.course), e.admin))
e = H(); e.tx(e.c.functions.closeCourse(e.course), e.admin); e.tx(e.c.functions.recordOfficialGrade(e.student, e.course, 80), e.admin)
rc = e.tx(e.c.functions.issueCredential(e.student, e.course), e.admin)
h = e.c.events.CredentialIssued().process_receipt(rc)[0]["args"]["credentialHash"]
rec = e.c.functions.records(e.student, e.course).call()
from eth_abi import encode
re_h = Web3.keccak(encode(["uint256", "address", "address", "bytes32", "uint8", "uint64"],
                          [e.w3.eth.chain_id, e.c.address, e.student, e.course, rec[0], rec[2]]))
record(D, 13, "G5", "Credential hash recomputable from state", "holds" if re_h == h else "fails", "")
record(D, 14, "G5", "Genuine credential verifies", "holds" if e.c.functions.verifyCredential(e.student, e.course, h).call() else "fails", "")
record(D, 15, "G5", "Forged hash rejected", "holds" if not e.c.functions.verifyCredential(e.student, e.course, R()).call() else "fails", "")
e.tx(e.c.functions.revokeCredential(e.student, e.course), e.admin)
record(D, 16, "G5", "Revoked credential no longer verifies", "holds" if not e.c.functions.verifyCredential(e.student, e.course, h).call() else "fails", "")
e = H(); e.tx(e.c.functions.transferAdmin(e.newadmin), e.admin); still = e.c.functions.admin().call() == e.admin
pend = e.reverts(e.c.functions.configureCourse(e.course, e.hM, 0, True), e.newadmin)
e.tx(e.c.functions.acceptAdmin(), e.newadmin)
record(D, 17, "G6", "Two-step admin transfer", "holds" if still and e.c.functions.admin().call() == e.newadmin else "fails", "")
record(D, 18, "G6", "Pending admin cannot act before accepting", "enforced" if pend else "fails", pend)

# ----------------------------------------------- soundness of the challenge mechanism (D2)
e = H(); ops = [e.opening() for _ in range(4)]; _, bid, leaves, lv = e.pred_batch(ops)
honest = e.reverts(e.challenge(bid, ops[2], leaves, lv, 2), e.other)
fake = e.opening(score=1030)
forged = e.reverts(e.c.functions.challengePrediction(bid, *fake, M.proof(lv, 2)), e.other)
still_auth = e.c.functions.isAIEngine(e.engine).call() and not e.c.functions.batchInvalid(bid).call()
record("D2", 19, "--", "Honest leaf cannot be challenged (no false penalty)", "holds" if honest == "NoViolation" and still_auth else "fails", honest)
record("D2", 20, "--", "Forged opening not in the batch is rejected", "holds" if forged == "NotInBatch" and still_auth else "fails", forged)

os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", "properties_designs" + {"EduChainHybrid": "", "EduChainHybridFixed": "_fixed"}.get(HYBRID, "_" + HYBRID) + ".json"), "w") as fh:
    json.dump({"status": "NEW experiment (STSE study), 2026-12-21", "results": res}, fh, indent=1)
for d in ["D1", "D2"]:
    rows = [r for r in res if r["design"] == d and r["n"] <= 18]
    cnt = {k: sum(r["outcome"] == k for r in rows) for k in sorted(set(r["outcome"] for r in rows))}
    print(d, cnt)
