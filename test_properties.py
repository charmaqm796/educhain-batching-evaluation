"""The 18 security properties of Table V (EduChain paper), tested on the per-record baseline contract.
Each test sends the attack transaction and checks that it reverts, or that verification answers
as expected. Usage: python test_properties.py EduChainCredentialsV2b
"""
import json, os, sys
from eth_abi import encode
from web3 import Web3, EthereumTesterProvider
from web3.exceptions import ContractLogicError

VARIANT = sys.argv[1] if len(sys.argv) > 1 else "EduChainCredentialsV2b"
HERE = os.path.dirname(os.path.abspath(__file__))
art = json.load(open(os.path.join(HERE, "build", VARIANT + ".json")))


def fresh():
    w3 = Web3(EthereumTesterProvider())
    acc = w3.eth.accounts
    C = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
    r = w3.eth.get_transaction_receipt(C.constructor().transact({"from": acc[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    ctx = dict(w3=w3, c=c, admin=acc[0], engine=acc[1], other=acc[2], student=acc[3], newadmin=acc[4],
               course=Web3.keccak(text="BBB-2014J"), hM=Web3.keccak(text="model"),
               hx=Web3.keccak(text="x"), hR=Web3.keccak(text="r"))
    c.functions.setAIEngine(ctx["engine"], True).transact({"from": ctx["admin"]})
    c.functions.configureCourse(ctx["course"], ctx["hM"], 40, True).transact({"from": ctx["admin"]})
    return ctx


ERRORS = {Web3.keccak(text=f"{e['name']}()")[:4]: e["name"] for e in art["abi"] if e["type"] == "error"}
LOG = []


def reverts(call, sender):
    """True only if the transaction reverts with one of the contract's custom errors."""
    try:
        call.transact({"from": sender})
        return False
    except Exception as e:  # eth-tester raises TransactionFailed, web3 may raise ContractLogicError
        msg = str(e)
        hit = [name for sel, name in ERRORS.items() if str(bytes(sel)) in msg or bytes(sel).hex() in msg]
        if hit:
            LOG.append(hit[0]); return True
        raise


def evaluate(k, score=70):
    k["c"].functions.recordEvaluation(k["student"], k["course"], score, k["hM"], k["hx"], k["hR"]).transact({"from": k["engine"]})


def issue(k, grade=80):
    evaluate(k)
    k["c"].functions.recordOfficialGrade(k["student"], k["course"], grade).transact({"from": k["admin"]})
    tx = k["c"].functions.issueCredential(k["student"], k["course"]).transact({"from": k["admin"]})
    ev = k["c"].events.CredentialIssued().process_receipt(k["w3"].eth.get_transaction_receipt(tx))
    return ev[0]["args"]["credentialHash"]


def t(goal, name):
    def deco(f):
        tests.append((goal, name, f)); return f
    return deco
tests = []

@t("G1", "Only authorised engines submit")
def _(k): return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 70, k["hM"], k["hx"], k["hR"]), k["other"])

@t("G1", "Only the approved model hash is accepted")
def _(k): return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 70, Web3.keccak(text="rogue"), k["hx"], k["hR"]), k["engine"])

@t("G1", "Scores bounded to [0, 100]")
def _(k): return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 101, k["hM"], k["hx"], k["hR"]), k["engine"])

@t("G1", "Unknown or inactive course rejected")
def _(k):
    unknown = reverts(k["c"].functions.recordEvaluation(k["student"], Web3.keccak(text="XXX"), 70, k["hM"], k["hx"], k["hR"]), k["engine"])
    k["c"].functions.configureCourse(k["course"], k["hM"], 40, False).transact({"from": k["admin"]})
    inactive = reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 70, k["hM"], k["hx"], k["hR"]), k["engine"])
    return unknown and inactive

@t("G1", "Revoked engine can no longer submit")
def _(k):
    k["c"].functions.setAIEngine(k["engine"], False).transact({"from": k["admin"]})
    return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 70, k["hM"], k["hx"], k["hR"]), k["engine"])

@t("G2", "Engine address stored for each prediction")
def _(k):
    evaluate(k)
    rec = k["c"].functions.records(k["student"], k["course"]).call()
    return rec[3] == k["engine"]

@t("G3", "No credential without official grade")
def _(k):
    evaluate(k, 99)
    return reverts(k["c"].functions.issueCredential(k["student"], k["course"]), k["admin"])

@t("G3", "Only the registrar enters grades")
def _(k):
    evaluate(k)
    return (reverts(k["c"].functions.recordOfficialGrade(k["student"], k["course"], 90), k["engine"])
            and reverts(k["c"].functions.recordOfficialGrade(k["student"], k["course"], 90), k["other"]))

@t("G3", "Threshold read from storage, not from the call")
def _(k):
    names = [i["name"] for i in next(f for f in art["abi"] if f.get("name") == "issueCredential")["inputs"]]
    evaluate(k, 99)  # high prediction, low official grade
    k["c"].functions.recordOfficialGrade(k["student"], k["course"], 39).transact({"from": k["admin"]})
    below = reverts(k["c"].functions.issueCredential(k["student"], k["course"]), k["admin"])
    return below and names == ["student", "course"]

@t("G4", "Record frozen after grading")
def _(k):
    evaluate(k)
    k["c"].functions.recordOfficialGrade(k["student"], k["course"], 80).transact({"from": k["admin"]})
    return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 5, k["hM"], k["hx"], k["hR"]), k["engine"])

@t("G4", "Record frozen after issuance")
def _(k):
    issue(k)
    return reverts(k["c"].functions.recordEvaluation(k["student"], k["course"], 5, k["hM"], k["hx"], k["hR"]), k["engine"])

@t("G5", "No duplicate issuance")
def _(k):
    issue(k)
    return reverts(k["c"].functions.issueCredential(k["student"], k["course"]), k["admin"])

@t("G5", "Credential hash recomputable from state")
def _(k):
    h = issue(k)
    rec = k["c"].functions.records(k["student"], k["course"]).call()
    # Record getter order: predictedScore, officialGrade, status, engine, evaluatedAt, issuedAt, hM, hx, hR[, hC]
    data = encode(["uint256", "address", "address", "bytes32", "uint8", "uint8", "bytes32", "bytes32", "bytes32", "uint64"],
                  [k["w3"].eth.chain_id, k["c"].address, k["student"], k["course"], rec[1], rec[0], rec[6], rec[7], rec[8], rec[5]])
    return Web3.keccak(data) == h

@t("G5", "Genuine credential verifies")
def _(k):
    h = issue(k)
    return k["c"].functions.verifyCredential(k["student"], k["course"], h).call() is True

@t("G5", "Forged hash rejected")
def _(k):
    issue(k)
    return k["c"].functions.verifyCredential(k["student"], k["course"], Web3.keccak(text="forged")).call() is False

@t("G5", "Revoked credential no longer verifies")
def _(k):
    h = issue(k)
    k["c"].functions.revokeCredential(k["student"], k["course"]).transact({"from": k["admin"]})
    return k["c"].functions.verifyCredential(k["student"], k["course"], h).call() is False

@t("G6", "Two-step admin transfer")
def _(k):
    k["c"].functions.transferAdmin(k["newadmin"]).transact({"from": k["admin"]})
    still_old = k["c"].functions.admin().call() == k["admin"]
    k["c"].functions.acceptAdmin().transact({"from": k["newadmin"]})
    return still_old and k["c"].functions.admin().call() == k["newadmin"]

@t("G6", "Pending admin cannot act before accepting")
def _(k):
    k["c"].functions.transferAdmin(k["newadmin"]).transact({"from": k["admin"]})
    return reverts(k["c"].functions.configureCourse(k["course"], k["hM"], 0, True), k["newadmin"])


results = []
for goal, name, f in tests:
    try:
        ok = bool(f(fresh()))
    except Exception as e:
        ok = False; name += f"  [error: {type(e).__name__}: {e}]"
    results.append({"goal": goal, "property": name, "holds": ok, "revert_errors": list(LOG)})
    print(f"{goal}  {'PASS' if ok else 'FAIL'}  {name}   {','.join(LOG)}")
    LOG.clear()
n = sum(r["holds"] for r in results)
print(f"{VARIANT}: {n}/{len(results)} properties hold")
os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", f"properties_{VARIANT}.json"), "w") as fh:
    json.dump({"status": "Implementation of the per-record EduChain design (V2b baseline)", "variant": VARIANT,
               "passed": n, "total": len(results), "results": results}, fh, indent=1)
