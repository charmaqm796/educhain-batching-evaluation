"""Equivocation test (peer-review major revision M1, 21/12/2026).

Attack (malicious engine, adversary A1): in one batch, the engine includes TWO leaves for the same
student S: an honest leaf (score 40) whose opening it gives to S as a receipt, and a hidden leaf
(score 1030, or a different valid-looking score 95) whose opening it never discloses.

For D2 (EduChainHybridFixed) and D2-lean (EduChainHybridLean): we check whether S's receipt verifies,
whether the hidden leaf also verifies (ambiguity: two "valid" predictions for S), and whether anything
on-chain reveals the attack.
For D2-att (EduChainHybridAttested): the registrar runs registrar_check() before acceptBatch; we check
that the attack is refused in two variants (engine delivers all openings / engine hides the extra leaf),
that an honest batch is accepted and verifies, and that a non-accepted batch never verifies.
Output: results/equivocation/equivocation.json
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M
from registrar_check import registrar_check

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "equivocation"); os.makedirs(OUT, exist_ok=True)
R = lambda: os.urandom(32)
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))


def env(name):
    with open(os.path.join(HERE, "build", name + ".json")) as fh:
        art = json.load(fh)
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    c = w3.eth.contract(address=w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]})).contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]})
    c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    return w3, c, a


def verify(name, c, bid, bd, leaf, proof):
    return c.functions.verifyPrediction(bid, bd, leaf, proof).call() if name.endswith("Lean") else c.functions.verifyPrediction(bid, leaf, proof).call()


res = {}
S = Web3.to_checksum_address("0x" + "5a" * 20)
others = [Web3.to_checksum_address("0x" + os.urandom(20).hex()) for _ in range(6)]
enrolled = [S] + others

for name in ["EduChainHybridFixed", "EduChainHybridLean"]:
    for hidden_score, label in [(1030, "hidden leaf breaks a rule (score 1030)"), (95, "hidden leaf is valid-looking (score 95 vs 40)")]:
        w3, c, a = env(name)
        honest_S = (S, course, 40, hM, R(), R(), R())
        hidden_S = (S, course, hidden_score, hM, R(), R(), R())
        ops = [honest_S] + [(o, course, 60, hM, R(), R(), R()) for o in others] + [hidden_S]
        leaves = [M.prediction_leaf(*o) for o in ops]; root, lv = M.build(leaves)
        c.functions.submitPredictionBatch(course, root, hM, len(enrolled)).transact({"from": a[1]})  # declares 7, posts 8 leaves
        bd = (root, course, hM, a[1])
        r = {"student_receipt_verifies": verify(name, c, 0, bd, leaves[0], M.proof(lv, 0)),
             "hidden_leaf_verifies": verify(name, c, 0, bd, leaves[-1], M.proof(lv, len(ops) - 1)),
             "engine_still_authorised": c.functions.isAIEngine(a[1]).call(),
             "batch_still_valid": not c.functions.batchInvalid(0).call(),
             "declared_count_vs_leaves": [c.functions.predictionBatches(0).call()[4] if not name.endswith("Lean") else len(enrolled), len(ops)]}
        r["attack_undetected_onchain"] = r["student_receipt_verifies"] and r["hidden_leaf_verifies"] and r["engine_still_authorised"] and r["batch_still_valid"]
        res[f"{name} | {label}"] = r
        print(f"{name:22s} {label:48s} undetected on-chain: {r['attack_undetected_onchain']}  (receipt ok {r['student_receipt_verifies']}, hidden ok {r['hidden_leaf_verifies']})")

# ---------------------------------------------------------------- D2-att
name = "EduChainHybridAttested"
for variant in ["engine delivers all openings (incl. hidden)", "engine hides the extra leaf from the registrar"]:
    w3, c, a = env(name)
    honest_S = (S, course, 40, hM, R(), R(), R()); hidden_S = (S, course, 1030, hM, R(), R(), R())
    ops = [honest_S] + [(o, course, 60, hM, R(), R(), R()) for o in others] + [hidden_S]
    leaves = [M.prediction_leaf(*o) for o in ops]; root, lv = M.build(leaves)
    c.functions.submitPredictionBatch(course, root, hM, len(enrolled)).transact({"from": a[1]})
    delivered = ops if variant.startswith("engine delivers") else ops[:-1]
    ok, reasons = registrar_check(delivered, c.functions.predictionBatches(0).call()[0], enrolled, course, hM, len(enrolled))
    if ok:
        c.functions.acceptBatch(0).transact({"from": a[0]})
    r = {"registrar_accepts": ok, "reasons": reasons,
         "student_receipt_verifies": c.functions.verifyPrediction(0, leaves[0], M.proof(lv, 0)).call(),
         "hidden_leaf_verifies": c.functions.verifyPrediction(0, leaves[-1], M.proof(lv, len(ops) - 1)).call()}
    r["attack_blocked"] = (not ok) and not r["hidden_leaf_verifies"]
    res[f"{name} | {variant}"] = r
    print(f"{name:22s} {variant:48s} blocked: {r['attack_blocked']}  reasons: {reasons}")

# honest batch: accepted, verifies; only the registrar may accept; double accept refused
w3, c, a = env(name)
ops = [(s, course, 55, hM, R(), R(), R()) for s in enrolled]
leaves = [M.prediction_leaf(*o) for o in ops]; root, lv = M.build(leaves)
c.functions.submitPredictionBatch(course, root, hM, len(ops)).transact({"from": a[1]})
before = c.functions.verifyPrediction(0, leaves[0], M.proof(lv, 0)).call()
ok, reasons = registrar_check(ops, c.functions.predictionBatches(0).call()[0], enrolled, course, hM, len(ops))
def rev(fn, sender):
    try:
        fn.transact({"from": sender}); return False
    except Exception:
        return True
engine_cannot_accept = rev(c.functions.acceptBatch(0), a[1])
rc = w3.eth.get_transaction_receipt(c.functions.acceptBatch(0).transact({"from": a[0]}))
after = all(c.functions.verifyPrediction(0, leaves[i], M.proof(lv, i)).call() for i in range(len(ops)))
res[f"{name} | honest batch"] = {"registrar_check_ok": ok, "verifies_before_accept": before, "engine_cannot_accept": engine_cannot_accept,
                                 "all_leaves_verify_after_accept": after, "double_accept_refused": rev(c.functions.acceptBatch(0), a[0]),
                                 "acceptBatch_gas": rc.gasUsed}
print(f"{name:22s} honest batch: check ok {ok}, verifies before accept {before}, after {after}, engine cannot accept {engine_cannot_accept}, acceptBatch {rc.gasUsed:,} gas")

with open(os.path.join(OUT, "equivocation.json"), "w") as fh:
    json.dump({"status": "NEW experiment (peer-review M1), 2026-12-21", "results": res}, fh, indent=1, default=str)
