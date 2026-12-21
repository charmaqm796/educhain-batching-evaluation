"""Regression test (audit finding A1/A2, 21/12/2026): an old challenge must not be replayable,
in particular after the registrar re-authorises the repaired engine.

Usage:  python test_regression_replay.py EduChainHybridFixed     -> exit 0 if the fix holds
        python test_regression_replay.py EduChainHybrid          -> exit 1 (original, vulnerable)
        python test_regression_replay.py EduChainHybridLean      -> exit 0 if the fix holds
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M

NAME = sys.argv[1] if len(sys.argv) > 1 else "EduChainHybridFixed"
HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "build", NAME + ".json")) as fh:
    art = json.load(fh)
LEAN = NAME.endswith("Lean")
w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
admin, engine, challenger, other = a[0], a[1], a[2], a[3]
c = w3.eth.contract(address=w3.eth.get_transaction_receipt(
    w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": admin})).contractAddress, abi=art["abi"])
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
c.functions.setAIEngine(engine, True).transact({"from": admin})
c.functions.configureCourse(course, hM, 40, True).transact({"from": admin})

st = Web3.to_checksum_address("0x" + "cd" * 20)
bad = (st, course, 1030, hM, os.urandom(32), os.urandom(32), os.urandom(32))
good = (st, course, 70, hM, os.urandom(32), os.urandom(32), os.urandom(32))
leaves = [M.prediction_leaf(*good), M.prediction_leaf(*bad)]
root, lv = M.build(leaves)
c.functions.submitPredictionBatch(course, root, hM, 2).transact({"from": engine})
bd = (root, course, hM, engine)
challenge = (lambda: c.functions.challengePrediction(0, bd, *bad, M.proof(lv, 1))) if LEAN else \
            (lambda: c.functions.challengePrediction(0, *bad, M.proof(lv, 1)))

checks = {}
challenge().transact({"from": challenger})                          # 1st challenge: legitimate
checks["engine de-authorised after valid challenge"] = not c.functions.isAIEngine(engine).call()
c.functions.setAIEngine(engine, True).transact({"from": admin})      # registrar re-authorises repaired engine
try:
    challenge().transact({"from": other}); replay_reverted = False   # replay by a third party
except Exception:
    replay_reverted = True
checks["replay of the old challenge reverts"] = replay_reverted
checks["re-authorised engine stays authorised"] = c.functions.isAIEngine(engine).call()
# the re-authorised engine can work again
leaves2 = [M.prediction_leaf(*good)]; r2, _ = M.build(leaves2)
try:
    c.functions.submitPredictionBatch(course, r2, hM, 1).transact({"from": engine}); ok = True
except Exception:
    ok = False
checks["re-authorised engine can submit a new batch"] = ok

for k, v in checks.items():
    print(f"{'PASS' if v else 'FAIL'}  {k}")
os.makedirs(os.path.join(HERE, "results", "e2e3e4"), exist_ok=True)
with open(os.path.join(HERE, "results", "e2e3e4", f"regression_replay_{NAME}.json"), "w") as fh:
    json.dump({"contract": NAME, "checks": checks, "all_pass": all(checks.values())}, fh, indent=1)
print(NAME, "REGRESSION PASS" if all(checks.values()) else "REGRESSION FAIL")
sys.exit(0 if all(checks.values()) else 1)
