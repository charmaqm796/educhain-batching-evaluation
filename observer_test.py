"""What can a passive chain observer recover? (NEW experiment, STSE study)
Runs 100 students per design, then decodes EVERY transaction's calldata and EVERY event with the
public ABI, and counts how many predicted scores appear in clear.
Output: results/observer.json
"""
import json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M
HYBRID = os.environ.get("HYBRID", "EduChainHybrid")  # set HYBRID=EduChainHybridFixed for the audited fix

HERE = os.path.dirname(os.path.abspath(__file__)); N = 100; rng = random.Random(7)
rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))


def setup(name):
    art = json.load(open(os.path.join(HERE, "build", name + ".json")))
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    r = w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]})
    c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    return w3, c, a[0], a[1]


def observe(w3, c):
    """Decode all calldata + all events; collect any value carried by a field named like a score."""
    seen = []
    for b in range(w3.eth.block_number + 1):
        for h in w3.eth.get_block(b).transactions:
            t = w3.eth.get_transaction(h)
            if t["to"] != c.address:
                continue
            fn, args = c.decode_function_input(t["input"])
            seen += [(args["student"], v) for k, v in args.items() if k in ("score", "_score")]
            rc = w3.eth.get_transaction_receipt(h)
            for ev in c.events:
                try:
                    for log in ev().process_receipt(rc, errors=__import__("web3").logs.DISCARD):
                        seen += [(log["args"].get("student"), v) for k, v in log["args"].items() if k == "score"]
                except Exception:
                    pass
    return seen


truth, out = {}, {}
# V2b baseline
w3, c, admin, eng = setup("EduChainCredentialsV2b")
truth = {Web3.to_checksum_address("0x" + "%040x" % rng.getrandbits(160)): rng.randint(0, 100) for _ in range(N)}
for st, s in truth.items():
    c.functions.recordEvaluation(st, course, s, hM, rb(), rb()).transact({"from": eng})
seen = observe(w3, c)
out["V2b"] = sum(1 for st, s in truth.items() if (st, s) in seen)
# D1 and D2: one batch of N salted leaves
for name, key in [("EduChainBatch", "D1"), (HYBRID, "D2")]:
    w3, c, admin, eng = setup(name)
    leaves = [M.prediction_leaf(st, course, s, hM, rb(), rb(), rb()) for st, s in truth.items()]
    c.functions.submitPredictionBatch(course, M.build(leaves)[0], hM, N).transact({"from": eng})
    seen = observe(w3, c)
    out[key] = sum(1 for st, s in truth.items() if (st, s) in seen)
res = {k: {"students": N, "predicted_scores_recovered_in_clear": v} for k, v in out.items()}
res["note"] = ("Salted leaves: the observer sees only the root. Without the salt, a leaf could be brute-forced over "
               "the 101 possible scores only if the observer also knew student, course, model, input and report hashes.")
with open(os.path.join(HERE, "results", "observer" + ("" if HYBRID == "EduChainHybrid" else "_fixed") + ".json"), "w") as fh:
    json.dump(res, fh, indent=1)
print({k: f"{v}/{N}" for k, v in out.items()})
