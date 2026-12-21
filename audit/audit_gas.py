"""AUDIT 1 - independent recomputation of the life-cycle figures and explanation of N = 1.

(a) Recompute every life-cycle value and percentage from the RAW per-transaction arrays and the
    per-N batch means, independently of the summary code in bench_designs.py.
(b) Explain the N = 1 increase empirically: measure the same batch submission on variants of the
    batch contract that store 4, 1 and 0 storage slots per batch.
(c) Measure off-chain Merkle construction and proof generation time (not gas).
Output: audit/results/audit_gas.json
"""
import json, os, re, subprocess, sys, time, statistics
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from web3 import Web3, EthereumTesterProvider
import merkle as M

out = {}
d = json.load(open(os.path.join(ROOT, "results", "gas_designs.json")))
v2b_raw = json.load(open(os.path.join(ROOT, "results", "gas_EduChainCredentialsV2b.json")))["raw"]

# (a) V2b life cycle from raw per-student transactions
ops = ["Record evaluation (first)", "Record evaluation (refresh)", "Record official grade", "Issue credential"]
per_student = [sum(v2b_raw[o]["tx"][i] for o in ops) for i in range(30)]
v2b = statistics.mean(per_student)
rec = {}
for n in ["1", "10", "100", "1000"]:
    N = int(n)
    d1 = 2 * d["D1"]["prediction_batch"][n]["tx_mean"] / N + d["D1"]["credential_batch"][n]["tx_mean"] / N
    d2 = 2 * d["D2"]["prediction_batch"][n]["tx_mean"] / N + d["D2"]["grade"] + d["D2"]["issue"]
    d2_with_close = d2 + d["D2"]["close_course_once"] / N          # closing amortised over the batch
    rec[n] = {"V2b": v2b, "D1": d1, "D2": d2, "D2_incl_closeCourse_over_N": d2_with_close,
              "D1_pct": 100 * (d1 / v2b - 1), "D2_pct": 100 * (d2 / v2b - 1),
              "reported": d["lifecycle_per_student"][n]}
    for k in ["V2b", "D1", "D2"]:
        assert abs(rec[n][k] - d["lifecycle_per_student"][n][k]) < 1e-6, (n, k)
out["recomputed_lifecycle"] = rec
out["v2b_lifecycle_min_max"] = [min(per_student), max(per_student)]

# (b) why N = 1 costs more: storage slots written per batch
src = open(os.path.join(ROOT, "contracts", "EduChainHybrid.sol")).read()
variants = {
    "4 slots (as measured)": src,
    "1 slot (root only, rest in event)": src.replace(
        "predictionBatches[id] = Batch(root, course, modelHash, msg.sender, count, uint64(block.timestamp));",
        "predictionBatches[id].root = root;"),
    "0 slot (event only)": src.replace(
        "predictionBatches[id] = Batch(root, course, modelHash, msg.sender, count, uint64(block.timestamp));", ""),
}
slots = {}
os.makedirs(os.path.join(HERE, "build"), exist_ok=True)
for label, code in variants.items():
    p = os.path.join(HERE, "build", "variant.sol"); open(p, "w").write(code)
    subprocess.run(["node", os.path.join(ROOT, "compile.js"), p, "EduChainHybrid", os.path.join(HERE, "build", "variant.json")],
                   check=True, capture_output=True)
    art = json.load(open(os.path.join(HERE, "build", "variant.json")))
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    c = w3.eth.contract(address=w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]})).contractAddress, abi=art["abi"])
    course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]}); c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    c.functions.submitPredictionBatch(course, os.urandom(32), hM, 1).transact({"from": a[1]})  # warm-up
    g = [w3.eth.get_transaction_receipt(c.functions.submitPredictionBatch(course, os.urandom(32), hM, 1).transact({"from": a[1]})).gasUsed for _ in range(5)]
    slots[label] = statistics.mean(g)
out["batch_tx_by_slots_stored"] = slots

# (c) off-chain cost: Merkle build + all proofs
tm = {}
for N in [10, 100, 1000]:
    leaves = [os.urandom(32) for _ in range(N)]
    t0 = time.perf_counter(); root, lv = M.build(leaves); t1 = time.perf_counter()
    prs = [M.proof(lv, i) for i in range(N)]; t2 = time.perf_counter()
    tm[N] = {"build_ms": 1000 * (t1 - t0), "all_proofs_ms": 1000 * (t2 - t1)}
out["offchain_time_python"] = tm

os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", "audit_gas.json"), "w") as fh:
    json.dump(out, fh, indent=1)
print("V2b life cycle from raw:", round(v2b, 1), "min/max", out["v2b_lifecycle_min_max"])
for n, r in rec.items():
    print(f"N={n:>4}: D1 {r['D1']:,.1f} ({r['D1_pct']:+.2f}%)  D2 {r['D2']:,.1f} ({r['D2_pct']:+.2f}%)  D2+close/N {r['D2_incl_closeCourse_over_N']:,.1f}")
print("Batch tx gas by slots stored:", {k: round(v) for k, v in slots.items()})
print("Off-chain Python time (ms):", {k: {a: round(b, 2) for a, b in v.items()} for k, v in tm.items()})
