"""Experiments E2, E3, E4 (STSE study, 21/12/2026). Every number comes from a real transaction.

Designs (each a separate contract; never mixed):
  V2b       EduChainCredentialsV2b  per-student records (reimplemented EduChain baseline)
  D1        EduChainBatch           pure Merkle batching
  D2        EduChainHybridFixed     OFFICIAL D2 (replay-protected), 4 storage slots per batch
  D2-lean   EduChainHybridLean      E4: same rules, 1 storage slot per batch

Scenario: one course offering = one cohort of N students. Each prediction round (k rounds,
weeks 4, 8, 12, 16 when k = 4) produces one batch of N leaves in D1/D2/D2-lean, or N
recordEvaluation transactions in V2b (first + refreshes).

Formulas (per student, transaction gas G, calldata bytes B):
  V2b     G = first + (k-1) * refresh + grade + issue        (mean over S sampled students)
  D1      G = (k * predBatch + credBatch) / N
  D2, D2-lean
          G = (k * predBatch + closeCourse) / N + grade + issue
  B uses the same formulas with calldata bytes instead of gas.
  Transactions per student: V2b k+2 ; D1 (k+1)/N ; D2 (k+1)/N + 2.
  Calldata bytes exclude the transaction envelope (nonce, gas fields, signature): the number of
  transactions per student shows how many envelopes each design pays for.
  Every batch type gets one warm-up transaction first, so that the one-off zero-to-non-zero write
  of its counter is excluded from the steady-state mean (as in bench_designs.py).
Gas decomposition of every transaction (EIP-2028 calldata pricing, as in the EduChain paper):
  calldata gas = 4 * zero bytes + 16 * non-zero bytes
  execution gas = tx gas - 21,000 - calldata gas
Per-student grade and issue are measured on S = 30 students of the cohort (their gas does not
depend on N); batch transactions are measured REPS = 3 times per (N, k) and averaged.

Toolchain: solc 0.8.24 (optimizer 200, evmVersion paris), web3 8.0.0, py-evm 0.12.1b1 PragueVM.
Seed 2026. Output: results/e2e3e4/bench_e2e3e4.json and .txt
"""
import json, os, random, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "e2e3e4"); os.makedirs(OUT, exist_ok=True)
NS, KS, S, REPS, SEED = [10, 100, 1000], [1, 2, 3, 4], 30, 3, 2026
rng = random.Random(SEED)
rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))
addr = lambda: Web3.to_checksum_address("0x" + "%040x" % rng.getrandbits(160))
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
CONTRACT = {"V2b": "EduChainCredentialsV2b", "D1": "EduChainBatch", "D2": "EduChainHybridFixed", "D2-lean": "EduChainHybridLean"}


def deploy(name):
    with open(os.path.join(HERE, "build", name + ".json")) as fh:
        art = json.load(fh)
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    r = w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]})
    c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    return w3, c, a[0], a[1]


def send(w3, fn, sender):
    h = fn.transact({"from": sender}); r = w3.eth.get_transaction_receipt(h); assert r.status == 1
    data = bytes(w3.eth.get_transaction(h)["input"])
    z = data.count(0); nz = len(data) - z; cd_gas = 4 * z + 16 * nz
    return {"gas": r.gasUsed, "bytes": len(data), "zero": z, "nonzero": nz, "calldata_gas": cd_gas,
            "exec_gas": r.gasUsed - 21000 - cd_gas, "receipt": r, "hash": h}


def mean(xs, key):
    return statistics.mean(x[key] for x in xs)


def summarise(txs):
    return {k: mean(txs, k) for k in ["gas", "bytes", "calldata_gas", "exec_gas"]}


raw = {d: {} for d in CONTRACT}

# ---------------------------------------------------------------- V2b: per-student transactions
w3, c, admin, eng = deploy(CONTRACT["V2b"])
ops = {"first": [], "refresh": [], "grade": [], "issue": []}
for _ in range(S):
    st = addr()
    ops["first"].append(send(w3, c.functions.recordEvaluation(st, course, rng.randint(0, 100), hM, rb(), rb()), eng))
    for _ in range(3):   # weeks 8, 12, 16
        ops["refresh"].append(send(w3, c.functions.recordEvaluation(st, course, rng.randint(0, 100), hM, rb(), rb()), eng))
    ops["grade"].append(send(w3, c.functions.recordOfficialGrade(st, course, rng.randint(40, 100)), admin))
    ops["issue"].append(send(w3, c.functions.issueCredential(st, course), admin))
raw["V2b"]["per_tx"] = {k: summarise(v) for k, v in ops.items()}


def merkle_batch(n):
    openings = [(addr(), course, rng.randint(0, 100), hM, rb(), rb(), rb()) for _ in range(n)]
    return M.build([M.prediction_leaf(*o) for o in openings])[0]


def pred_batch_tx(design, w3, c, eng, n):
    return send(w3, c.functions.submitPredictionBatch(course, merkle_batch(n), hM, n), eng)


# ---------------------------------------------------------------- batch designs
for d in ["D1", "D2", "D2-lean"]:
    raw[d]["pred_batch"], raw[d]["cred_batch"] = {}, {}
    for n in NS:
        w3, c, admin, eng = deploy(CONTRACT[d])
        pred_batch_tx(d, w3, c, eng, 1)                       # warm-up (first write of the counter)
        raw[d]["pred_batch"][n] = summarise([pred_batch_tx(d, w3, c, eng, n) for _ in range(REPS)])
        if d == "D1":
            send(w3, c.functions.submitCredentialBatch(course, rb(), 1), admin)   # warm-up of the credential counter
            cb = []
            for _ in range(REPS):
                leaves = [M.credential_leaf(addr(), course, rng.randint(40, 100), rb()) for _ in range(n)]
                cb.append(send(w3, c.functions.submitCredentialBatch(course, M.build(leaves)[0], n), admin))
            raw[d]["cred_batch"][n] = summarise(cb)
    if d != "D1":
        w3, c, admin, eng = deploy(CONTRACT[d])
        raw[d]["close_course"] = summarise([send(w3, c.functions.closeCourse(course), admin)])
        g, s = [], []
        for _ in range(S):
            st = addr()
            g.append(send(w3, c.functions.recordOfficialGrade(st, course, rng.randint(40, 100)), admin))
            s.append(send(w3, c.functions.issueCredential(st, course), admin))
        raw[d]["grade"], raw[d]["issue"] = summarise(g), summarise(s)

# ---------------------------------------------------------------- per-student life cycle (formulas above)
life = {}
for k in KS:
    for n in NS:
        row = {}
        v = raw["V2b"]["per_tx"]
        row["V2b"] = {m: v["first"][m] + (k - 1) * v["refresh"][m] + v["grade"][m] + v["issue"][m] for m in v["first"]}
        row["V2b"]["tx_per_student"] = k + 2
        d1 = raw["D1"]
        row["D1"] = {m: (k * d1["pred_batch"][n][m] + d1["cred_batch"][n][m]) / n for m in d1["pred_batch"][n]}
        row["D1"]["tx_per_student"] = (k + 1) / n
        for d in ["D2", "D2-lean"]:
            x = raw[d]
            row[d] = {m: (k * x["pred_batch"][n][m] + x["close_course"][m]) / n + x["grade"][m] + x["issue"][m] for m in x["grade"]}
            row[d]["tx_per_student"] = (k + 1) / n + 2
        for d in ["D1", "D2", "D2-lean"]:
            row[d]["gas_vs_V2b_pct"] = 100 * (row[d]["gas"] / row["V2b"]["gas"] - 1)
            row[d]["bytes_vs_V2b_pct"] = 100 * (row[d]["bytes"] / row["V2b"]["bytes"] - 1)
        life[f"k={k},N={n}"] = row

# ---------------------------------------------------------------- what a challenge reveals (D2, D2-lean)
reveal, chal_gas = {}, {}
for d in ["D2", "D2-lean"]:
    chal_gas[d] = {}
    for n in NS:
        w3, c, admin, eng = deploy(CONTRACT[d])
        ops_ = [(addr(), course, rng.randint(0, 100), hM, rb(), rb(), rb()) for _ in range(n - 1)]
        bad = (addr(), course, 1030, hM, rb(), rb(), rb()); ops_.insert(0, bad)   # longest proof path
        leaves = [M.prediction_leaf(*o) for o in ops_]; root, lv = M.build(leaves)
        send(w3, c.functions.submitPredictionBatch(course, root, hM, n), eng)
        args = (0, (root, course, hM, eng), *bad, M.proof(lv, 0)) if d == "D2-lean" else (0, *bad, M.proof(lv, 0))
        t = send(w3, c.functions.challengePrediction(*args), w3.eth.accounts[2])
        chal_gas[d][n] = {k_: t[k_] for k_ in ["gas", "bytes", "calldata_gas", "exec_gas"]}
        if n == 10:
            fn, a = c.decode_function_input(w3.eth.get_transaction(t["hash"])["input"])
            reveal[d] = {k_: (v.hex() if isinstance(v, bytes) else (str(v) if not isinstance(v, (int, str)) else v))
                         for k_, v in a.items() if k_ != "proof"}
            reveal[d]["proof_hashes_revealed"] = len(a["proof"])

out = {"status": "NEW experiments E2/E3/E4 (STSE study), measured 2026-12-21; contracts never mixed",
       "contracts": CONTRACT, "config": {"N": NS, "k": KS, "S_sampled_students": S, "reps": REPS, "seed": SEED,
       "solc": "0.8.24 optimizer 200 paris", "evm": "py-evm 0.12.1b1 PragueVM via web3 8.0.0 EthereumTesterProvider"},
       "formulas": __doc__.split("Formulas")[1].split("Toolchain")[0].strip(),
       "raw": raw, "lifecycle_per_student": life, "challenge": chal_gas, "challenge_reveals": reveal}
with open(os.path.join(OUT, "bench_e2e3e4.json"), "w") as fh:
    json.dump(out, fh, indent=1, default=str)

# ---------------------------------------------------------------- printed tables
P = []
P.append("Per-transaction measurements (means): gas = tx gas; exec = execution gas; cd = calldata gas; B = calldata bytes")
for k_, v in raw["V2b"]["per_tx"].items():
    P.append(f"  V2b {k_:8s} gas {v['gas']:>9,.0f} exec {v['exec_gas']:>9,.0f} cd {v['calldata_gas']:>6,.0f} B {v['bytes']:>5.0f}")
for d in ["D1", "D2", "D2-lean"]:
    for n in NS:
        v = raw[d]["pred_batch"][n]
        P.append(f"  {d:7s} pred batch N={n:<4} gas {v['gas']:>9,.0f} exec {v['exec_gas']:>9,.0f} cd {v['calldata_gas']:>6,.0f} B {v['bytes']:>5.0f}")
    if d == "D1":
        for n in NS:
            v = raw[d]["cred_batch"][n]
            P.append(f"  D1      cred batch N={n:<4} gas {v['gas']:>9,.0f} exec {v['exec_gas']:>9,.0f} cd {v['calldata_gas']:>6,.0f} B {v['bytes']:>5.0f}")
    else:
        for k_ in ["close_course", "grade", "issue"]:
            v = raw[d][k_]
            P.append(f"  {d:7s} {k_:15s} gas {v['gas']:>9,.0f} exec {v['exec_gas']:>9,.0f} cd {v['calldata_gas']:>6,.0f} B {v['bytes']:>5.0f}")
for k in KS:
    P.append(f"\nLife cycle per student, k = {k} prediction(s)  [tx gas | calldata bytes | change vs V2b]")
    for n in NS:
        r = life[f"k={k},N={n}"]
        cells = [f"V2b {r['V2b']['gas']:>8,.0f} | {r['V2b']['bytes']:>5.0f} B"]
        for d in ["D1", "D2", "D2-lean"]:
            cells.append(f"{d} {r[d]['gas']:>8,.0f} ({r[d]['gas_vs_V2b_pct']:+.1f}%) | {r[d]['bytes']:>5.1f} B ({r[d]['bytes_vs_V2b_pct']:+.1f}%)")
        P.append(f"  N={n:<4} " + "  ".join(cells))
P.append("\nChallenge cost (worst-case path):")
for d in ["D2", "D2-lean"]:
    P.append("  " + d + ": " + ", ".join(f"N={n}: {v['gas']:,} gas, {v['bytes']} B" for n, v in chal_gas[d].items()))
P.append("\nWhat a challenge makes public (decoded calldata, N = 10):")
for d, v in reveal.items():
    P.append(f"  {d}: " + ", ".join(f"{k_}" for k_ in v))
txt = "\n".join(P)
print(txt)
with open(os.path.join(OUT, "bench_e2e3e4.txt"), "w") as fh:
    fh.write(txt + "\n")
