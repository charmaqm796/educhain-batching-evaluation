"""Gas benchmark of the three designs (NEW experiment for the STSE study).

   V2b  per-record baseline (EduChain V2, same code under another name)
  D1   pure Merkle batching (predictions and credentials)
  D2   hybrid (prediction batches + public challenge; per-student grade and credential)

Life cycle per student, as in the EduChain paper: two predictions (first + refresh),
official grade, credential issuance. Batch sizes N = 1, 10, 100, 1000.
Protocol: solc 0.8.24, optimizer 200, paris; py-evm PragueVM; transaction gas from receipts.
Steady state: one warm-up batch, then REPS batches per N; mean reported.
Output: results/gas_designs.json
"""
import json, math, os, random, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M
HYBRID = os.environ.get("HYBRID", "EduChainHybrid")  # set HYBRID=EduChainHybridFixed for the audited fix

HERE = os.path.dirname(os.path.abspath(__file__))
NS, REPS, N_STUDENTS, SEED = [1, 10, 100, 1000], 5, 30, 2026
rng = random.Random(SEED)
rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))
addr = lambda: Web3.to_checksum_address("0x" + "%040x" % rng.getrandbits(160))


def deploy(name):
    art = json.load(open(os.path.join(HERE, "build", name + ".json")))
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    C = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
    r = w3.eth.get_transaction_receipt(C.constructor().transact({"from": a[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    return w3, c, a[0], a[1], r.gasUsed


def tx(w3, fn, sender):
    r = w3.eth.get_transaction_receipt(fn.transact({"from": sender})); assert r.status == 1
    return r.gasUsed


course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
out = {"status": "NEW experiment (STSE study), measured 2026-12-21", "batch_sizes": NS, "reps": REPS}

# ---------------------------------------------------------------- prediction batches (D1, D2)
for name, key in [("EduChainBatch", "D1"), (HYBRID, "D2")]:
    w3, c, admin, engine, dep = deploy(name)
    tx(w3, c.functions.setAIEngine(engine, True), admin)
    tx(w3, c.functions.configureCourse(course, hM, 40, True), admin)
    d = {"deployment": dep, "prediction_batch": {}, "verify_prediction": {}, "challenge": {}}
    warm = M.build([rb()])[0]; tx(w3, c.functions.submitPredictionBatch(course, warm, hM, 1), engine)
    for n in NS:
        gs = []
        for _ in range(REPS):
            openings = [(addr(), course, rng.randint(0, 100), hM, rb(), rb(), rb()) for _ in range(n)]
            leaves = [M.prediction_leaf(*o) for o in openings]
            root, lv = M.build(leaves)
            gs.append(tx(w3, c.functions.submitPredictionBatch(course, root, hM, n), engine))
        bid = c.functions.nPredictionBatches().call() - 1
        i = 0; pr = M.proof(lv, i)  # leaf 0 has the longest path (ceil(log2 n) siblings)
        assert c.functions.verifyPrediction(bid, leaves[i], pr).call()
        d["prediction_batch"][n] = {"tx_mean": statistics.mean(gs), "tx_min": min(gs), "tx_max": max(gs)}
        d["verify_prediction"][n] = {"proof_len": len(pr), "proof_bytes": 32 * len(pr),
                                     "gas_if_in_tx": c.functions.verifyPrediction(bid, leaves[i], pr).estimate_gas({"from": admin})}
        if key == "D2":  # cost of proving a violation, bad leaf hidden in a batch of size n
            w3b, cb, ad, en, _ = deploy(name)
            tx(w3b, cb.functions.setAIEngine(en, True), ad); tx(w3b, cb.functions.configureCourse(course, hM, 40, True), ad)
            ops = [(addr(), course, rng.randint(0, 100), hM, rb(), rb(), rb()) for _ in range(n - 1)]
            bad = (addr(), course, 1030, hM, rb(), rb(), rb()); ops.insert(0, bad)  # worst-case path
            lvs = [M.prediction_leaf(*o) for o in ops]; root, lv = M.build(lvs)
            tx(w3b, cb.functions.submitPredictionBatch(course, root, hM, n), en)
            d["challenge"][n] = {"proof_len": len(M.proof(lv, 0)),
                                 "tx": tx(w3b, cb.functions.challengePrediction(0, *bad, M.proof(lv, 0)), w3b.eth.accounts[2])}
    out[key] = d

# ---------------------------------------------------------------- D1 credential batches
w3, c, admin, engine, _ = deploy("EduChainBatch")
tx(w3, c.functions.configureCourse(course, hM, 40, True), admin)
tx(w3, c.functions.submitCredentialBatch(course, rb(), 1), admin)  # warm-up
out["D1"]["credential_batch"], out["D1"]["verify_credential"] = {}, {}
for n in NS:
    gs = []
    for _ in range(REPS):
        lvs = [M.credential_leaf(addr(), course, rng.randint(40, 100), rb()) for _ in range(n)]
        root, lv = M.build(lvs); gs.append(tx(w3, c.functions.submitCredentialBatch(course, root, n), admin))
    bid = c.functions.nCredentialBatches().call() - 1; pr = M.proof(lv, 0)
    assert c.functions.verifyCredential(bid, lvs[0], pr).call()
    out["D1"]["credential_batch"][n] = {"tx_mean": statistics.mean(gs)}
    out["D1"]["verify_credential"][n] = {"proof_len": len(pr), "gas_if_in_tx": c.functions.verifyCredential(bid, lvs[0], pr).estimate_gas({"from": admin})}
out["D1"]["revoke_credential"] = tx(w3, c.functions.revokeCredential(lvs[0]), admin)

# ---------------------------------------------------------------- D2 per-student grade & credential
w3, c, admin, engine, _ = deploy(HYBRID)
tx(w3, c.functions.setAIEngine(engine, True), admin); tx(w3, c.functions.configureCourse(course, hM, 40, True), admin)
out["D2"]["close_course_once"] = tx(w3, c.functions.closeCourse(course), admin)
g, s, v, vg = [], [], [], []
for _ in range(N_STUDENTS):
    st = addr()
    g.append(tx(w3, c.functions.recordOfficialGrade(st, course, rng.randint(40, 100)), admin))
    rc = w3.eth.get_transaction_receipt(c.functions.issueCredential(st, course).transact({"from": admin})); s.append(rc.gasUsed)
    h = c.events.CredentialIssued().process_receipt(rc)[0]["args"]["credentialHash"]
    vg.append(c.functions.verifyCredential(st, course, h).estimate_gas({"from": admin}))
    v.append(tx(w3, c.functions.revokeCredential(st, course), admin))
out["D2"]["grade"], out["D2"]["issue"], out["D2"]["revoke"] = statistics.mean(g), statistics.mean(s), statistics.mean(v)
out["D2"]["verify_credential_gas_if_in_tx"] = statistics.mean(vg)

# ---------------------------------------------------------------- baseline V2b (already measured)
v2b = json.load(open(os.path.join(HERE, "results", "gas_EduChainCredentialsV2b.json")))["summary"]
out["V2b"] = {"lifecycle": v2b["Life cycle per student (tx)"]["tx_mean"], "deployment": v2b["Deployment"]["tx_mean"],
              "first": v2b["Record evaluation (first)"]["tx_mean"], "refresh": v2b["Record evaluation (refresh)"]["tx_mean"],
              "grade": v2b["Record official grade"]["tx_mean"], "issue": v2b["Issue credential"]["tx_mean"]}

# ---------------------------------------------------------------- life cycle per student
life = {}
for n in NS:
    p1, p2 = out["D1"]["prediction_batch"][n]["tx_mean"], out["D2"]["prediction_batch"][n]["tx_mean"]
    life[n] = {"V2b": out["V2b"]["lifecycle"],
               "D1": 2 * p1 / n + out["D1"]["credential_batch"][n]["tx_mean"] / n,
               "D2": 2 * p2 / n + out["D2"]["grade"] + out["D2"]["issue"]}
out["lifecycle_per_student"] = life

# ---------------------------------------------------------------- what a chain observer sees
out["observer"] = {"V2b": "predicted score and official grade in clear (calldata and storage) for every student",
                   "D1": "only Merkle roots and batch sizes; no score, grade or student address",
                   "D2": "only Merkle roots for predictions; official grade and student address in clear (credential phase)"}

with open(os.path.join(HERE, "results", "gas_designs" + ("" if HYBRID == "EduChainHybrid" else "_fixed") + ".json"), "w") as fh:
    json.dump(out, fh, indent=1)

print("Prediction batch (tx gas, mean):", {k: {n: round(out[k]["prediction_batch"][n]["tx_mean"]) for n in NS} for k in ["D1", "D2"]})
print("D1 credential batch:", {n: round(out["D1"]["credential_batch"][n]["tx_mean"]) for n in NS})
print("D2 grade / issue / revoke:", round(out["D2"]["grade"]), round(out["D2"]["issue"]), round(out["D2"]["revoke"]), " close once:", out["D2"]["close_course_once"])
print("Deployment:", out["D1"]["deployment"], out["D2"]["deployment"], round(out["V2b"]["deployment"]))
print("\nLife cycle per student (tx gas)")
print(f"{'N':>6} {'V2b':>10} {'D1':>10} {'D2':>10} {'D1 vs V2b':>10} {'D2 vs V2b':>10}")
for n in NS:
    L = life[n]
    print(f"{n:>6} {L['V2b']:>10,.0f} {L['D1']:>10,.0f} {L['D2']:>10,.0f} {100*(L['D1']/L['V2b']-1):>+9.1f}% {100*(L['D2']/L['V2b']-1):>+9.1f}%")
print("\nVerification / challenge")
for n in NS:
    print(f"N={n:>5}: proof {out['D2']['verify_prediction'][n]['proof_len']:>2} hashes ({out['D2']['verify_prediction'][n]['proof_bytes']} B), "
          f"verifyPrediction {out['D2']['verify_prediction'][n]['gas_if_in_tx']:,} gas if in a tx, challenge {out['D2']['challenge'][n]['tx']:,} gas")
