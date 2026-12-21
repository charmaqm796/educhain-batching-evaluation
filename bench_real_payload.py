"""End-to-end check with GENUINE LSTM predictions (not synthetic commitments).

Input: data/onchain_payload.json, exported by the EduChain notebook (section 9) of the
original run reported in [1] (model hash 0x2f2daf69...a33): 30 test students of BBB-2014J at week 16, with
the predicted score, the per-student input hash, the encrypted-report digest and the official-grade proxy.
Salts are generated here (they are created by whoever anchors the batch; the notebook does not export them).

The same 30 records are anchored in V2b, D2 (EduChainHybridFixed) and D2-att (EduChainHybridAttested):
  V2b    recordEvaluation (first record), recordOfficialGrade, issueCredential (students with grade >= 40)
  D2     one prediction batch of 30 leaves, verifyPrediction for every leaf, closeCourse, grade, issue
  D2-att same + registrar_check (R1-R4) and acceptBatch
Per-transaction gas is compared with the synthetic means of results/e2e3e4/bench_e2e3e4.json and
results/equivocation/bench_attested.json. An observer then decodes all calldata/events of V2b and D2.
Output: results/real_payload/bench_real_payload.json / .txt
"""
import json, os, secrets, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M
from registrar_check import registrar_check

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "real_payload")
os.makedirs(OUT, exist_ok=True)
P = json.load(open(os.path.join(HERE, "data", "onchain_payload.json")))
course = bytes(Web3.keccak(text=P["course_id"]))
hM = bytes.fromhex(P["model_hash"][2:])
TH = P["passing_threshold"]
EV = [{"student": Web3.to_checksum_address(e["student"]), "score": int(e["predicted_score"]),
       "hx": bytes.fromhex(e["input_hash"][2:]), "hR": bytes.fromhex(e["report_digest"][2:]),
       "grade": int(e["official_grade"]), "salt": secrets.token_bytes(32)} for e in P["evaluations"]]
assert len(EV) == 30 and all(0 <= e["score"] <= 100 for e in EV)


def deploy(name):
    art = json.load(open(os.path.join(HERE, "build", name + ".json")))
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    r = w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]})
    c.functions.configureCourse(course, hM, TH, True).transact({"from": a[0]})
    return w3, c, a[0], a[1]


def send(w3, fn, s):
    h = fn.transact({"from": s}); r = w3.eth.get_transaction_receipt(h); assert r.status == 1
    d = bytes(w3.eth.get_transaction(h)["input"]); z = d.count(0); cd = 4 * z + 16 * (len(d) - z)
    return {"gas": r.gasUsed, "bytes": len(d), "calldata_gas": cd, "exec_gas": r.gasUsed - 21000 - cd}


summ = lambda xs: {k: statistics.mean(x[k] for x in xs) for k in xs[0]} if xs else None
passers = [e for e in EV if e["grade"] >= TH]
res = {"source": {"course": P["course_id"], "model_hash": P["model_hash"], "n_records": len(EV),
                  "n_grade_ge_threshold": len(passers), "scores_min_max": [min(e["score"] for e in EV), max(e["score"] for e in EV)]}}

# ---------------- V2b
w3, c, admin, eng = deploy("EduChainCredentialsV2b")
first, grade, issue = [], [], []
for e in EV:
    first.append(send(w3, c.functions.recordEvaluation(e["student"], course, e["score"], hM, e["hx"], e["hR"]), eng))
    grade.append(send(w3, c.functions.recordOfficialGrade(e["student"], course, e["grade"]), admin))
for e in passers:
    issue.append(send(w3, c.functions.issueCredential(e["student"], course), admin))
# students below the threshold cannot receive a credential (property 7/9): issuance must revert
blocked = 0
for e in [e for e in EV if e["grade"] < TH]:
    try:
        c.functions.issueCredential(e["student"], course).transact({"from": admin});
    except Exception:
        blocked += 1
res["V2b"] = {"first": summ(first), "grade": summ(grade), "issue": summ(issue), "issue_blocked_below_threshold": blocked}
# observer: decode V2b events
logs = c.events.EvaluationRecorded().get_logs(from_block=0)
res["observer_V2b_scores_recovered"] = sum(1 for lg in logs if lg["args"]["score"] in {e["score"] for e in EV})
res["observer_V2b_exact_matches"] = sum(1 for lg, e in zip(logs, EV) if lg["args"]["score"] == e["score"])

# ---------------- D2 and D2-att
openings = [(e["student"], course, e["score"], hM, e["hx"], e["hR"], e["salt"]) for e in EV]
leaves = [M.prediction_leaf(*o) for o in openings]
root, levels = M.build(leaves)
for name, att in [("EduChainHybridFixed", False), ("EduChainHybridAttested", True)]:
    w3, c, admin, eng = deploy(name)
    # warm-up batch (same protocol as the synthetic benchmarks)
    send(w3, c.functions.submitPredictionBatch(course, secrets.token_bytes(32), hM, 1), eng)
    if att:
        send(w3, c.functions.acceptBatch(0), admin)
    pb = send(w3, c.functions.submitPredictionBatch(course, root, hM, len(EV)), eng)
    bid = c.functions.nPredictionBatches().call() - 1
    r = {"pred_batch": pb}
    if att:
        ok, reasons = registrar_check(openings, root, [e["student"] for e in EV], course, hM, len(EV))
        r["registrar_check_ok"], r["registrar_check_reasons"] = ok, reasons
        r["verify_before_accept"] = sum(c.functions.verifyPrediction(bid, leaves[i], M.proof(levels, i)).call() for i in range(len(EV)))
        r["accept"] = send(w3, c.functions.acceptBatch(bid), admin)
    r["verify_ok"] = sum(c.functions.verifyPrediction(bid, leaves[i], M.proof(levels, i)).call() for i in range(len(EV)))
    # an honest genuine leaf cannot be challenged
    o = openings[0]
    try:
        c.functions.challengePrediction(bid, *o, M.proof(levels, 0)).transact({"from": admin}); r["honest_challenge_reverted"] = False
    except Exception:
        r["honest_challenge_reverted"] = True
    r["close_course"] = send(w3, c.functions.closeCourse(course), admin)
    g = [send(w3, c.functions.recordOfficialGrade(e["student"], course, e["grade"]), admin) for e in EV]
    s = [send(w3, c.functions.issueCredential(e["student"], course), admin) for e in passers]
    r["grade"], r["issue"] = summ(g), summ(s)
    res["D2" if not att else "D2-att"] = r

# ---------------- comparison with the synthetic benchmarks
syn = json.load(open(os.path.join(HERE, "results", "e2e3e4", "bench_e2e3e4.json")))["raw"]
synA = json.load(open(os.path.join(HERE, "results", "equivocation", "bench_attested.json")))["raw"]
cmp = {
    "V2b first":   (res["V2b"]["first"]["gas"], syn["V2b"]["per_tx"]["first"]["gas"]),
    "V2b grade":   (res["V2b"]["grade"]["gas"], syn["V2b"]["per_tx"]["grade"]["gas"]),
    "V2b issue":   (res["V2b"]["issue"]["gas"], syn["V2b"]["per_tx"]["issue"]["gas"]),
    "D2 batch":    (res["D2"]["pred_batch"]["gas"], syn["D2"]["pred_batch"]["100"]["gas"]),
    "D2 closeCourse": (res["D2"]["close_course"]["gas"], syn["D2"]["close_course"]["gas"]),
    "D2 grade":    (res["D2"]["grade"]["gas"], syn["D2"]["grade"]["gas"]),
    "D2 issue":    (res["D2"]["issue"]["gas"], syn["D2"]["issue"]["gas"]),
    "D2-att batch": (res["D2-att"]["pred_batch"]["gas"], synA["pred_batch"]["100"]["gas"]),
    "D2-att acceptBatch": (res["D2-att"]["accept"]["gas"], synA["accept"]["100"]["gas"]),
}
res["comparison_gas_real_vs_synthetic"] = {k: {"real": a, "synthetic": b, "diff": a - b, "diff_pct": 100 * (a / b - 1)} for k, (a, b) in cmp.items()}
lines = [f"Genuine LSTM predictions: {len(EV)} students of {P['course_id']}, model {P['model_hash'][:10]}..., "
         f"scores {res['source']['scores_min_max']}, {len(passers)} with official grade >= {TH}"]
for k, v in res["comparison_gas_real_vs_synthetic"].items():
    lines.append(f"{k:<20} real {v['real']:>10,.1f}  synthetic {v['synthetic']:>10,.1f}  diff {v['diff']:+8.1f} gas ({v['diff_pct']:+.3f} %)")
lines.append(f"D2: {res['D2']['verify_ok']}/30 leaves verify; honest challenge reverted: {res['D2']['honest_challenge_reverted']}")
lines.append(f"D2-att: registrar check ok={res['D2-att']['registrar_check_ok']}; verify before accept {res['D2-att']['verify_before_accept']}/30, after {res['D2-att']['verify_ok']}/30; "
             f"honest challenge reverted: {res['D2-att']['honest_challenge_reverted']}")
lines.append(f"V2b: issuance blocked for {res['V2b']['issue_blocked_below_threshold']} student(s) below the threshold; "
             f"observer recovers {res['observer_V2b_exact_matches']}/30 predicted scores from V2b events (D2 posts only the root)")
txt = "\n".join(lines); print(txt)
with open(os.path.join(OUT, "bench_real_payload.json"), "w") as fh:
    json.dump(res, fh, indent=1)
with open(os.path.join(OUT, "bench_real_payload.txt"), "w") as fh:
    fh.write(txt + "\n")
