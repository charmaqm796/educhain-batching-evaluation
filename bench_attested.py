"""Cost of the equivocation mitigation (D2-att = EduChainHybridAttested), same protocol as bench_e2e3e4.py.
Per student:  G_att = (k*(predBatch + acceptBatch) + closeCourse) / N + grade + issue
Compared with D2 (EduChainHybridFixed) and V2b from results/e2e3e4/bench_e2e3e4.json (separate run,
same protocol and seed family; each contract measured on its own deployment).
Output: results/equivocation/bench_attested.json / .txt
"""
import json, os, random, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from web3 import Web3, EthereumTesterProvider
import merkle as M

HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(HERE, "results", "equivocation"); os.makedirs(OUT, exist_ok=True)
NS, KS, S, REPS, SEED = [10, 100, 1000], [1, 2, 3, 4], 30, 3, 2026
rng = random.Random(SEED); rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))
addr = lambda: Web3.to_checksum_address("0x" + "%040x" % rng.getrandbits(160))
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))


def deploy():
    with open(os.path.join(HERE, "build", "EduChainHybridAttested.json")) as fh:
        art = json.load(fh)
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    c = w3.eth.contract(address=w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]})).contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]}); c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    return w3, c, a[0], a[1]


def send(w3, fn, s):
    h = fn.transact({"from": s}); r = w3.eth.get_transaction_receipt(h); assert r.status == 1
    d = bytes(w3.eth.get_transaction(h)["input"]); z = d.count(0); cd = 4 * z + 16 * (len(d) - z)
    return {"gas": r.gasUsed, "bytes": len(d), "calldata_gas": cd, "exec_gas": r.gasUsed - 21000 - cd}


summ = lambda xs: {k: statistics.mean(x[k] for x in xs) for k in xs[0]}
raw = {"pred_batch": {}, "accept": {}}
for n in NS:
    w3, c, admin, eng = deploy()
    send(w3, c.functions.submitPredictionBatch(course, rb(), hM, 1), eng); send(w3, c.functions.acceptBatch(0), admin)   # warm-up
    pb, ac = [], []
    for _ in range(REPS):
        leaves = [M.prediction_leaf(addr(), course, rng.randint(0, 100), hM, rb(), rb(), rb()) for _ in range(n)]
        pb.append(send(w3, c.functions.submitPredictionBatch(course, M.build(leaves)[0], hM, n), eng))
        ac.append(send(w3, c.functions.acceptBatch(c.functions.nPredictionBatches().call() - 1), admin))
    raw["pred_batch"][n], raw["accept"][n] = summ(pb), summ(ac)
w3, c, admin, eng = deploy()
raw["close_course"] = summ([send(w3, c.functions.closeCourse(course), admin)])
g, s = [], []
for _ in range(S):
    st = addr(); g.append(send(w3, c.functions.recordOfficialGrade(st, course, rng.randint(40, 100)), admin)); s.append(send(w3, c.functions.issueCredential(st, course), admin))
raw["grade"], raw["issue"] = summ(g), summ(s)

base = json.load(open(os.path.join(HERE, "results", "e2e3e4", "bench_e2e3e4.json")))["lifecycle_per_student"]
life, lines = {}, []
for k in KS:
    for n in NS:
        att = {m: (k * (raw["pred_batch"][n][m] + raw["accept"][n][m]) + raw["close_course"][m]) / n + raw["grade"][m] + raw["issue"][m] for m in ["gas", "bytes"]}
        v2b, d2 = base[f"k={k},N={n}"]["V2b"], base[f"k={k},N={n}"]["D2"]
        life[f"k={k},N={n}"] = {"D2-att_gas": att["gas"], "D2-att_bytes": att["bytes"], "D2_gas": d2["gas"], "V2b_gas": v2b["gas"],
                                "D2-att_vs_V2b_pct": 100 * (att["gas"] / v2b["gas"] - 1), "D2-att_vs_D2_pct": 100 * (att["gas"] / d2["gas"] - 1),
                                "tx_per_student": 2 * k / n + 1 / n + 2}
        if k == 4 or n == 1000:
            L = life[f"k={k},N={n}"]
            lines.append(f"k={k} N={n:<4}  V2b {L['V2b_gas']:>8,.0f}  D2 {L['D2_gas']:>8,.0f}  D2-att {L['D2-att_gas']:>8,.0f}  "
                         f"(vs V2b {L['D2-att_vs_V2b_pct']:+.1f} %, vs D2 {L['D2-att_vs_D2_pct']:+.1f} %)  calldata {L['D2-att_bytes']:.1f} B")
head = [f"acceptBatch: {raw['accept'][100]['gas']:,.0f} gas (exec {raw['accept'][100]['exec_gas']:,.0f}, {raw['accept'][100]['bytes']:.0f} B) ; "
        f"prediction batch {raw['pred_batch'][100]['gas']:,.0f} ; grade {raw['grade']['gas']:,.0f} ; issue {raw['issue']['gas']:,.0f} ; closeCourse {raw['close_course']['gas']:,.0f}"]
txt = "\n".join(head + lines); print(txt)
with open(os.path.join(OUT, "bench_attested.json"), "w") as fh:
    json.dump({"status": "NEW experiment (peer-review M1), 2026-12-21", "contract": "EduChainHybridAttested", "raw": raw, "lifecycle": life,
               "formula": "G_att = (k*(predBatch + acceptBatch) + closeCourse)/N + grade + issue"}, fh, indent=1)
open(os.path.join(OUT, "bench_attested.txt"), "w").write(txt + "\n")
