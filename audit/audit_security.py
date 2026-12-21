"""AUDIT 2 - Merkle proofs, attacks on the challenge mechanism, and privacy leaks.

(a) Proof length for EVERY leaf at N = 10, 100, 1000 (min / mean / max) and verification gas at
    the min and max path length.
(b) Attacks on D2 (EduChainHybrid):
    A1 replay of a successful challenge (same opening, same batch)
    A2 replay after the admin re-authorises the (repaired) engine
    A3 data withholding: invalid leaf whose opening is never released
    A4 student holding a VALID receipt for a batch that also contains another student's invalid leaf
    A5 count misreporting by the engine
    A6 griefing: a third party tries to invalidate a legitimate batch
    A7 front-running of a challenge
    A8 is there any finality / challenge window?
(c) Privacy: what a challenge reveals; course-ID dictionary attack; metadata visible in D1/D2.
Output: audit/results/audit_security.json
"""
import json, os, sys, statistics
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from web3 import Web3, EthereumTesterProvider
import merkle as M
HYBRID = os.environ.get("HYBRID", "EduChainHybrid")  # set HYBRID=EduChainHybridFixed for the audited fix

R = lambda: os.urandom(32)
course, hM = bytes(Web3.keccak(text="BBB-2014J")), bytes(Web3.keccak(text="model"))
with open(os.path.join(ROOT, "build", HYBRID + ".json")) as fh:
    art = json.load(fh)
ERR = {bytes(Web3.keccak(text=f"{e['name']}()")[:4]): e["name"] for e in art["abi"] if e["type"] == "error"}
out = {}


def env():
    w3 = Web3(EthereumTesterProvider()); a = w3.eth.accounts
    r = w3.eth.get_transaction_receipt(w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor().transact({"from": a[0]}))
    c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])
    c.functions.setAIEngine(a[1], True).transact({"from": a[0]}); c.functions.configureCourse(course, hM, 40, True).transact({"from": a[0]})
    return w3, c, a


def call(fn, sender):
    """Returns ('ok', receipt) or ('revert', error name)."""
    try:
        h = fn.transact({"from": sender}); return "ok", fn.w3.eth.get_transaction_receipt(h)
    except Exception as e:
        for s, n in ERR.items():
            if str(s) in str(e) or s.hex() in str(e):
                return "revert", n
        raise


def batch(c, a, openings):
    leaves = [M.prediction_leaf(*o) for o in openings]; root, lv = M.build(leaves)
    c.functions.submitPredictionBatch(course, root, hM, len(leaves)).transact({"from": a[1]})
    return c.functions.nPredictionBatches().call() - 1, leaves, lv


op = lambda score=70, student=None: (student or Web3.to_checksum_address("0x" + R()[:20].hex()), course, score, hM, R(), R(), R())

# ------------------------------------------------------------------ (a) proof lengths
w3, c, a = env()
pl = {}
for N in [10, 100, 1000]:
    ops = [op() for _ in range(N)]; bid, leaves, lv = batch(c, a, ops)
    lens = [len(M.proof(lv, i)) for i in range(N)]
    imin, imax = lens.index(min(lens)), lens.index(max(lens))
    g = lambda i: c.functions.verifyPrediction(bid, leaves[i], M.proof(lv, i)).estimate_gas({"from": a[0]})
    pl[N] = {"levels": len(lv) - 1, "min": min(lens), "mean": statistics.mean(lens), "max": max(lens),
             "n_leaves_at_max": lens.count(max(lens)), "verify_gas_min_path": g(imin), "verify_gas_max_path": g(imax),
             "all_leaves_verify_offchain": all(M.verify(leaves[i], M.proof(lv, i), lv[-1][0]) for i in range(N))}
out["proof_lengths"] = pl

# ------------------------------------------------------------------ (b) attacks
att = {}
w3, c, a = env(); bad = op(1030); ops = [op() for _ in range(7)] + [bad]; bid, leaves, lv = batch(c, a, ops)
r1 = call(c.functions.challengePrediction(bid, *bad, M.proof(lv, 7)), a[2])
r2 = call(c.functions.challengePrediction(bid, *bad, M.proof(lv, 7)), a[3])
att["A1_replay_same_batch"] = {"first": r1[0], "second": r2[0],
                              "second_emits_again": r2[0] == "ok" and len(c.events.ViolationProven().process_receipt(r2[1])) == 1}
c.functions.setAIEngine(a[1], True).transact({"from": a[0]})       # admin re-authorises the repaired engine
r3 = call(c.functions.challengePrediction(bid, *bad, M.proof(lv, 7)), a[2])
att["A2_replay_after_reauthorisation"] = {"result": r3[0], "engine_authorised_after": c.functions.isAIEngine(a[1]).call()}

w3, c, a = env(); hidden_bad = op(1030); ops = [op() for _ in range(7)] + [hidden_bad]; bid, leaves, lv = batch(c, a, ops)
att["A3_withholding"] = {"batch_accepted": True, "batch_valid_onchain": c.functions.verifyPrediction(bid, leaves[0], M.proof(lv, 0)).call(),
                         "engine_still_authorised": c.functions.isAIEngine(a[1]).call(),
                         "note": "without the opening of leaf 7 nobody can call challengePrediction; the violation stays invisible"}
honest = ops[0]   # a student who holds only HIS OWN valid receipt (leaf 0)
r = call(c.functions.challengePrediction(bid, *honest, M.proof(lv, 0)), a[3])
att["A4_student_with_valid_receipt"] = {
    "own_receipt_verifies": c.functions.verifyPrediction(bid, leaves[0], M.proof(lv, 0)).call(),
    "challenge_with_own_opening": r[1] if r[0] == "revert" else "ok",
    "note": "challengePrediction needs the opening of the faulty leaf itself; a student cannot prove a violation in "
            "another student's leaf (by construction of the function signature, not a measured property)"}
w3, c, a = env(); leaves = [M.prediction_leaf(*op()) for _ in range(3)]; root, lv = M.build(leaves)
res = call(c.functions.submitPredictionBatch(course, root, hM, 1_000_000), a[1])
att["A5_count_misreport"] = {"declared": 1_000_000, "actual": 3, "accepted": res[0] == "ok",
                             "stored_count": c.functions.predictionBatches(0).call()[4]}
w3, c, a = env(); ops = [op() for _ in range(4)]; bid, leaves, lv = batch(c, a, ops)
tries = {"honest_leaf": call(c.functions.challengePrediction(bid, *ops[1], M.proof(lv, 1)), a[3]),
         "forged_opening": call(c.functions.challengePrediction(bid, *op(1030), M.proof(lv, 1)), a[3]),
         "wrong_batch_id": call(c.functions.challengePrediction(5, *ops[1], M.proof(lv, 1)), a[3])}
att["A6_griefing_legit_batch"] = {k: v[1] if v[0] == "revert" else "ok" for k, v in tries.items()}
att["A6_griefing_legit_batch"]["batch_still_valid"] = not c.functions.batchInvalid(bid).call()
att["A7_front_running"] = "a copied challenge has the same effect; no reward exists, so front-running changes nothing"
att["A8_finality"] = "no challenge window: a batch is valid immediately and can be invalidated at any later time"
out["attacks"] = att

# ------------------------------------------------------------------ (c) privacy
priv = {}
w3, c, a = env(); bad = op(1030); ops = [op(55) for _ in range(3)] + [bad]; bid, leaves, lv = batch(c, a, ops)
h = c.functions.challengePrediction(bid, *bad, M.proof(lv, 3)).transact({"from": a[2]})
fn, args = c.decode_function_input(w3.eth.get_transaction(h)["input"])
priv["challenge_reveals"] = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in args.items() if k != "proof"}
priv["challenge_reveals_score_in_clear"] = args["score"] == 1030
codes = ["AAA", "BBB", "CCC", "DDD", "EEE", "FFF", "GGG"]; pres = ["2013B", "2013J", "2014B", "2014J"]
dictionary = {bytes(Web3.keccak(text=f"{m}-{p}")): f"{m}-{p}" for m in codes for p in pres}
priv["course_id_dictionary_attack"] = {"dictionary_size": len(dictionary), "recovered": dictionary.get(course)}
priv["metadata_visible_D2"] = ["engine address per batch", "course id (keccak of a guessable code)", "batch size (declared)",
                               "timestamp and number of batches per course", "student address and official grade at credential phase",
                               "who received a credential (and so, by absence, who did not)", "full opening of any challenged leaf"]
priv["metadata_visible_D1"] = ["engine address per batch", "course id", "batch size (declared)", "timestamp and number of batches",
                               "number of credentials per batch (no student address)"]
out["privacy"] = priv

os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", "audit_security" + ("" if HYBRID == "EduChainHybrid" else "_fixed") + ".json"), "w") as fh:
    json.dump(out, fh, indent=1, default=str)
print(json.dumps(out, indent=1, default=str))
