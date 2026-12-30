"""Builds the 18-property security matrix directly from the JSON test outputs (no hand-typed verdicts)."""
import json, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
v2b = json.load(open(os.path.join(ROOT, "results", "properties_EduChainCredentialsV2b.json")))["results"]
des = json.load(open(os.path.join(ROOT, "results", "properties_designs_fixed.json")))["results"]
MECH = {
 1: ("isAIEngine check", "isAIEngine check in submitPredictionBatch", "same as D1"),
 2: ("modelHash == approved, per record", "declared batch model only", "declared batch model + challengePrediction (reason 2)"),
 3: ("ScoreOutOfRange, per record", "none", "challengePrediction (reason 1)"),
 4: ("CourseInactive", "CourseInactive", "CourseInactive / CourseClosed"),
 5: ("setAIEngine(false)", "setAIEngine(false)", "setAIEngine(false); also automatic after a proven violation"),
 6: ("engine stored per record (+ hM, hx per record)", "engine stored per batch; hM, hx only in off-chain opening", "same as D1"),
 7: ("issueCredential requires Graded", "none (only the registrar submits batches, but the grade is never checked)", "issueCredential requires Graded"),
 8: ("onlyAdmin", "onlyAdmin", "onlyAdmin"),
 9: ("BelowThreshold, threshold from storage", "none (grade inside leaf, never checked)", "BelowThreshold"),
 10: ("state machine: BadState", "none (append-only, no freeze)", "closeCourse -> CourseClosed"),
 11: ("state machine: BadState", "none (append-only, no freeze)", "CourseClosed + BadState"),
 12: ("BadState", "none", "BadState"),
 13: ("hC recomputed from stored fields", "leaf recomputed from holder's opening", "hC recomputed from stored fields"),
 14: ("verifyCredential", "verifyCredential (Merkle proof)", "verifyCredential"),
 15: ("verifyCredential", "verifyCredential (Merkle proof)", "verifyCredential"),
 16: ("status Revoked", "revokedCredentialLeaf", "status Revoked"),
 17: ("transferAdmin / acceptAdmin", "same", "same"),
 18: ("onlyAdmin before acceptAdmin", "same", "same"),
}
print("| # | Goal | Property | V2b | D1 | D2 (fixed) | Mechanism V2b / D1 / D2 |")
print("|---:|---|---|---|---|---|---|")
for i, r in enumerate(v2b, start=1):
    d1 = next(x for x in des if x["design"] == "D1" and x["n"] == i)
    d2 = next(x for x in des if x["design"] == "D2" and x["n"] == i)
    v = "pass" if r["holds"] else "FAIL"
    m = MECH[i]
    print(f"| {i} | {r['goal']} | {r['property']} | {v} | {d1['outcome']} | {d2['outcome']} | {m[0]} / {m[1]} / {m[2]} |")
for x in des:
    if x["n"] > 18:
        print(f"| {x['n']} | -- | {x['property']} | n/a | n/a | {x['outcome']} | challengePrediction |")
print("\nTests: V2b `test_properties.py`; D1/D2 `test_properties_designs.py` (HYBRID=EduChainHybridFixed).")
