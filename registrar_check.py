"""Off-chain check run by the registrar BEFORE calling acceptBatch (design D2-att).

The engine delivers the full list of openings for a batch. The registrar accepts the batch only if:
  R1  the root recomputed from the delivered openings equals the root posted on-chain
      (so no leaf can be hidden: any extra or different leaf changes the root);
  R2  exactly one leaf per enrolled student, and no leaf for a non-enrolled address (no equivocation);
  R3  every leaf satisfies the contract rules: score <= 100, model = approved model, course = batch course;
  R4  the declared batch size equals the number of leaves.
Returns (ok, list_of_reasons).
"""
import merkle as M


def registrar_check(openings, onchain_root, enrolled, course, approved_model, declared_count):
    reasons = []
    leaves = [M.prediction_leaf(*o) for o in openings]
    root = M.build(leaves)[0] if leaves else None
    if root != bytes(onchain_root):
        reasons.append("R1 root mismatch: delivered openings do not produce the on-chain root")
    students = [o[0] for o in openings]
    dup = sorted({s for s in students if students.count(s) > 1})
    if dup:
        reasons.append(f"R2 duplicate leaves for {len(dup)} student(s)")
    if set(students) != set(enrolled):
        missing, extra = set(enrolled) - set(students), set(students) - set(enrolled)
        reasons.append(f"R2 enrolment mismatch: {len(missing)} missing, {len(extra)} not enrolled")
    bad = [o for o in openings if o[2] > 100 or bytes(o[3]) != bytes(approved_model) or bytes(o[1]) != bytes(course)]
    if bad:
        reasons.append(f"R3 {len(bad)} leaf/leaves break a contract rule")
    if declared_count != len(openings):
        reasons.append(f"R4 declared count {declared_count} != {len(openings)} leaves")
    return (not reasons), reasons
