"""Gas benchmark for the per-record baseline (EduChainCredentialsV2b).

Protocol taken from Section VII-A of the EduChain paper:
  - solc 0.8.24, optimizer 200 runs, evmVersion paris
  - local EVM with the Prague gas schedule (web3.py EthereumTesterProvider / py-evm PragueVM)
  - execution gas = transaction gas - 21,000 - calldata cost (Remix convention, 4/16 per byte)
  - mean over 30 students with random 32-byte commitments
Results are written to results/gas_v2_reimpl.json.
"""
import json, os, random, statistics
from web3 import Web3, EthereumTesterProvider

N_STUDENTS = 30
SEED = 2026
THRESHOLD = 40
HERE = os.path.dirname(os.path.abspath(__file__))
import sys
VARIANT = sys.argv[1] if len(sys.argv) > 1 else "EduChainCredentialsV2"
art = json.load(open(os.path.join(HERE, "build", VARIANT + ".json")))

w3 = Web3(EthereumTesterProvider())
vm_name = type(w3.provider.ethereum_tester.backend.chain.get_vm()).__name__
admin, engine = w3.eth.accounts[0], w3.eth.accounts[1]
rng = random.Random(SEED)
rb = lambda: bytes(rng.getrandbits(8) for _ in range(32))


def calldata_cost(data: bytes) -> int:
    return sum(4 if b == 0 else 16 for b in data)


def send(fn, sender):
    tx_hash = fn.transact({"from": sender})
    rcpt = w3.eth.get_transaction_receipt(tx_hash)
    assert rcpt.status == 1
    data = bytes(w3.eth.get_transaction(tx_hash)["input"])
    return rcpt.gasUsed, rcpt.gasUsed - 21000 - calldata_cost(data), len(data)


gas = {}
def add(op, res):
    tx, ex, n = res
    d = gas.setdefault(op, {"tx": [], "exec": [], "calldata_bytes": []})
    d["tx"].append(tx); d["exec"].append(ex); d["calldata_bytes"].append(n)

# Deployment
C = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
r = w3.eth.get_transaction_receipt(C.constructor().transact({"from": admin}))
gas["Deployment"] = {"tx": [r.gasUsed], "exec": [], "calldata_bytes": []}
c = w3.eth.contract(address=r.contractAddress, abi=art["abi"])

add("Authorise AI engine", send(c.functions.setAIEngine(engine, True), admin))
course = Web3.keccak(text="BBB-2014J")
model_hash = rb()
add("Configure course (once)", send(c.functions.configureCourse(course, model_hash, THRESHOLD, True), admin))

lifecycle = []
for i in range(N_STUDENTS):
    student = Web3.to_checksum_address("0x" + "%040x" % rng.getrandbits(160))
    s1, s2, grade = rng.randint(1, 100), rng.randint(1, 100), rng.randint(THRESHOLD, 100)
    a = send(c.functions.recordEvaluation(student, course, s1, model_hash, rb(), rb()), engine)
    b = send(c.functions.recordEvaluation(student, course, s2, model_hash, rb(), rb()), engine)
    g = send(c.functions.recordOfficialGrade(student, course, grade), admin)
    s = send(c.functions.issueCredential(student, course), admin)
    v = send(c.functions.revokeCredential(student, course), admin)
    for op, res in [("Record evaluation (first)", a), ("Record evaluation (refresh)", b),
                    ("Record official grade", g), ("Issue credential", s), ("Revoke credential", v)]:
        add(op, res)
    lifecycle.append(a[0] + b[0] + g[0] + s[0])

summary = {op: {"tx_mean": statistics.mean(d["tx"]),
                "exec_mean": statistics.mean(d["exec"]) if d["exec"] else None,
                "tx_min": min(d["tx"]), "tx_max": max(d["tx"]), "n": len(d["tx"])}
           for op, d in gas.items()}
summary["Life cycle per student (tx)"] = {"tx_mean": statistics.mean(lifecycle),
                                          "tx_min": min(lifecycle), "tx_max": max(lifecycle), "n": len(lifecycle)}
out = {"status": "Implementation of the per-record EduChain design (V2b baseline)",
       "compiler": art["compiler"], "optimizer_runs": 200, "evmVersion": "paris", "vm": vm_name,
       "n_students": N_STUDENTS, "seed": SEED, "threshold": THRESHOLD,
       "summary": summary, "raw": gas, "lifecycle_raw": lifecycle}
os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", "gas_" + VARIANT + ".json"), "w") as fh: json.dump(out, fh, indent=1)

print(f"VM: {vm_name}  compiler: {art['compiler']}")
for op, v in summary.items():
    print(f"{op:32s} tx {v['tx_mean']:>10,.0f}" + (f"  exec {v['exec_mean']:>10,.0f}" if v.get("exec_mean") else ""))
