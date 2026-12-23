# What Survives Batching? – code and raw results

This repository contains the smart contracts, test scripts and raw outputs behind the paper:

> M. Charmaq, T. Baoufa, M. Kasri, A. Beni-Hssane. *What Survives Batching? A Property-Level
> Evaluation of Merkle-Based Anchoring for Auditable Educational Early-Warning Predictions.*
> Submitted to STSE 2027 (3rd International Conference on Smart Technologies for Sustainable
> Environment, Errachidia, Morocco).

The paper compares three ways of anchoring early-warning predictions and academic credentials on
Ethereum: per-student records (V2b), pure Merkle batching (D1), and a hybrid design (D2) with
salted prediction batches, per-student credentials and a public challenge. Every table in the paper
is generated from the files in `results/` and `audit/results/`.

## Contracts (`contracts/`)

| File | Design in the paper |
|---|---|
| `EduChainCredentialsV2b.sol` | **V2b**: per-student records. This is the per-record contract of the EduChain paper (Charmaq et al., under review): the same code is published as `EduChainCredentialsV2.sol` in [educhain-reproducibility](https://github.com/charmaqm796/educhain-reproducibility). Its header comment dates from when it was first written as a reimplementation of the EduChain specification; the code is left unchanged so that every gas figure here stays reproducible. |
| `EduChainBatch.sol` | **D1**: pure Merkle batching of predictions and credentials |
| `EduChainHybrid.sol` | First version of D2, kept to document the replay flaw (Sect. 4.3 and 6.2) |
| `EduChainHybridFixed.sol` | **D2**: official hybrid implementation (replay-protected) |
| `EduChainHybridLean.sol` | **D2-lean**: one storage slot per batch (experiment E4) |
| `EduChainHybridAttested.sol` | **D2-att**: registrar acceptance of each batch (equivocation mitigation) |

## Reproduce everything

Requirements: Node.js and Python 3.13.

```bash
npm install                      # solc-js 0.8.24 (package.json)
pip install -r requirements.txt  # web3 8.0.0, eth-tester, py-evm 0.12.1b1 (Prague gas schedule)
bash run_all.sh                  # compiles all contracts and regenerates every result (a few minutes)
```

Settings: solc 0.8.24, optimizer 200 runs, EVM version *paris*, executed on a **local EVM** with the
Prague gas schedule (py-evm through web3.py's `EthereumTesterProvider`). Benchmark seed: 2026.

## Scripts and outputs

| Script | What it does | Output |
|---|---|---|
| `bench_v2.py` | Gas per operation of V2b | `results/gas_EduChainCredentialsV2b.json` |
| `test_properties.py` | 18 security properties on V2b | `results/properties_EduChainCredentialsV2b.json` |
| `test_properties_designs.py` | 18 properties + challenge soundness on D1 and D2 (`HYBRID=` selects the D2 contract) | `results/properties_designs*.json` |
| `test_properties_lean.py` | Same on D2-lean | `results/e2e3e4/properties_lean.json` |
| `test_regression_replay.py` | Replay of an old challenge after engine re-authorisation (must fail on `EduChainHybrid`, pass on the others) | `results/e2e3e4/regression_replay_*.json` |
| `bench_designs.py` | Gas vs batch size N, verification and challenge cost | `results/gas_designs*.json` |
| `bench_e2e3e4.py` | E2 (k = 1–4 predictions per student), E3 (calldata bytes), E4 (one slot per batch) | `results/e2e3e4/bench_e2e3e4.json` |
| `observer_test.py` | Predicted scores readable by a chain observer | `results/observer*.json` |
| `test_equivocation.py`, `registrar_check.py` | Two leaves per student in one batch; registrar check before acceptance | `results/equivocation/equivocation.json` |
| `bench_attested.py` | Cost of registrar acceptance | `results/equivocation/bench_attested.json` |
| `bench_real_payload.py` | End-to-end check: 30 genuine LSTM predictions (BBB-2014J, week 16, input `data/onchain_payload.json`) anchored in V2b, D2 and D2-att, compared with the synthetic benchmarks | `results/real_payload/bench_real_payload.json` |
| `audit/audit_gas.py` | Recomputes life-cycle figures from raw data; storage-slot ablation | `audit/results/audit_gas.json` |
| `audit/audit_security.py` | Proof lengths, attacks on the challenge, privacy leaks | `audit/results/audit_security*.json` |
| `audit/security_matrix.py` | Builds the 18-property matrix from the JSON outputs | `audit/results/security_matrix.md` |
| `merkle.py` | Sorted-pair Merkle tree used by all batch designs | — |

## Scope and limitations

- All measurements use a **local EVM**: no test-network or main-network deployment, no latency or fee-market data.
- The benchmarks use **synthetic** commitments (random hashes and scores); gas depends on committed values only through the zero/non-zero pattern of calldata bytes.
- One end-to-end check uses 30 **genuine** predictions of the EduChain LSTM (`data/onchain_payload.json`): pseudonymous addresses, predicted scores, input and encrypted-report hashes and official-grade proxies derived from the public, anonymised OULAD dataset. Its per-transaction gas stays within 1.6 gas of the synthetic means.
- The security properties are checked by executable scenarios, not by formal verification.

## Contact

Mohamed Charmaq – LAROSERI Laboratory, Faculty of Sciences, Chouaib Doukkali University,
El Jadida, Morocco – Charmaq.m796@ucd.ac.ma
