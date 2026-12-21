#!/usr/bin/env bash
# Rebuild every contract and regenerate every result from scratch.
set -euo pipefail
cd "$(dirname "$0")"
[ -d node_modules/solc ] || npm install --silent
rm -rf build results audit/results && mkdir -p build results/e2e3e4 results/equivocation audit/results
for c in EduChainCredentialsV2b EduChainBatch EduChainHybrid EduChainHybridFixed EduChainHybridLean EduChainHybridAttested; do
  node compile.js contracts/$c.sol $c build/$c.json
done
export PYTHONWARNINGS=ignore
python3 bench_v2.py EduChainCredentialsV2b > results/gas_table_V2b.txt
python3 test_properties.py EduChainCredentialsV2b > results/properties_V2b.txt
python3 test_properties_designs.py > results/properties_designs.txt
HYBRID=EduChainHybridFixed python3 test_properties_designs.py > results/properties_designs_fixed.txt
python3 bench_designs.py > results/gas_designs.txt
HYBRID=EduChainHybridFixed python3 bench_designs.py > results/gas_designs_fixed.txt
python3 observer_test.py > results/observer.txt
HYBRID=EduChainHybridFixed python3 observer_test.py > results/observer_fixed.txt
python3 audit/audit_gas.py > audit/results/audit_gas.txt
python3 audit/audit_security.py > audit/results/audit_security_original.txt
HYBRID=EduChainHybridFixed python3 audit/audit_security.py > audit/results/audit_security_fixed.txt
python3 audit/security_matrix.py > audit/results/security_matrix.md
python3 test_regression_replay.py EduChainHybridFixed > results/e2e3e4/regression_replay_fixed.txt
python3 test_regression_replay.py EduChainHybridLean  > results/e2e3e4/regression_replay_lean.txt
if python3 test_regression_replay.py EduChainHybrid > results/e2e3e4/regression_replay_original.txt; then
  echo "UNEXPECTED: the original hybrid passed the replay test"; exit 1; fi
python3 test_properties_lean.py > results/e2e3e4/properties_lean.txt
mv results/properties_lean.json results/e2e3e4/properties_lean.json
python3 bench_e2e3e4.py > /dev/null
python3 test_equivocation.py > results/equivocation/equivocation.txt
HYBRID=EduChainHybridAttested python3 test_properties_designs.py > results/equivocation/properties_attested.txt
python3 test_regression_replay.py EduChainHybridAttested > results/equivocation/regression_replay_attested.txt
python3 bench_attested.py > /dev/null
python3 bench_real_payload.py > /dev/null
echo "done"
