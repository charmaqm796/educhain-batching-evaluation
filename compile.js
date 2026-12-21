// Compile a Solidity file with solc-js 0.8.24, optimizer 200 runs, evmVersion paris
// (settings stated in Section VII-A of the EduChain paper).
// Usage: node compile.js contracts/X.sol ContractName out.json
const fs = require("fs");
const path = require("path");
// solc-js 0.8.24 from this folder's node_modules (run `npm install` here first)
const solc = require(path.resolve(__dirname, "node_modules/solc"));
if (!solc.version().startsWith("0.8.24")) { console.error("solc 0.8.24 required, got " + solc.version()); process.exit(1); }

const [src, name, out] = process.argv.slice(2);
const input = {
  language: "Solidity",
  sources: { [path.basename(src)]: { content: fs.readFileSync(src, "utf8") } },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: "paris",
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
  },
};
const res = JSON.parse(solc.compile(JSON.stringify(input)));
const errs = (res.errors || []).filter((e) => e.severity === "error");
(res.errors || []).forEach((e) => console.error(e.formattedMessage));
if (errs.length) process.exit(1);
const c = res.contracts[path.basename(src)][name];
fs.writeFileSync(out, JSON.stringify({
  compiler: solc.version(), optimizer_runs: 200, evmVersion: "paris",
  abi: c.abi, bytecode: "0x" + c.evm.bytecode.object,
}, null, 1));
console.log("compiled", name, "with", solc.version());
