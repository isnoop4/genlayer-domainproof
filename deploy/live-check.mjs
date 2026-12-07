// DomainProof live check for GenLayer studionet: fee-aware, one transaction
// at a time, resumable, and every verdict read back from the contract.
//
//   CONTRACT=0x<deployed instance> node deploy/live-check.mjs
//
// Environment (no key is needed: the account here is a throwaway account
// created by this script and funded by the Studio faucet, sim_fundAccount):
//   CONTRACT            deployed DomainProof instance (required)
//   EXPECTED_DEPLOYER   optional: get_owner() must equal it
//   STATE_FILE          default live-check.state.local.json (git-ignored, mode 600)
//   RESULTS_FILE        default live-check-results.json
//   RPC_MIN_INTERVAL_MS / RPC_MAX_PER_MINUTE   pacing, default 2500 ms / 24 (Studio allows about 30 a minute)
//   POLL_MS / WAIT_MINUTES                     finalization polling, default 10000 ms / 20 min per transaction
//
// The fixture this checks against is the proof file published in this
// repo's GitHub Pages site: https://isnoop4.github.io/genlayer-domainproof/proof.txt
// It contains the wallet address and the token below, so verifying it must
// give VERIFIED. The negative cases use two other published paths of the
// same site: index.html exists but contains neither the wallet nor the
// token (MISMATCH), and does-not-exist.txt does not exist (NOT_FOUND).
//
// Resuming: each transaction's hash is written to STATE_FILE as soon as it
// is sent. Running the same command again confirms a transaction that was
// sent earlier instead of sending it again, and continues with the next
// step. The state file also holds the throwaway account's key; it is
// removed from it when the run finishes.
//
// Exit codes: 0 all checks pass · 1 a check failed · 2 bad configuration ·
// 3 the RPC answered with a rate limit (stopped, nothing retried) ·
// 4 a transaction is still pending (run again later) · 5 a send has an
// unknown outcome (read the message; nothing was re-sent).
import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ConfigError, fileStore, isAddress, openJournal, sameAddress,
  sendOnce, succeeded,
} from "./v2-helpers.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STOP_ERRORS = new Set(["RateLimitError", "PendingError", "UnknownOutcomeError", "ConfigError"]);

// The test fixture: the domain, wallet and token the Pages proof file carries.
export const DOMAIN = "isnoop4.github.io";
export const WALLET = "0xfD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399";
export const TOKEN = "genlayer-proof-domainproof-1";
export const PROOF_PATH = "/genlayer-domainproof/proof.txt";
export const MISMATCH_PATH = "/genlayer-domainproof/index.html";
export const MISSING_PATH = "/genlayer-domainproof/does-not-exist.txt";
export const FUNDING_GEN = 3;

const num = (v) => Number(v);
const finalizedWithMajority = (info) =>
  Boolean(info) && info.status === "FINALIZED" && info.consensus === "MAJORITY_AGREE" && succeeded(info);

export async function runLiveCheck({ chain, journal, expectedDeployer = "", log = console.log, onProgress = () => {} }) {
  const results = {
    network: "studionet", chainId: 61999, version: "domainproof-1",
    contract: chain.contract,
    explorer: chain.explorer ? `${chain.explorer}/address/${chain.contract}` : null,
    domain: DOMAIN, wallet: WALLET, token: TOKEN,
    proofPath: PROOF_PATH, mismatchPath: MISMATCH_PATH, missingPath: MISSING_PATH,
    startedAt: journal.data.startedAt, resumed: journal.resumed,
    accounts: {}, transactions: {}, checks: [],
  };

  const accounts = await journal.memo("accounts", async () => ({ caller: chain.newAccount() }));
  const caller = accounts.caller;
  results.accounts.caller = caller.address;
  await journal.memo("funded:caller", async () => {
    await chain.fund(caller.address, FUNDING_GEN);
    log(`funded caller ${caller.address} with ${FUNDING_GEN} GEN`);
    return FUNDING_GEN;
  });

  async function tx(label, fn, args, value = 0n, expectRefusal = false) {
    const info = await sendOnce(journal, chain, label,
      { key: caller.key, from: caller.address, fn, args, value, expectRefusal }, log);
    const record = { ...info, contract: chain.contract };
    results.transactions[label] = record;
    onProgress(results);
    if (!expectRefusal && !finalizedWithMajority(info)) {
      throw new Error(`${fn} ${info.tx} ended ${info.status} / ${info.consensus} / ${info.execution}`);
    }
    return record;
  }

  async function check(name, expect, fn) {
    const entry = { name, expect, contract: chain.contract };
    try {
      const out = await fn(entry);
      Object.assign(entry, out || {});
      entry.pass = Boolean(entry.pass);
    } catch (e) {
      if (e && STOP_ERRORS.has(e.name)) throw e;
      entry.pass = false;
      entry.error = String(e && e.message ? e.message : e).replace(/\s+/g, " ").slice(0, 400);
    }
    results.checks.push(entry);
    log(`${entry.pass ? "PASS" : "FAIL"}  ${entry.name}${entry.error ? " — " + entry.error : ""}`);
    onProgress(results);
    return entry;
  }

  const count = () => chain.read("get_verification_count", []);
  const recordOf = (id) => chain.readJson("get_verification", [id]);

  await check("register the domain with its wallet and token",
    "get_binding() returns the registered domain, wallet and token", async () => {
      await tx("register", "register", [DOMAIN, WALLET, TOKEN]);
      const binding = await journal.memo("binding", () => chain.readJson("get_binding", [DOMAIN]));
      return { binding,
        pass: binding.domain === DOMAIN && String(binding.wallet).toLowerCase() === WALLET.toLowerCase()
          && binding.token === TOKEN };
    });

  let verifiedId = 0;
  await check("verify the published proof file",
    "VERIFIED: the file contains the wallet address and the token; recompute_verdict() agrees", async () => {
      const before = num(await journal.memo("count:before-verified", () => count()));
      await tx("verify proof file", "verify", [DOMAIN, PROOF_PATH]);
      const after = num(await journal.memo("count:after-verified", () => count()));
      verifiedId = after;
      const record = await journal.memo("record:verified", () => recordOf(verifiedId));
      const recomputed = await journal.memo("recomputed:verified", () => chain.read("recompute_verdict", [verifiedId]));
      return { verificationId: verifiedId, record, recomputed,
        pass: after === before + 1 && record.verdict === "VERIFIED" && record.status === 200
          && record.contains_address === true && record.contains_token === true
          && record.body_hash.length === 64 && recomputed === "VERIFIED" };
    });
  if (!verifiedId) throw new Error("live check: no VERIFIED verification, the remaining checks cannot run");

  let mismatchId = 0;
  await check("verify a published file that holds neither the wallet nor the token",
    "MISMATCH: the file exists (status 200) but contains neither marker; recompute_verdict() agrees", async () => {
      const before = num(await journal.memo("count:before-mismatch", () => count()));
      await tx("verify existing file without markers", "verify", [DOMAIN, MISMATCH_PATH]);
      const after = num(await journal.memo("count:after-mismatch", () => count()));
      mismatchId = after;
      const record = await journal.memo("record:mismatch", () => recordOf(mismatchId));
      const recomputed = await journal.memo("recomputed:mismatch", () => chain.read("recompute_verdict", [mismatchId]));
      return { verificationId: mismatchId, record, recomputed,
        pass: after === before + 1 && record.verdict === "MISMATCH" && record.status === 200
          && record.contains_address === false && record.contains_token === false
          && recomputed === "MISMATCH" };
    });

  let notFoundId = 0;
  await check("verify a path that does not exist",
    "NOT_FOUND: the fetch answers 404; recompute_verdict() agrees", async () => {
      const before = num(await journal.memo("count:before-not-found", () => count()));
      await tx("verify nonexistent path", "verify", [DOMAIN, MISSING_PATH]);
      const after = num(await journal.memo("count:after-not-found", () => count()));
      notFoundId = after;
      const record = await journal.memo("record:not-found", () => recordOf(notFoundId));
      const recomputed = await journal.memo("recomputed:not-found", () => chain.read("recompute_verdict", [notFoundId]));
      return { verificationId: notFoundId, record, recomputed,
        pass: after === before + 1 && record.verdict === "NOT_FOUND" && record.status === 404
          && recomputed === "NOT_FOUND" };
    });

  await check("read back all three verification records",
    "list_verifications() returns VERIFIED, MISMATCH and NOT_FOUND, newest first", async () => {
      const list = await journal.memo("list", () => chain.readJson("list_verifications", [10]));
      const newest = list.slice(0, 3);
      const verdicts = newest.map((r) => r.verdict);
      const ids = newest.map((r) => num(r.id));
      const owner = await journal.memo("owner", () => chain.read("get_owner", []));
      const ownerOk = !expectedDeployer || sameAddress(owner, expectedDeployer);
      return { list, owner,
        pass: ownerOk && list.length >= 3 && verdicts[0] === "NOT_FOUND"
          && verdicts[1] === "MISMATCH" && verdicts[2] === "VERIFIED"
          && ids[0] === notFoundId && ids[1] === mismatchId && ids[2] === verifiedId
          && newest.every((r) => r.domain === DOMAIN && String(r.wallet).toLowerCase() === WALLET.toLowerCase()) };
    });

  results.passed = results.checks.filter((c) => c.pass).length;
  results.failed = results.checks.length - results.passed;
  results.finishedAt = new Date().toISOString();
  return results;
}

// Removes what is only needed to resume (the throwaway key).
export function scrubJournal(journal) {
  const memo = journal.data.memo;
  if (memo.accounts && memo.accounts.caller) delete memo.accounts.caller.key;
  journal.data.finishedAt = new Date().toISOString();
  journal.save();
}

// --------------------------------------------------------------------- CLI
async function main() {
  const env = process.env;
  const contractAddress = (env.CONTRACT || "").trim();
  const expectedDeployer = (env.EXPECTED_DEPLOYER || "").trim();
  if (!isAddress(contractAddress)) throw new ConfigError("CONTRACT env must be the 0x address of the deployed DomainProof instance");
  if (expectedDeployer && !isAddress(expectedDeployer)) throw new ConfigError("EXPECTED_DEPLOYER must be a 0x address");
  const stateFile = path.resolve(ROOT, env.STATE_FILE || "live-check.state.local.json");
  if (!/\.local\.json$/.test(stateFile)) throw new ConfigError("STATE_FILE must end in .local.json (git-ignored): it holds a throwaway key while a run is open");
  const resultsFile = path.resolve(ROOT, env.RESULTS_FILE || "live-check-results.json");

  const journal = openJournal(fileStore(stateFile), { contract: contractAddress.toLowerCase() });
  if (journal.data.finishedAt) {
    console.log(`This run already finished at ${journal.data.finishedAt} (${path.basename(stateFile)}). Move that file away to start a new run.`);
    return 0;
  }
  const { createStudioChain } = await import("./studio-chain.mjs");
  const chain = createStudioChain({ contract: contractAddress });
  const guard = chain.guard;
  const writeResults = (r) => writeFileSync(resultsFile, JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
  let latest = null;
  console.log(`DomainProof live check · ${contractAddress}${journal.resumed ? " · RESUMING from " + path.basename(stateFile) : ""}`);
  try {
    const results = await runLiveCheck({ chain, journal, expectedDeployer, onProgress: (r) => { latest = r; } });
    results.rpcRequests = guard.total;
    writeResults(results);
    // The throwaway key is removed once every check passed. After a failed
    // run the state stays as it is, so the same command can be run again
    // (finished transactions are never re-sent); delete the state file by
    // hand when the failure has been looked at.
    if (results.failed === 0) scrubJournal(journal);
    else console.log(`State kept in ${path.basename(stateFile)} (mode 600, git-ignored; holds a throwaway key only).`);
    console.log(`\n${results.passed} of ${results.checks.length} checks pass · ${Object.keys(results.transactions).length} transactions · ${guard.total} RPC requests in this process`);
    console.log(`Wrote ${path.basename(resultsFile)}`);
    return results.failed === 0 ? 0 : 1;
  } catch (e) {
    if (latest) writeResults({ ...latest, finishedAt: null, stopped: { reason: e.name, message: e.message, at: new Date().toISOString() }, rpcRequests: guard.total });
    throw e;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((code) => process.exit(code), (e) => {
    const stop = e && STOP_ERRORS.has(e.name);
    console.error(`\n${stop ? "STOPPED" : "ERROR"}: ${e && e.message ? e.message : e}`);
    if (stop && e.name !== "ConfigError") console.error("The run state is saved. Nothing is retried automatically.");
    process.exit(stop ? e.exitCode : 1);
  });
}
