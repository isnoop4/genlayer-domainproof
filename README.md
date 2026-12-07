# DomainProof — bind a wallet to a domain, verified against a real public file

**One Intelligent Contract that turns a file a domain serves over HTTPS into
an agreed on-chain verdict, with no LLM and no off-chain oracle operator.**

Anyone registers a domain with a wallet address and a token (the registration
itself is only a claim). Anyone can then call `verify(domain)`: GenLayer
validators fetch the proof file from the domain itself and agree on what it
contains, and the contract stores a verdict computed deterministically from
what they agreed on.

This is a building block, not an app: no frontend, no token, no money moves.

## Live deployment (studionet, chain 61999)

- **Contract:** 0xF6D27121478F36Ca1E5723EAd6B4d149f3066FE8 ([explorer](https://explorer-studio.genlayer.com/address/0xf6D27121478F36Ca1E5723EAd6B4d149f3066FE8)) — deploy tx `0x50abe24ab24b6aed90423854170c84decc861161e823fb100c55efaf434c963f`, FINALIZED / MAJORITY_AGREE, 2026-12-08
- **Explorer:** https://explorer-studio.genlayer.com/address/0xf6D27121478F36Ca1E5723EAd6B4d149f3066FE8
- **Deployer / owner:** `0xfD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399`
- **Live check:** 5 of 5 checks pass, 4 transactions (2026-12-08, `live-check-results.json`): register the domain, VERIFIED on the published proof file, MISMATCH on a published file without the markers, NOT_FOUND on a nonexistent path, and all three records read back (newest first).

## How it works

`register(domain, wallet_address, token)` stores a claim: a bare hostname
(lowercase, no scheme, at most 253 chars), a `0x` wallet address, and a short
token (1–64 printable chars) the registrant chooses as the proof content
marker. Anyone may register any domain; registration proves nothing.

`verify(domain, proof_path)` fetches `https://<domain><proof_path>`
(`proof_path` defaults to `/.well-known/genlayer-proof.txt`; pass `""` for
the default). The path must start with `/` and contain no `..`, no
backslash, and no `?` or `#`.

### Consensus rule

Validators agree on the *observation*, never on a verdict:

- **leader** fetches the URL and proposes the raw observation: the HTTP
  status, the sha256 of the body, and whether the body contains the
  registered wallet address and the registered token (both matched
  case-insensitively). It has no verdict of its own to choose.
- **validator** fetches the same URL itself and accepts only if the proposal
  is exactly the observation its own fetch gives: same status, same body
  hash, same contains flags. A fetch that fails on both sides is itself an
  agreed observation (status 0).
- **contract** after consensus, deterministic code computes the verdict from
  the accepted observation and stores it with the observation, so anyone can
  redo it with `recompute_verdict(id)`:
  - status != 200 → `NOT_FOUND` (includes a failed fetch)
  - status == 200 and the body contains the wallet address AND the token → `VERIFIED`
  - status == 200 otherwise → `MISMATCH`

Each verification is stored as
`{id, domain, wallet, verdict, proof_path, body_hash, status, contains_address, contains_token, verified_at}`.

### Views

- `get_binding(domain)` — the registered binding as JSON
- `get_verification(id)` / `list_verifications(limit)` — records, newest first
- `get_verification_count()` — number of verifications stored
- `recompute_verdict(id)` — the verdict recomputed from the stored
  observation; it always equals the stored verdict
- `get_owner()` — the deployer address

## Test fixture (the proof file this is verified against)

This is the mechanism, not a demo prop: the live check registers a real
public domain and verifies it against a real public file.

- **Proof file:** https://isnoop4.github.io/genlayer-domainproof/proof.txt
  (published from `docs/proof.txt` in this repo via GitHub Pages). It
  contains the wallet address `0xfD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399`
  and the token `genlayer-proof-domainproof-1`, so verifying domain
  `isnoop4.github.io` with proof path `/genlayer-domainproof/proof.txt`
  must give `VERIFIED`.
- **Negative cases** (same site, same domain): path
  `/genlayer-domainproof/index.html` exists but contains neither the wallet
  nor the token → `MISMATCH`; path `/genlayer-domainproof/does-not-exist.txt`
  does not exist (404) → `NOT_FOUND`.

## What is NOT proven

- **Registration alone proves nothing.** Anyone can register any domain with
  any wallet; only a `VERIFIED` verification means validators fetched the
  file from the domain itself and found the wallet address and the token.
- **Verification is a point-in-time fact.** It proves the file served the
  wallet address and the token at the moment validators fetched it. It does
  not prove ongoing control: the domain owner can remove or change the file
  afterwards, and a `VERIFIED` record does not expire or re-check itself.
- **It does not prove who controls the wallet.** The file proves the domain
  served an address; it says nothing about who holds that address's key.
- **It does not prove the domain is the registrant's.** The binding is a
  claim anyone can make; the verification only ties the domain to the wallet
  named in the file it serves.

## Local checks

```sh
npm test        # pytest: pure helpers + gltest direct-mode contract tests
npm run lint    # genvm-lint check contracts/domainproof.py
```

`node_modules` is a symlink to the shared install in
`../genlayer-rainshield/node_modules` (genlayer-js 2.2.0) and `.venv` is a
symlink to `../genlayer-x402-marketplace/.venv`; no install step is needed
and none should be run without approval. `node --check` passes on all
scripts in `deploy/`.

## Deploy and live check (coordinator step)

```sh
PRIVATE_KEY=0x<testnet key> EXPECT_DEPLOYER=0x... node deploy/deploy.mjs
CONTRACT=0x<deployed instance> node deploy/live-check.mjs
```

`deploy.mjs` deploys only and writes `deployment.json` (resumable with
`CONTRACT=0x...`). `live-check.mjs` uses a throwaway account funded by the
Studio faucet, registers the fixture domain, runs the three verifications
above, reads all three records back, and writes `live-check-results.json`.
No private key is needed for the live check.
