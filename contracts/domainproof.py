# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""DomainProof — bind a wallet to a domain, verified against a real public file.

Anyone may register a domain with a wallet address and a token (the
registration itself is only a claim). Anyone may then call verify(domain):
validators fetch the proof file over HTTPS and agree on what it contains,
and the contract stores a verdict that is a deterministic function of what
they agreed on. No LLM is involved anywhere, and no money moves.

  leader     fetches https://<domain><proof_path> and proposes the raw
             observation: the HTTP status, the sha256 of the body, and
             whether the body contains the registered wallet address and
             the registered token. It has no verdict of its own to choose.
  validator  fetches the same URL itself and accepts only if the proposal
             is exactly the observation its own fetch gives: same status,
             same body hash, same contains flags. A fetch that fails on
             both sides is itself an agreed observation (status 0).
  contract   after consensus, deterministic code computes the verdict from
             the accepted observation and stores it with the observation,
             so anyone can redo it:
               status != 200  -> NOT_FOUND (includes a failed fetch)
               status == 200 and the body contains the wallet address
                 (case-insensitive) AND the token -> VERIFIED
               status == 200 otherwise -> MISMATCH

A verification is a point-in-time fact: it proves the file served the
wallet address and the token at the moment validators fetched it. It does
not prove ongoing control — the domain owner can remove the file afterwards
— and registration alone proves nothing at all.

State (all storage is TreeMap + JSON strings / u256):
  owner                 Address   deployer; may transfer ownership
  bindings[domain]      str       JSON binding (domain, wallet, token,
                                  registered_at)
  verification_count    u256      verification ids are 1..verification_count
  verifications[id]     str       JSON verification record (id, domain,
                                  wallet, verdict, proof_path, body_hash,
                                  status, contains_address, contains_token,
                                  verified_at)
"""
import datetime
import hashlib
import json

from genlayer import *


DEFAULT_PROOF_PATH = "/.well-known/genlayer-proof.txt"
MAX_DOMAIN_LEN = 253
MAX_TOKEN_LEN = 64
MAX_PROOF_PATH_LEN = 256
MAX_LIST = 100


# ----------------------------------------------------------------------
# Pure helpers. No storage, no network: each is unit-tested on its own.
# ----------------------------------------------------------------------
def validate_domain(domain: str) -> str:
    """Normalise a bare hostname to lowercase and check it. No scheme, no
    path, no port, no whitespace; labels are 1-63 chars of [a-z0-9-], never
    starting or ending with a hyphen; at least two labels (a TLD)."""
    if not isinstance(domain, str):
        raise ValueError("domain must be a string")
    text = domain.strip().lower()
    if len(text) < 1 or len(text) > MAX_DOMAIN_LEN:
        raise ValueError("domain must be 1-253 chars")
    if "://" in text or "/" in text or ":" in text or " " in text:
        raise ValueError("domain must be a bare hostname (no scheme, path or port)")
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("domain needs at least two labels")
    for label in labels:
        if len(label) < 1 or len(label) > 63:
            raise ValueError("domain labels must be 1-63 chars")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError("domain labels may not start or end with '-'")
        for ch in label:
            if not (ch.isascii() and (ch.isalnum() or ch == "-")):
                raise ValueError("domain labels may only contain a-z, 0-9 and '-'")
    return text


def validate_wallet(address: str) -> str:
    """Check a 0x wallet address (40 hex chars) and normalise it to lowercase."""
    if not isinstance(address, str):
        raise ValueError("wallet address must be a string")
    text = address.strip().lower()
    if len(text) != 42 or not text.startswith("0x"):
        raise ValueError("wallet address must be 0x + 40 hex chars")
    for ch in text[2:]:
        if ch not in "0123456789abcdef":
            raise ValueError("wallet address must be 0x + 40 hex chars")
    return text


def validate_token(token: str) -> str:
    """Check the proof content marker: 1-64 printable characters, no
    whitespace. The token is matched case-insensitively against the body,
    so its case is the registrant's choice, not a rule."""
    if not isinstance(token, str):
        raise ValueError("token must be a string")
    if len(token) < 1 or len(token) > MAX_TOKEN_LEN:
        raise ValueError("token must be 1-64 chars")
    for ch in token:
        if not (ch.isascii() and 0x21 <= ord(ch) <= 0x7E):
            raise ValueError("token may only contain printable non-space ASCII")
    return token


def validate_proof_path(path: str) -> str:
    """Check a proof path: must start with "/", at most 256 chars, no ".."
    segment (no path traversal out of the domain's site), no backslash,
    no whitespace, no "?" or "#" (no query or fragment smuggling)."""
    if not isinstance(path, str):
        raise ValueError("proof_path must be a string")
    if len(path) < 1 or len(path) > MAX_PROOF_PATH_LEN:
        raise ValueError("proof_path must be 1-256 chars")
    if not path.startswith("/"):
        raise ValueError("proof_path must start with '/'")
    if "\\" in path or "?" in path or "#" in path:
        raise ValueError("proof_path may not contain '\\', '?' or '#'")
    for ch in path:
        if ch.isspace() or not ch.isascii() or ord(ch) < 0x21:
            raise ValueError("proof_path may not contain whitespace or control chars")
    for segment in path.split("/"):
        if segment == "..":
            raise ValueError("proof_path may not contain '..'")
    return path


def build_url(domain: str, proof_path: str) -> str:
    """The one URL a domain and a proof path name: https://<domain><path>."""
    return "https://" + validate_domain(domain) + validate_proof_path(proof_path)


def compute_verdict(status: int, contains_address: bool, contains_token: bool) -> str:
    """The verdict, as a pure function of the agreed observation. Nothing
    else enters into it: the same observation always gives the same verdict."""
    if status != 200:
        return "NOT_FOUND"
    if contains_address and contains_token:
        return "VERIFIED"
    return "MISMATCH"


def sha256_hex(data: bytes) -> str:
    """Lowercase hex sha256 of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def fetch_proof(url: str, wallet: str, token: str) -> dict:
    """Fetch one proof file. Any failure (network, DNS, timeout) is the
    agreed observation {status: 0, body_hash: "", both flags False}, never
    an exception: a failed fetch is a NOT_FOUND verdict, not a crash."""
    try:
        response = gl.nondet.web.get(url)
        status = int(response.status)
        body = response.body
        if isinstance(body, bytes):
            raw = body
            text = body.decode("utf-8", "ignore")
        else:
            text = str(body)
            raw = text.encode("utf-8")
        lowered = text.lower()
        return {
            "status": status,
            "body_hash": sha256_hex(raw),
            "contains_address": wallet.lower() in lowered,
            "contains_token": token.lower() in lowered,
        }
    except Exception:
        return {"status": 0, "body_hash": "", "contains_address": False, "contains_token": False}


def build_proposal(observation: dict) -> dict:
    """The one proposal that belongs to an observation: the observation
    itself, nothing chosen."""
    return {
        "status": int(observation["status"]),
        "body_hash": str(observation["body_hash"]),
        "contains_address": bool(observation["contains_address"]),
        "contains_token": bool(observation["contains_token"]),
    }


def clean_proposal(raw) -> dict:
    """Check the shape of a proposal and return a plain copy, or None if it
    is not exactly {status, body_hash, contains_address, contains_token}
    with a plausible status, a sha256 hex (or "" for a failed fetch) and
    real booleans (True is not 1)."""
    if not isinstance(raw, dict):
        return None
    if set(raw.keys()) != {"status", "body_hash", "contains_address", "contains_token"}:
        return None
    status = raw["status"]
    if isinstance(status, bool) or not isinstance(status, int) or status < 0 or status > 999:
        return None
    body_hash = raw["body_hash"]
    if not isinstance(body_hash, str):
        return None
    if body_hash != "" and (len(body_hash) != 64 or any(c not in "0123456789abcdef" for c in body_hash)):
        return None
    if not isinstance(raw["contains_address"], bool) or not isinstance(raw["contains_token"], bool):
        return None
    return {
        "status": int(status),
        "body_hash": body_hash,
        "contains_address": bool(raw["contains_address"]),
        "contains_token": bool(raw["contains_token"]),
    }


def same_proposal(left, right) -> bool:
    """Exact equality of two proposals, key for key and type for type.
    Anything that cannot be written as JSON is unequal."""
    try:
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    except (TypeError, ValueError):
        return False


def judge(leader, own_observation: dict) -> bool:
    """The validator's decision. `leader` is the leader's proposal,
    `own_observation` is what this validator fetched itself from the same
    URL. Accept only if the leader's proposal is exactly the observation
    my own fetch gives: same status, same body hash, same contains flags.
    A proposal that claims any other status, hash or flag is rejected, and
    so is one that is malformed in any way."""
    lead = clean_proposal(leader)
    own = clean_proposal(own_observation)
    if lead is None or own is None:
        return False
    return same_proposal(lead, build_proposal(own))


def now_ts() -> int:
    """Transaction time as unix seconds (UTC). GenVM serves datetime.now()
    from the transaction's own datetime, so this is the same on every
    node; it is read only outside the non-deterministic block."""
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


class DomainProof(gl.Contract):
    owner: Address
    bindings: TreeMap[str, str]
    verification_count: u256
    verifications: TreeMap[u256, str]

    def __init__(self):
        self.owner = gl.message.sender_address
        self.verification_count = u256(0)

    # ------------------------------------------------------------------
    # Internal helpers (deterministic)
    # ------------------------------------------------------------------
    def _addr_key(self, addr) -> str:
        # The same address can arrive as an SDK Address, raw bytes or a
        # "0x..." string; compare on the lowercase hex of the 20 raw bytes.
        if isinstance(addr, str):
            return Address(addr).as_bytes.hex()
        raw = addr.as_bytes if hasattr(addr, "as_bytes") else bytes(addr)
        return raw.hex()

    def _only_owner(self) -> None:
        if self._addr_key(gl.message.sender_address) != self._addr_key(self.owner):
            raise gl.vm.UserError("Only owner")

    def _binding(self, domain: str) -> dict:
        raw = self.bindings.get(validate_domain(domain), "")
        if raw == "":
            raise gl.vm.UserError("Domain not registered")
        return json.loads(raw)

    # ------------------------------------------------------------------
    # Anyone: register a claim, then verify it against the real file
    # ------------------------------------------------------------------
    @gl.public.write
    def register(self, domain: str, wallet_address: str, token: str) -> None:
        """Register (or re-register) a domain with a wallet address and a
        token. Anyone may call this: registration is only a claim. What
        proves anything is a later VERIFIED verification, which means
        validators fetched the proof file from the domain itself and found
        the wallet address and the token in it."""
        try:
            domain = validate_domain(domain)
            wallet = validate_wallet(wallet_address)
            token = validate_token(token)
        except ValueError as err:
            raise gl.vm.UserError(str(err))
        binding = {
            "domain": domain,
            "wallet": wallet,
            "token": token,
            "registered_at": now_ts(),
        }
        self.bindings[domain] = json.dumps(binding)

    @gl.public.write
    def verify(self, domain: str, proof_path: str = DEFAULT_PROOF_PATH) -> u256:
        """Fetch the proof file at https://<domain><proof_path>, reach
        consensus on the observation, and store the verdict computed from
        it. `proof_path` may be "" for the default
        "/.well-known/genlayer-proof.txt". Returns the new verification id.
        Reverts only on a malformed proposal or an unregistered domain; a
        fetch that fails on every side is stored as NOT_FOUND."""
        binding = self._binding(domain)
        try:
            if proof_path == "":
                proof_path = DEFAULT_PROOF_PATH
            proof_path = validate_proof_path(proof_path)
        except ValueError as err:
            raise gl.vm.UserError(str(err))
        url = build_url(binding["domain"], proof_path)
        wallet = binding["wallet"]
        token = binding["token"]

        def leader() -> dict:
            return build_proposal(fetch_proof(url, wallet, token))

        def validator(leader_result) -> bool:
            if not isinstance(leader_result, gl.vm.Return):
                return False
            try:
                own_observation = fetch_proof(url, wallet, token)
            except Exception:
                return False
            return judge(leader_result.calldata, own_observation)

        proposal = gl.vm.run_nondet_unsafe(leader, validator)

        # From here on everything is deterministic and identical on all nodes.
        # The verdict is NOT taken from the proposal: it is recomputed here
        # from the accepted observation, and the proposal must match it exactly.
        observation = clean_proposal(proposal)
        if observation is None:
            raise gl.vm.UserError("Verify failed, malformed proposal")
        if not same_proposal(proposal, build_proposal(observation)):
            raise gl.vm.UserError("Verify failed, malformed proposal")
        verdict = compute_verdict(observation["status"], observation["contains_address"],
                                  observation["contains_token"])

        verification_id = int(self.verification_count) + 1
        record = {
            "id": verification_id,
            "domain": binding["domain"],
            "wallet": wallet,
            "verdict": verdict,
            "proof_path": proof_path,
            "body_hash": observation["body_hash"],
            "status": observation["status"],
            "contains_address": observation["contains_address"],
            "contains_token": observation["contains_token"],
            "verified_at": now_ts(),
        }
        self.verifications[u256(verification_id)] = json.dumps(record)
        self.verification_count = u256(verification_id)
        return u256(verification_id)

    @gl.public.write
    def transfer_ownership(self, new_owner: Address) -> None:
        self._only_owner()
        self.owner = Address("0x" + self._addr_key(new_owner))

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------
    @gl.public.view
    def get_binding(self, domain: str) -> str:
        """The registered binding for a domain as JSON (domain, wallet,
        token, registered_at). Reverts if the domain is not registered."""
        return json.dumps(self._binding(domain))

    @gl.public.view
    def get_verification(self, verification_id: u256) -> str:
        """One verification record as JSON, including the observation its
        verdict was computed from (status, body_hash, contains flags)."""
        raw = self.verifications.get(verification_id, "")
        if raw == "":
            raise gl.vm.UserError("Verification not found")
        return raw

    @gl.public.view
    def get_verification_count(self) -> u256:
        return self.verification_count

    @gl.public.view
    def list_verifications(self, limit: u256) -> str:
        """Up to `limit` most recent verification records (max 100),
        newest first, as JSON."""
        count = int(self.verification_count)
        wanted = min(int(limit), MAX_LIST, count)
        out = []
        for verification_id in range(count, count - wanted, -1):
            out.append(json.loads(self.verifications[u256(verification_id)]))
        return json.dumps(out)

    @gl.public.view
    def recompute_verdict(self, verification_id: u256) -> str:
        """Run compute_verdict() again on a stored verification's own
        observation and return the verdict that gives. It always equals the
        record's stored verdict; the view exists so a consumer or auditor
        can check that with one call instead of trusting it."""
        raw = self.verifications.get(verification_id, "")
        if raw == "":
            raise gl.vm.UserError("Verification not found")
        record = json.loads(raw)
        return compute_verdict(int(record["status"]), bool(record["contains_address"]),
                               bool(record["contains_token"]))

    @gl.public.view
    def get_owner(self) -> str:
        return "0x" + self._addr_key(self.owner)
