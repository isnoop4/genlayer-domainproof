"""Logic tests for DomainProof. Standard library only.

Run either way:
    python3 tests/test_logic.py
    python -m pytest tests/test_logic.py -v

These run the real contract source against tests/_stub_sdk.py, a small
stand-in for the GenLayer SDK. They check the contract's own logic. GenVM
behaviour is covered by tests/test_domainproof.py (gltest direct mode).
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _stub_sdk  # noqa: E402

DOMAIN = "isnoop4.github.io"
WALLET = "0xfD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399"
TOKEN = "genlayer-proof-domainproof-1"
PROOF_BODY = TOKEN + "\n" + WALLET + "\n"
PROOF_PATH = "/genlayer-domainproof/proof.txt"
OWNER = _stub_sdk.Address(b"\x01" * 20)
STRANGER = _stub_sdk.Address(b"\x02" * 20)


def fresh():
    world = _stub_sdk.World()
    mod = _stub_sdk.load(world)
    world.sender = OWNER
    return world, mod, mod.DomainProof()


def register(contract, domain=DOMAIN, wallet=WALLET, token=TOKEN):
    return contract.register(domain, wallet, token)


def raises(fn, fragment=""):
    try:
        fn()
    except Exception as err:  # the stub's UserError, or ValueError for pure helpers
        assert fragment in str(err), "expected %r in %r" % (fragment, str(err))
        return True
    raise AssertionError("expected an error containing %r" % fragment)


# ---------------------------------------------------------------- pure helpers
def test_validate_domain():
    _, mod, _ = fresh()
    v = mod.validate_domain
    assert v("isnoop4.github.io") == "isnoop4.github.io"
    assert v("  ISNOOP4.GitHub.IO  ") == "isnoop4.github.io"   # normalised
    assert v("a-b.example-domain.co") == "a-b.example-domain.co"
    assert v("x" * 63 + ".example.com") == "x" * 63 + ".example.com"
    for bad, frag in [
        ("", "1-253"), ("a" * 254, "1-253"),
        ("https://example.com", "bare hostname"),
        ("example.com/path", "bare hostname"),
        ("example.com:8080", "bare hostname"),
        ("example .com", "bare hostname"),
        ("localhost", "two labels"),
        ("-bad.example.com", "start or end"),
        ("bad-.example.com", "start or end"),
        ("bad_example.com", "a-z, 0-9"),
        ("bad!.example.com", "a-z, 0-9"),
        (".example.com", "1-63"),
        ("example..com", "1-63"),
        ("x" * 64 + ".example.com", "1-63"),
    ]:
        raises(lambda b=bad: v(b), frag)
    for not_text in (None, 5, True, ["example.com"]):
        raises(lambda n=not_text: v(n), "string")


def test_validate_wallet():
    _, mod, _ = fresh()
    v = mod.validate_wallet
    assert v(WALLET) == WALLET.lower()
    assert v("  0x" + "AB" * 20 + "  ") == "0x" + "ab" * 20
    assert v("0X" + "00" * 20) == "0x" + "00" * 20        # prefix case is normalised too
    for bad in ("", "fD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399", "0x" + "00" * 19,
                "0x" + "00" * 21, "0x" + "zz" * 20):
        raises(lambda b=bad: v(b), "0x + 40 hex")
    raises(lambda: v(None), "string")


def test_validate_token():
    _, mod, _ = fresh()
    v = mod.validate_token
    assert v(TOKEN) == TOKEN
    assert v("a") == "a"
    assert v("x" * 64) == "x" * 64
    raises(lambda: v(""), "1-64")
    raises(lambda: v("x" * 65), "1-64")
    raises(lambda: v("has space"), "printable")
    raises(lambda: v("has\nnewline"), "printable")
    raises(lambda: v("tab\there"), "printable")
    raises(lambda: v(None), "string")


def test_validate_proof_path_and_build_url():
    _, mod, _ = fresh()
    v = mod.validate_proof_path
    assert v("/.well-known/genlayer-proof.txt") == "/.well-known/genlayer-proof.txt"
    assert v("/genlayer-domainproof/proof.txt") == "/genlayer-domainproof/proof.txt"
    assert v("/") == "/"
    raises(lambda: v(""), "1-256")
    raises(lambda: v("no-leading-slash"), "start with '/'")
    raises(lambda: v("/../etc/passwd"), "'..'")
    raises(lambda: v("/a/../../b"), "'..'")
    raises(lambda: v("/a/../b"), "'..'")
    raises(lambda: v("/a\\b"), "'\\', '?' or '#'")
    raises(lambda: v("/a?x=1"), "'\\', '?' or '#'")
    raises(lambda: v("/a#b"), "'\\', '?' or '#'")
    raises(lambda: v("/a b"), "whitespace")
    raises(lambda: v("/" + "x" * 256), "1-256")
    assert mod.build_url(DOMAIN, PROOF_PATH) == "https://isnoop4.github.io/genlayer-domainproof/proof.txt"
    assert mod.build_url("EXAMPLE.com", "/p.txt") == "https://example.com/p.txt"
    raises(lambda: mod.build_url("https://example.com", "/p.txt"), "bare hostname")


def test_compute_verdict():
    _, mod, _ = fresh()
    c = mod.compute_verdict
    assert c(200, True, True) == "VERIFIED"
    assert c(200, True, False) == "MISMATCH"
    assert c(200, False, True) == "MISMATCH"
    assert c(200, False, False) == "MISMATCH"
    assert c(404, True, True) == "NOT_FOUND"      # status wins over the flags
    assert c(404, False, False) == "NOT_FOUND"
    assert c(500, True, True) == "NOT_FOUND"
    assert c(0, False, False) == "NOT_FOUND"      # failed fetch
    assert c(301, True, True) == "NOT_FOUND"      # no redirect following


def test_sha256_hex():
    _, mod, _ = fresh()
    assert mod.sha256_hex(PROOF_BODY.encode()) == hashlib.sha256(PROOF_BODY.encode()).hexdigest()
    assert mod.sha256_hex(b"") == hashlib.sha256(b"").hexdigest()


def test_build_and_clean_proposal():
    _, mod, _ = fresh()
    obs = {"status": 200, "body_hash": "ab" * 32, "contains_address": True, "contains_token": True}
    built = mod.build_proposal(obs)
    assert built == obs
    assert mod.build_proposal(obs) == built        # nothing in it is chosen
    assert mod.clean_proposal(dict(built)) == built
    assert mod.clean_proposal({"status": 0, "body_hash": "", "contains_address": False, "contains_token": False}) is not None
    for bad in (
        None, "junk", [],
        dict(built, extra=0),
        {k: v for k, v in built.items() if k != "status"},
        dict(built, status=True),                  # True is not 1
        dict(built, status="200"),
        dict(built, status=-1),
        dict(built, status=1000),
        dict(built, body_hash="zz" * 32),
        dict(built, body_hash="ab" * 31),
        dict(built, body_hash=1234),
        dict(built, contains_address=1),
        dict(built, contains_token="yes"),
    ):
        assert mod.clean_proposal(bad) is None, bad
    assert mod.same_proposal(built, dict(built)) is True
    assert mod.same_proposal(built, dict(built, status=404)) is False
    assert mod.same_proposal(built, dict(built, body_hash="cd" * 32)) is False
    assert mod.same_proposal(built, dict(built, contains_token=1)) is False
    assert mod.same_proposal(built, "junk") is False


def test_judge_accepts_only_the_exact_observation():
    _, mod, _ = fresh()
    own = {"status": 200, "body_hash": "ab" * 32, "contains_address": True, "contains_token": True}
    j = lambda leader: mod.judge(leader, own)
    assert j(dict(own)) is True
    # every one of these differs from my own fetch in exactly one field
    assert j(dict(own, status=404)) is False
    assert j(dict(own, status=0)) is False
    assert j(dict(own, body_hash="cd" * 32)) is False
    assert j(dict(own, body_hash="")) is False
    assert j(dict(own, contains_address=False)) is False
    assert j(dict(own, contains_token=False)) is False
    assert j(dict(own, extra=0)) is False
    assert j(dict(own, status="200")) is False
    assert j("not a dict") is False
    assert j(None) is False
    # and a validator whose own observation is malformed never agrees
    assert mod.judge(dict(own), {"status": 200}) is False
    # a failed fetch on both sides is an agreed observation
    failed = {"status": 0, "body_hash": "", "contains_address": False, "contains_token": False}
    assert mod.judge(dict(failed), dict(failed)) is True
    # a failed fetch on one side only is a disagreement
    assert mod.judge(dict(failed), dict(own)) is False
    assert mod.judge(dict(own), dict(failed)) is False


# ---------------------------------------------------------------- contract flow
def test_register_and_views():
    world, mod, contract = fresh()
    register(contract)
    binding = json.loads(contract.get_binding(DOMAIN))
    assert binding["domain"] == DOMAIN
    assert binding["wallet"] == WALLET.lower()
    assert binding["token"] == TOKEN
    assert isinstance(binding["registered_at"], int)
    assert contract.get_verification_count() == 0
    assert json.loads(contract.list_verifications(10)) == []
    assert contract.get_owner() == "0x" + "01" * 20
    raises(lambda: contract.get_binding("other.example.com"), "not registered")
    raises(lambda: contract.get_verification(1), "not found")
    raises(lambda: contract.recompute_verdict(1), "not found")
    # re-registering overwrites the claim
    register(contract, token="other-token-2")
    assert json.loads(contract.get_binding(DOMAIN))["token"] == "other-token-2"


def test_register_validation():
    _, mod, contract = fresh()
    raises(lambda: contract.register("https://example.com", WALLET, TOKEN), "bare hostname")
    raises(lambda: contract.register("example.com", "not-an-address", TOKEN), "0x + 40 hex")
    raises(lambda: contract.register("example.com", WALLET, ""), "1-64")
    raises(lambda: contract.register("example.com", WALLET, "has space"), "printable")
    assert contract.get_verification_count() == 0


def test_verify_verified():
    world, mod, contract = fresh()
    register(contract)
    mod.now_ts = lambda: 1000
    world.mock("isnoop4.github.io", 200, PROOF_BODY)
    world.sender = STRANGER                        # anyone may verify
    assert contract.verify(DOMAIN, PROOF_PATH) == 1
    record = json.loads(contract.get_verification(1))
    assert record == {
        "id": 1, "domain": DOMAIN, "wallet": WALLET.lower(), "verdict": "VERIFIED",
        "proof_path": PROOF_PATH, "body_hash": hashlib.sha256(PROOF_BODY.encode()).hexdigest(),
        "status": 200, "contains_address": True, "contains_token": True, "verified_at": 1000,
    }
    assert contract.get_verification_count() == 1
    assert contract.recompute_verdict(1) == "VERIFIED"
    assert world.run_validator() is True           # same file, same answer
    assert json.loads(contract.list_verifications(10))[0]["id"] == 1


def test_verify_default_proof_path():
    world, mod, contract = fresh()
    register(contract)
    world.mock(".well-known/genlayer-proof.txt", 200, PROOF_BODY)
    assert contract.verify(DOMAIN, "") == 1
    assert json.loads(contract.get_verification(1))["proof_path"] == "/.well-known/genlayer-proof.txt"
    assert json.loads(contract.get_verification(1))["verdict"] == "VERIFIED"


def test_verify_called_with_one_argument():
    """The default proof_path in the signature: verify(domain) alone fetches
    /.well-known/genlayer-proof.txt."""
    world, mod, contract = fresh()
    register(contract)
    world.mock(".well-known/genlayer-proof.txt", 200, PROOF_BODY)
    assert contract.verify(DOMAIN) == 1
    assert json.loads(contract.get_verification(1))["proof_path"] == "/.well-known/genlayer-proof.txt"


def test_verify_mismatch_and_not_found():
    world, mod, contract = fresh()
    register(contract)
    # the file exists but holds neither the wallet nor the token
    world.mock("isnoop4.github.io", 200, "<html><body>DomainProof</body></html>")
    assert contract.verify(DOMAIN, "/genlayer-domainproof/index.html") == 1
    assert json.loads(contract.get_verification(1))["verdict"] == "MISMATCH"
    assert contract.recompute_verdict(1) == "MISMATCH"
    # the file holds the wallet but not the token: still MISMATCH
    world.mock("isnoop4.github.io", 200, "wallet: " + WALLET + "\n")
    assert contract.verify(DOMAIN, "/genlayer-domainproof/index.html") == 2
    assert json.loads(contract.get_verification(2))["verdict"] == "MISMATCH"
    # a path that does not exist: 404 -> NOT_FOUND
    world.mock("isnoop4.github.io", 404, "404: Not Found")
    assert contract.verify(DOMAIN, "/genlayer-domainproof/does-not-exist.txt") == 3
    record = json.loads(contract.get_verification(3))
    assert record["verdict"] == "NOT_FOUND" and record["status"] == 404
    assert record["body_hash"] == hashlib.sha256(b"404: Not Found").hexdigest()
    assert contract.recompute_verdict(3) == "NOT_FOUND"
    # a failed fetch (network down) is also NOT_FOUND, with status 0
    world.fail("isnoop4.github.io")
    assert contract.verify(DOMAIN, PROOF_PATH) == 4
    record = json.loads(contract.get_verification(4))
    assert record["verdict"] == "NOT_FOUND" and record["status"] == 0
    assert record["body_hash"] == "" and record["contains_address"] is False
    # newest first
    assert [r["id"] for r in json.loads(contract.list_verifications(10))] == [4, 3, 2, 1]
    assert [r["id"] for r in json.loads(contract.list_verifications(2))] == [4, 3]
    assert json.loads(contract.list_verifications(0)) == []


def test_verify_case_insensitive_match():
    world, mod, contract = fresh()
    register(contract)
    # the file serves the wallet in all-caps and the token in mixed case
    world.mock("isnoop4.github.io", 200, TOKEN.upper() + "\n" + WALLET.upper() + "\n")
    assert contract.verify(DOMAIN, PROOF_PATH) == 1
    assert json.loads(contract.get_verification(1))["verdict"] == "VERIFIED"


def test_verify_unregistered_domain_and_bad_path():
    world, mod, contract = fresh()
    world.mock("isnoop4.github.io", 200, PROOF_BODY)
    raises(lambda: contract.verify(DOMAIN, PROOF_PATH), "not registered")
    register(contract)
    raises(lambda: contract.verify(DOMAIN, "../etc/passwd"), "start with '/'")
    raises(lambda: contract.verify(DOMAIN, "/a/../../b"), "'..'")
    raises(lambda: contract.verify(DOMAIN, "/a?x=1"), "'\\', '?' or '#'")
    assert contract.get_verification_count() == 0


def test_stored_verdict_is_recomputed_from_the_observation():
    """The stored verdict is a function of the accepted observation and
    nothing else: same observation, same verdict, and a proposal that
    claims any other observation never reaches storage."""
    world, mod, contract = fresh()
    register(contract)
    mod.now_ts = lambda: 1000
    world.mock("isnoop4.github.io", 200, PROOF_BODY)
    assert contract.verify(DOMAIN, PROOF_PATH) == 1
    record = json.loads(contract.get_verification(1))
    assert record["verdict"] == "VERIFIED"
    assert mod.compute_verdict(record["status"], record["contains_address"],
                               record["contains_token"]) == record["verdict"]
    assert contract.recompute_verdict(1) == record["verdict"]

    # a second, independent contract fed the same file stores the same record
    world2, mod2, contract2 = fresh()
    register(contract2)
    mod2.now_ts = lambda: 1000
    world2.mock("isnoop4.github.io", 200, PROOF_BODY)
    contract2.verify(DOMAIN, PROOF_PATH)
    assert contract2.get_verification(1) == contract.get_verification(1)

    # whatever a leader result claims, only the verdict recomputed from it
    # can be stored — and no validator accepts an observation that is not
    # its own fetch. (In the stub, run_nondet_unsafe returns the leader's
    # result without running consensus, so a well-formed observation that
    # differs from the real file still reaches storage here; on-chain the
    # validators reject it first and the transaction fails. What the stub
    # does prove is the second layer: the stored verdict is always the
    # recompute of the stored observation, never the leader's word.)
    exact = world.captured[-1][0]
    assert exact == mod.build_proposal(mod.fetch_proof(
        "https://isnoop4.github.io" + PROOF_PATH, WALLET.lower(), TOKEN))
    well_formed = [
        (dict(exact, status=404), "NOT_FOUND"),
        (dict(exact, status=0, body_hash="", contains_address=False, contains_token=False), "NOT_FOUND"),
        (dict(exact, body_hash="00" * 32), "VERIFIED"),   # hash differs, flags still say match
        (dict(exact, contains_address=False), "MISMATCH"),
        (dict(exact, contains_token=False), "MISMATCH"),
    ]
    for bad, expected_verdict in well_formed:
        world.forced = bad
        new_id = contract.verify(DOMAIN, PROOF_PATH)
        stored = json.loads(contract.get_verification(new_id))
        assert stored["verdict"] == expected_verdict
        assert stored["verdict"] == mod.compute_verdict(
            stored["status"], stored["contains_address"], stored["contains_token"])
        assert contract.recompute_verdict(new_id) == expected_verdict
        assert world.run_validator() is False      # no validator accepts it
    world.forced = None
    count_after_well_formed = contract.get_verification_count()
    malformed = [
        dict(exact, extra="trust me"),
        {k: v for k, v in exact.items() if k != "body_hash"},
        dict(exact, status="200"),
        "junk",
    ]
    for bad in malformed:
        world.forced = bad
        raises(lambda: contract.verify(DOMAIN, PROOF_PATH), "malformed proposal")
        assert world.run_validator() is False      # and no validator accepts it
        assert contract.get_verification_count() == count_after_well_formed
        assert json.loads(contract.get_verification(1)) == record
    world.forced = None

    # the record stays checkable after the binding is re-registered
    register(contract, token="other-token-2")
    assert json.loads(contract.get_verification(1)) == record
    assert contract.recompute_verdict(1) == "VERIFIED"


def test_validator_rejects_a_changed_file():
    world, mod, contract = fresh()
    register(contract)
    world.mock("isnoop4.github.io", 200, PROOF_BODY)
    contract.verify(DOMAIN, PROOF_PATH)
    # the file changed between the leader's fetch and the validator's: the
    # validator's own fetch gives a different hash, so it does not vouch
    world.mock("isnoop4.github.io", 200, PROOF_BODY + "extra line\n")
    assert world.run_validator() is False
    # a validator that cannot reach the file at all does not vouch either
    world.fail("isnoop4.github.io")
    assert world.run_validator() is False


def test_owner_controls():
    world, mod, contract = fresh()
    register(contract)
    world.sender = STRANGER
    raises(lambda: contract.transfer_ownership(STRANGER), "Only owner")
    world.sender = OWNER
    contract.transfer_ownership(STRANGER)
    assert contract.get_owner() == "0x" + "02" * 20
    raises(lambda: contract.transfer_ownership(OWNER), "Only owner")
    world.sender = STRANGER
    contract.transfer_ownership(OWNER)


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS", name)
        except Exception as err:
            failed += 1
            print("FAIL", name, "-", type(err).__name__, err)
    print("%d passed, %d failed" % (len(tests) - failed, failed))
    sys.exit(1 if failed else 0)
