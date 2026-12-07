"""Direct-mode tests for DomainProof (gltest, no server, no network).

Run:  python -m pytest tests/test_domainproof.py -v
Needs the `genlayer-test` package. Web calls are mocked by gltest's
VMContext; the contract runs on the real GenLayer Python SDK.

gltest quirk (same as in the Gen402 tests): VMContext.activate() evicts
the SDK modules when the block exits, so deploy AND exercise the contract
inside ONE `with vm.activate():` block per test.
"""
import hashlib
import json
from pathlib import Path

import pytest
from gltest.direct import VMContext, deploy_contract, create_test_addresses

CONTRACT = Path(__file__).resolve().parent.parent / "contracts" / "domainproof.py"
DOMAIN = "isnoop4.github.io"
WALLET = "0xfD7d408f5Cc0A4d507bDc41c48B4A00A8C9Fc399"
TOKEN = "genlayer-proof-domainproof-1"
PROOF_BODY = TOKEN + "\n" + WALLET + "\n"
PROOF_PATH = "/genlayer-domainproof/proof.txt"


@pytest.fixture()
def env():
    vm = VMContext()
    owner, stranger = create_test_addresses(2)
    return vm, owner, stranger


def _deploy(vm, owner):
    vm.sender = owner
    contract = deploy_contract(CONTRACT, vm)
    contract.register(DOMAIN, WALLET, TOKEN)
    return contract


def _serve(vm, path_substring, status=200, body=""):
    """Replace every web mock with one file served at the given path."""
    vm.clear_mocks()
    vm.mock_web(r".*" + path_substring + r".*", {"status": status, "body": body})


def test_register_and_owner(env):
    vm, owner, stranger = env
    with vm.activate():
        contract = _deploy(vm, owner)
        binding = json.loads(contract.get_binding(DOMAIN))
        assert binding["domain"] == DOMAIN
        assert binding["wallet"] == WALLET.lower()
        assert binding["token"] == TOKEN
        assert contract.get_verification_count() == 0
        assert contract.get_owner() != "0x" + "00" * 20
        vm.sender = stranger
        with pytest.raises(Exception):
            contract.transfer_ownership(stranger)
        vm.sender = owner
        contract.transfer_ownership(stranger)


def test_verify_verified_on_real_sdk(env):
    vm, owner, stranger = env
    with vm.activate():
        contract = _deploy(vm, owner)
        _serve(vm, "genlayer-domainproof/proof.txt", 200, PROOF_BODY)
        vm.sender = stranger                        # anyone may verify
        assert contract.verify(DOMAIN, PROOF_PATH) == 1
        record = json.loads(contract.get_verification(1))
        assert record["verdict"] == "VERIFIED"
        assert record["status"] == 200
        assert record["body_hash"] == hashlib.sha256(PROOF_BODY.encode()).hexdigest()
        assert record["contains_address"] is True
        assert record["contains_token"] is True
        assert record["proof_path"] == PROOF_PATH
        assert record["wallet"] == WALLET.lower()
        assert contract.recompute_verdict(1) == "VERIFIED"
        # the captured validator re-fetches with the same mocks and agrees
        assert vm.run_validator() is True


def test_verify_default_proof_path(env):
    vm, owner, _ = env
    with vm.activate():
        contract = _deploy(vm, owner)
        _serve(vm, ".well-known/genlayer-proof.txt", 200, PROOF_BODY)
        assert contract.verify(DOMAIN) == 1        # one argument: the default path
        assert json.loads(contract.get_verification(1))["proof_path"] == "/.well-known/genlayer-proof.txt"
        assert json.loads(contract.get_verification(1))["verdict"] == "VERIFIED"


def test_verify_mismatch_and_not_found(env):
    vm, owner, _ = env
    with vm.activate():
        contract = _deploy(vm, owner)
        _serve(vm, "genlayer-domainproof/index.html", 200, "<html><body>DomainProof</body></html>")
        assert contract.verify(DOMAIN, "/genlayer-domainproof/index.html") == 1
        assert json.loads(contract.get_verification(1))["verdict"] == "MISMATCH"
        assert contract.recompute_verdict(1) == "MISMATCH"
        _serve(vm, "does-not-exist", 404, "404: Not Found")
        assert contract.verify(DOMAIN, "/genlayer-domainproof/does-not-exist.txt") == 2
        record = json.loads(contract.get_verification(2))
        assert record["verdict"] == "NOT_FOUND" and record["status"] == 404
        assert contract.recompute_verdict(2) == "NOT_FOUND"
        assert [r["id"] for r in json.loads(contract.list_verifications(10))] == [2, 1]


def test_validator_rejects_a_changed_file(env):
    vm, owner, _ = env
    with vm.activate():
        contract = _deploy(vm, owner)
        _serve(vm, "genlayer-domainproof/proof.txt", 200, PROOF_BODY)
        contract.verify(DOMAIN, PROOF_PATH)
        # the file changed between the leader's fetch and the validator's
        _serve(vm, "genlayer-domainproof/proof.txt", 200, PROOF_BODY + "extra line\n")
        assert vm.run_validator() is False
        # a validator that cannot reach the file at all does not vouch either
        vm.clear_mocks()
        assert vm.run_validator() is False


def test_validator_accepts_only_the_exact_observation(env):
    vm, owner, _ = env
    with vm.activate():
        contract = _deploy(vm, owner)
        _serve(vm, "genlayer-domainproof/proof.txt", 200, PROOF_BODY)
        contract.verify(DOMAIN, PROOF_PATH)
        exact = {
            "status": 200,
            "body_hash": hashlib.sha256(PROOF_BODY.encode()).hexdigest(),
            "contains_address": True,
            "contains_token": True,
        }
        assert vm.run_validator(leader_result=dict(exact)) is True
        for tampered in (
            dict(exact, status=404),
            dict(exact, status=0),
            dict(exact, body_hash="00" * 32),
            dict(exact, contains_address=False),
            dict(exact, contains_token=False),
            dict(exact, extra="trust me"),
            {k: v for k, v in exact.items() if k != "body_hash"},
        ):
            assert vm.run_validator(leader_result=tampered) is False, tampered


def test_verify_unregistered_domain_and_bad_path(env):
    vm, owner, _ = env
    with vm.activate():
        contract = _deploy(vm, owner)
        with pytest.raises(Exception):
            contract.verify("other.example.com", PROOF_PATH)
        with pytest.raises(Exception):
            contract.verify(DOMAIN, "../etc/passwd")
        with pytest.raises(Exception):
            contract.verify(DOMAIN, "/a?x=1")
        assert contract.get_verification_count() == 0
