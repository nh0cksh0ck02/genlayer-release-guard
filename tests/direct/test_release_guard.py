"""Direct mode unit tests for ReleaseGuard Intelligent Contract."""

import json

from tests.direct.conftest import to_hex

SAMPLE_SHA256 = "a" * 64
BAD_SHA256 = "b" * 64
SAMPLE_SHASUM = "c" * 40
SAMPLE_SRI = "sha512-deadbeefdeadbeefdeadbeef"


def _mock_pypi(
    vm,
    pkg: str,
    version: str,
    digests=None,
    info_yanked: bool = False,
    file_yanked: bool = False,
    primary_status: int = 200,
    corroborator_status: int = 200,
    advisories=None,
    is_deprecated: bool = False,
    slsa_verified: bool = False,
):
    digests = digests if digests is not None else [SAMPLE_SHA256]
    advisories = advisories if advisories is not None else []
    pypi_body = json.dumps(
        {
            "info": {"name": pkg, "version": version, "yanked": info_yanked},
            "urls": [
                {"yanked": file_yanked, "digests": {"sha256": d}} for d in digests
            ],
        }
    )
    deps_body = json.dumps(
        {
            "isDeprecated": is_deprecated,
            "advisoryKeys": [{"id": a} for a in advisories],
            "slsaProvenances": [{"verified": slsa_verified}] if slsa_verified else [],
            "attestations": [],
        }
    )
    vm.mock_web(
        rf".*pypi\.org/pypi/{pkg}/{version}/json.*",
        {"status": primary_status, "body": pypi_body},
    )
    vm.mock_web(
        rf".*api\.deps\.dev/v3/systems/pypi/packages/.*/versions/{version}.*",
        {"status": corroborator_status, "body": deps_body},
    )


def _mock_npm(
    vm,
    pkg: str,
    version: str,
    shasum: str = SAMPLE_SHASUM,
    integrity: str = SAMPLE_SRI,
    deprecated: str = "",
    primary_status: int = 200,
    corroborator_status: int = 200,
    advisories=None,
    deps_deprecated: bool = False,
    slsa_verified: bool = False,
):
    advisories = advisories if advisories is not None else []
    npm_body = json.dumps(
        {
            "name": pkg,
            "version": version,
            "deprecated": deprecated,
            "dist": {"shasum": shasum, "integrity": integrity},
        }
    )
    deps_body = json.dumps(
        {
            "isDeprecated": deps_deprecated,
            "advisoryKeys": [{"id": a} for a in advisories],
            "slsaProvenances": [],
            "attestations": [{"verified": slsa_verified}] if slsa_verified else [],
        }
    )
    escaped_pkg = pkg.replace("/", r"\/")
    vm.mock_web(
        rf".*registry\.npmjs\.org/{escaped_pkg}/{version}.*",
        {"status": primary_status, "body": npm_body},
    )
    vm.mock_web(
        rf".*api\.deps\.dev/v3/systems/npm/packages/.*/versions/{version}.*",
        {"status": corroborator_status, "body": deps_body},
    )


def test_register_and_get_policy(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "PyPI", "requests", "2.31.0", 0, True, True)

    p = c.get_policy("py-req")
    assert p["ecosystem"] == "pypi"
    assert p["package_name"] == "requests"
    assert p["min_version"] == "2.31.0"
    assert p["max_advisories"] == 0
    assert p["active"] is True
    assert p["owner"] == to_hex(direct_alice)
    assert c.list_policies() == ["py-req"]


def test_register_policy_validation(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice

    with direct_vm.expect_revert("Unsupported ecosystem"):
        c.register_policy("p1", "cargo", "serde", "1.0.0", 0, True, True)

    with direct_vm.expect_revert("Malformed version"):
        c.register_policy("p2", "pypi", "pkg", "1.2.3.4.5", 0, True, True)

    with direct_vm.expect_revert("Non-numeric semver"):
        c.register_policy("p3", "npm", "pkg", "1.x.0", 0, True, True)

    c.register_policy("p1", "pypi", "requests", "2.31.0", 0, True, True)
    with direct_vm.expect_revert("already exists"):
        c.register_policy("p1", "pypi", "requests", "2.31.0", 0, True, True)


def test_policy_owner_only_mutations(direct_vm, direct_deploy, direct_alice, direct_bob):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "pypi", "requests", "2.31.0", 1, True, True)

    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("Only policy owner"):
        c.update_policy_thresholds("py-req", "2.32.0", 0, True, True)
    with direct_vm.expect_revert("Only policy owner"):
        c.deactivate_policy("py-req")

    direct_vm.sender = direct_alice
    c.update_policy_thresholds("py-req", "2.32.0", 0, False, True)
    assert c.get_policy("py-req")["min_version"] == "2.32.0"
    c.deactivate_policy("py-req")
    assert c.get_policy("py-req")["active"] is False

    with direct_vm.expect_revert("inactive"):
        c.verify_release("py-req", "2.32.3", "")


def test_verify_pypi_corroborated_pass(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "pypi", "requests", "2.31.0", 0, True, True)

    _mock_pypi(direct_vm, "requests", "2.32.3", digests=[SAMPLE_SHA256], advisories=[])
    res = c.verify_release("py-req", "2.32.3", SAMPLE_SHA256)

    assert res["verdict"] == "VERIFIED_CORROBORATED"
    assert res["trust_score"] == 90
    assert res["advisory_count"] == 0
    rec = c.get_record(res["record_id"])
    assert rec["digest_matched"] is True
    assert rec["corroborated"] is True


def test_verify_pypi_digest_mismatch(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "pypi", "requests", "2.31.0", 0, True, True)

    _mock_pypi(direct_vm, "requests", "2.32.3", digests=[SAMPLE_SHA256])
    res = c.verify_release("py-req", "2.32.3", BAD_SHA256)

    assert res["verdict"] == "DIGEST_MISMATCH"
    assert res["trust_score"] == 0
    assert c.get_record(res["record_id"])["digest_matched"] is False


def test_verify_pypi_yanked_and_below_min_and_advisories(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "pypi", "requests", "2.32.0", 0, True, True)

    _mock_pypi(direct_vm, "requests", "2.32.1", file_yanked=True)
    r_yank = c.verify_release("py-req", "2.32.1", "")
    assert r_yank["verdict"] == "YANKED_OR_DEPRECATED"
    assert r_yank["trust_score"] == 0

    direct_vm.clear_mocks()
    _mock_pypi(direct_vm, "requests", "2.31.0")
    r_ver = c.verify_release("py-req", "2.31.0", "")
    assert r_ver["verdict"] == "BELOW_MIN_VERSION"
    assert r_ver["trust_score"] == 0

    direct_vm.clear_mocks()
    _mock_pypi(direct_vm, "requests", "2.32.3", advisories=["GHSA-1"])
    r_adv = c.verify_release("py-req", "2.32.3", "")
    assert r_adv["verdict"] == "ADVISORY_LIMIT_EXCEEDED"
    assert r_adv["advisory_count"] == 1
    assert r_adv["trust_score"] == 0


def test_verify_npm_slsa_and_scoped_urls(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("npm-viem", "npm", "viem", "2.20.0", 0, True, True)

    urls = c.preview_urls("npm", "@scope/pkg", "1.2.3")
    assert urls["primary_url"] == "https://registry.npmjs.org/@scope/pkg/1.2.3"
    assert (
        urls["corroborator_url"]
        == "https://api.deps.dev/v3/systems/npm/packages/%40scope%2Fpkg/versions/1.2.3"
    )

    _mock_npm(direct_vm, "viem", "2.21.0", slsa_verified=True)
    res = c.verify_release("npm-viem", "2.21.0", SAMPLE_SRI)
    assert res["verdict"] == "VERIFIED_SLSA"
    assert res["trust_score"] == 100
    assert res["slsa_verified"] is True


def test_verify_corroboration_optional_vs_required(direct_vm, direct_deploy, direct_alice):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("strict-p", "pypi", "pkg", "1.0.0", 0, True, True)
    c.register_policy("relaxed-p", "pypi", "pkg", "1.0.0", 0, True, False)

    _mock_pypi(direct_vm, "pkg", "1.0.0", corroborator_status=404)
    r1 = c.verify_release("strict-p", "1.0.0", "")
    assert r1["verdict"] == "CORROBORATION_MISSING"
    assert r1["trust_score"] == 0

    r2 = c.verify_release("relaxed-p", "1.0.0", "")
    assert r2["verdict"] == "VERIFIED_PRIMARY_ONLY"
    assert r2["trust_score"] == 65


def test_challenge_record_upheld_and_overturned(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    c = direct_deploy("contracts/release_guard.py")
    direct_vm.sender = direct_alice
    c.register_policy("py-req", "pypi", "requests", "2.31.0", 0, True, True)

    _mock_pypi(direct_vm, "requests", "2.32.3", advisories=[])
    res = c.verify_release("py-req", "2.32.3", SAMPLE_SHA256)
    rid = res["record_id"]

    # Bob challenges while registry still clean -> UPHELD, 0 pts
    direct_vm.sender = direct_bob
    ch1 = c.challenge_record(rid, "Checking whether advisories changed")
    assert ch1["challenge_status"] == "UPHELD"
    assert ch1["verdict"] == "VERIFIED_CORROBORATED"
    assert c.get_challenger_points(to_hex(direct_bob)) == 0

    # Later a new CVE is published on deps.dev -> OVERTURNED, +10 pts
    direct_vm.clear_mocks()
    _mock_pypi(direct_vm, "requests", "2.32.3", advisories=["GHSA-9hjg-9r4m-mvj7"])
    ch2 = c.challenge_record(rid, "New critical advisory published on deps.dev")
    assert ch2["challenge_status"] == "OVERTURNED"
    assert ch2["verdict"] == "ADVISORY_LIMIT_EXCEEDED"
    assert ch2["trust_score"] == 0
    assert c.get_challenger_points(to_hex(direct_bob)) == 10

    with direct_vm.expect_revert("already overturned"):
        c.challenge_record(rid, "Duplicate challenge")

    stats = c.get_summary_stats()
    assert stats["policies_count"] == 1
    assert stats["total_verifications"] == 1
    assert stats["passing_verifications"] == 0
    assert stats["total_overturns"] == 1


def test_semver_comparison_views(direct_vm, direct_deploy):
    c = direct_deploy("contracts/release_guard.py")
    assert c.check_semver_order("v2.32.3", "2.31.0") == 1
    assert c.check_semver_order("2.31.0", "2.31") == 0
    assert c.check_semver_order("2.9.0", "2.10.0") == -1
    assert c.check_semver_order("1.0.0-alpha", "1.0.0") == 0
