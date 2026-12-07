# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""
ReleaseGuard — Cross-Registry Software Release & OSV Advisory Proof on GenLayer.

Verifies PyPI and npm package releases by fetching independent registry and
deps.dev metadata across two independent hosts under GenLayer's strict equality
consensus, then performs pure-Python deterministic semver ordering, digest
integrity checks, yank/deprecation enforcement, SLSA provenance detection, and
challengeable re-adjudication.
"""

from dataclasses import dataclass
import json
from genlayer import *


@allow_storage
@dataclass
class ReleasePolicy:
    policy_id: str
    ecosystem: str
    package_name: str
    min_version: str
    max_advisories: u256
    require_not_yanked: bool
    require_corroboration: bool
    active: bool
    owner: str


@allow_storage
@dataclass
class VerificationRecord:
    record_id: str
    policy_id: str
    ecosystem: str
    package_name: str
    version: str
    expected_digest: str
    verdict: str
    trust_score: u256
    advisory_count: u256
    slsa_verified: bool
    yanked_or_deprecated: bool
    corroborated: bool
    digest_matched: bool
    submitter: str
    challenge_status: str
    challenge_reason: str


def _encode_path_segment(value: str) -> str:
    """Percent-encode scoped package characters cleanly without external URL libs."""
    out = []
    for ch in value:
        if ch == "@":
            out.append("%40")
        elif ch == "/":
            out.append("%2F")
        else:
            out.append(ch)
    return "".join(out)


def _normalize_ecosystem(ecosystem: str) -> str:
    eco = ecosystem.strip().lower()
    if eco not in ("pypi", "npm"):
        raise gl.vm.UserError("Unsupported ecosystem; must be 'pypi' or 'npm'")
    return eco


def _validate_nonempty(value: str, label: str, max_len: int = 128) -> str:
    cleaned = value.strip()
    if len(cleaned) == 0 or len(cleaned) > max_len:
        raise gl.vm.UserError(f"Invalid {label}: must be 1..{max_len} characters")
    if " " in cleaned or "\n" in cleaned or "\r" in cleaned or "\t" in cleaned:
        raise gl.vm.UserError(f"Invalid {label}: whitespace is not allowed")
    return cleaned


def _validate_digest(digest: str) -> str:
    cleaned = digest.strip()
    if cleaned == "":
        return ""
    low = cleaned.lower()
    if low.startswith("sha512-") and len(cleaned) >= 16:
        return cleaned
    if len(low) in (40, 64) and all(c in "0123456789abcdef" for c in low):
        return low
    raise gl.vm.UserError(
        "Invalid digest: expected empty, 64-hex sha256, 40-hex shasum, or sha512-... SRI"
    )


def _parse_semver_triple(version: str) -> tuple[int, int, int]:
    """Deterministically parse major.minor.patch as non-negative integer triple."""
    v = version.strip()
    if v.startswith("v") or v.startswith("V"):
        v = v[1:]
    if len(v) == 0:
        raise gl.vm.UserError("Empty version string")
    core = v.split("+", 1)[0].split("-", 1)[0]
    parts = core.split(".")
    if len(parts) < 1 or len(parts) > 4:
        raise gl.vm.UserError(f"Malformed version string: {version}")
    nums: list[int] = []
    for p in parts[:3]:
        if len(p) == 0 or not p.isdigit():
            raise gl.vm.UserError(f"Non-numeric semver component in: {version}")
        nums.append(int(p))
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _compare_semver(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if equal, 1 if a > b using integer-only tuple ordering."""
    ta = _parse_semver_triple(a)
    tb = _parse_semver_triple(b)
    if ta < tb:
        return -1
    if ta > tb:
        return 1
    return 0


def _build_urls(ecosystem: str, package_name: str, version: str) -> tuple[str, str]:
    encoded_pkg = _encode_path_segment(package_name)
    encoded_ver = _encode_path_segment(version)
    if ecosystem == "pypi":
        primary_url = f"https://pypi.org/pypi/{package_name}/{version}/json"
        corroborator_url = (
            f"https://api.deps.dev/v3/systems/pypi/packages/{encoded_pkg}/versions/{encoded_ver}"
        )
    else:
        primary_url = f"https://registry.npmjs.org/{package_name}/{version}"
        corroborator_url = (
            f"https://api.deps.dev/v3/systems/npm/packages/{encoded_pkg}/versions/{encoded_ver}"
        )
    return (primary_url, corroborator_url)


class ReleaseGuard(gl.Contract):
    policies: TreeMap[str, ReleasePolicy]
    records: TreeMap[str, VerificationRecord]
    policy_ids: DynArray[str]
    record_ids: DynArray[str]
    challenger_points: TreeMap[str, u256]
    total_verifications: u256
    total_overturns: u256

    def __init__(self) -> None:
        pass

    def _fetch_registry_snapshot(
        self, ecosystem: str, package_name: str, version: str
    ) -> dict:
        """Fetch primary registry + deps.dev snapshots strictly inside equivalence principle."""
        primary_url, corroborator_url = _build_urls(ecosystem, package_name, version)

        def fetch_snapshot() -> str:
            p_resp = gl.nondet.web.get(primary_url)
            c_resp = gl.nondet.web.get(corroborator_url)

            snapshot = {
                "primary_status": int(p_resp.status),
                "corroborator_status": int(c_resp.status),
                "digests": [],
                "yanked_or_deprecated": False,
                "advisory_count": 0,
                "slsa_verified": False,
            }

            if int(p_resp.status) == 200 and p_resp.body is not None:
                p_data = json.loads(p_resp.body.decode("utf-8"))
                digests: list[str] = []
                yanked = False

                if ecosystem == "pypi":
                    info = p_data.get("info", {})
                    if bool(info.get("yanked", False)):
                        yanked = True
                    for item in p_data.get("urls", []):
                        if bool(item.get("yanked", False)):
                            yanked = True
                        item_digests = item.get("digests", {})
                        sha = str(item_digests.get("sha256", "")).strip().lower()
                        if sha != "":
                            digests.append(sha)
                else:
                    if str(p_data.get("deprecated", "")).strip() != "":
                        yanked = True
                    dist = p_data.get("dist", {})
                    shasum = str(dist.get("shasum", "")).strip().lower()
                    integrity = str(dist.get("integrity", "")).strip()
                    if shasum != "":
                        digests.append(shasum)
                    if integrity != "":
                        digests.append(integrity)

                digests.sort()
                snapshot["digests"] = digests
                snapshot["yanked_or_deprecated"] = yanked

            if int(c_resp.status) == 200 and c_resp.body is not None:
                c_data = json.loads(c_resp.body.decode("utf-8"))
                if bool(c_data.get("isDeprecated", False)):
                    snapshot["yanked_or_deprecated"] = True
                advisories = c_data.get("advisoryKeys", [])
                snapshot["advisory_count"] = len(advisories)
                slsa_list = c_data.get("slsaProvenances", [])
                att_list = c_data.get("attestations", [])
                slsa_ok = any(bool(s.get("verified", False)) for s in slsa_list) or any(
                    bool(a.get("verified", False)) for a in att_list
                )
                snapshot["slsa_verified"] = slsa_ok

            return json.dumps(snapshot, sort_keys=True)

        return json.loads(gl.eq_principle.strict_eq(fetch_snapshot))

    def _adjudicate(
        self, policy: ReleasePolicy, version: str, expected_digest: str, snap: dict
    ) -> dict:
        """Pure-Python deterministic adjudication over corroborated web metadata."""
        primary_ok = int(snap["primary_status"]) == 200
        corroborated = int(snap["corroborator_status"]) == 200
        digests = [str(d) for d in snap.get("digests", [])]
        yanked = bool(snap.get("yanked_or_deprecated", False))
        advisories = int(snap.get("advisory_count", 0))
        slsa_verified = bool(snap.get("slsa_verified", False))

        digest_matched = True
        if expected_digest != "":
            digest_matched = expected_digest in digests

        verdict = "VERIFIED_CORROBORATED"
        if not primary_ok:
            verdict = "UPSTREAM_NOT_FOUND"
        elif policy.require_corroboration and not corroborated:
            verdict = "CORROBORATION_MISSING"
        elif expected_digest != "" and not digest_matched:
            verdict = "DIGEST_MISMATCH"
        elif policy.require_not_yanked and yanked:
            verdict = "YANKED_OR_DEPRECATED"
        elif _compare_semver(version, policy.min_version) < 0:
            verdict = "BELOW_MIN_VERSION"
        elif advisories > int(policy.max_advisories):
            verdict = "ADVISORY_LIMIT_EXCEEDED"
        elif slsa_verified and corroborated:
            verdict = "VERIFIED_SLSA"
        elif not corroborated:
            verdict = "VERIFIED_PRIMARY_ONLY"

        score = 0
        if verdict in ("VERIFIED_SLSA", "VERIFIED_CORROBORATED", "VERIFIED_PRIMARY_ONLY"):
            score = 50
            if corroborated:
                score += 25
            if advisories == 0:
                score += 15
            if slsa_verified:
                score += 10

        return {
            "verdict": verdict,
            "trust_score": score,
            "advisory_count": advisories,
            "slsa_verified": slsa_verified,
            "yanked_or_deprecated": yanked,
            "corroborated": corroborated,
            "digest_matched": digest_matched,
        }

    @gl.public.write
    def register_policy(
        self,
        policy_id: str,
        ecosystem: str,
        package_name: str,
        min_version: str,
        max_advisories: int,
        require_not_yanked: bool,
        require_corroboration: bool,
    ) -> None:
        pid = _validate_nonempty(policy_id, "policy_id", 64)
        if pid in self.policies:
            raise gl.vm.UserError(f"Policy '{pid}' already exists")
        eco = _normalize_ecosystem(ecosystem)
        pkg = _validate_nonempty(package_name, "package_name", 128)
        _parse_semver_triple(min_version)
        if int(max_advisories) < 0:
            raise gl.vm.UserError("max_advisories must be non-negative")

        sender_hex = gl.message.sender_address.as_hex
        self.policies[pid] = ReleasePolicy(
            policy_id=pid,
            ecosystem=eco,
            package_name=pkg,
            min_version=min_version.strip(),
            max_advisories=u256(int(max_advisories)),
            require_not_yanked=bool(require_not_yanked),
            require_corroboration=bool(require_corroboration),
            active=True,
            owner=sender_hex,
        )
        self.policy_ids.append(pid)

    @gl.public.write
    def update_policy_thresholds(
        self,
        policy_id: str,
        min_version: str,
        max_advisories: int,
        require_not_yanked: bool,
        require_corroboration: bool,
    ) -> None:
        pid = policy_id.strip()
        if pid not in self.policies:
            raise gl.vm.UserError(f"Unknown policy '{pid}'")
        policy = self.policies[pid]
        if gl.message.sender_address.as_hex != policy.owner:
            raise gl.vm.UserError("Only policy owner can update thresholds")
        _parse_semver_triple(min_version)
        if int(max_advisories) < 0:
            raise gl.vm.UserError("max_advisories must be non-negative")

        self.policies[pid] = ReleasePolicy(
            policy_id=policy.policy_id,
            ecosystem=policy.ecosystem,
            package_name=policy.package_name,
            min_version=min_version.strip(),
            max_advisories=u256(int(max_advisories)),
            require_not_yanked=bool(require_not_yanked),
            require_corroboration=bool(require_corroboration),
            active=policy.active,
            owner=policy.owner,
        )

    @gl.public.write
    def deactivate_policy(self, policy_id: str) -> None:
        pid = policy_id.strip()
        if pid not in self.policies:
            raise gl.vm.UserError(f"Unknown policy '{pid}'")
        policy = self.policies[pid]
        if gl.message.sender_address.as_hex != policy.owner:
            raise gl.vm.UserError("Only policy owner can deactivate policy")
        if not policy.active:
            raise gl.vm.UserError("Policy already inactive")

        self.policies[pid] = ReleasePolicy(
            policy_id=policy.policy_id,
            ecosystem=policy.ecosystem,
            package_name=policy.package_name,
            min_version=policy.min_version,
            max_advisories=policy.max_advisories,
            require_not_yanked=policy.require_not_yanked,
            require_corroboration=policy.require_corroboration,
            active=False,
            owner=policy.owner,
        )

    @gl.public.write
    def verify_release(
        self, policy_id: str, version: str, expected_digest: str
    ) -> dict:
        pid = policy_id.strip()
        if pid not in self.policies:
            raise gl.vm.UserError(f"Unknown policy '{pid}'")
        policy = self.policies[pid]
        if not policy.active:
            raise gl.vm.UserError(f"Policy '{pid}' is inactive")

        ver = _validate_nonempty(version, "version", 64)
        _parse_semver_triple(ver)
        norm_digest = _validate_digest(expected_digest)

        rid = f"{pid}:{ver}:{int(self.total_verifications) + 1}"
        snap = self._fetch_registry_snapshot(policy.ecosystem, policy.package_name, ver)
        adj = self._adjudicate(policy, ver, norm_digest, snap)

        sender_hex = gl.message.sender_address.as_hex
        self.records[rid] = VerificationRecord(
            record_id=rid,
            policy_id=pid,
            ecosystem=policy.ecosystem,
            package_name=policy.package_name,
            version=ver,
            expected_digest=norm_digest,
            verdict=str(adj["verdict"]),
            trust_score=u256(int(adj["trust_score"])),
            advisory_count=u256(int(adj["advisory_count"])),
            slsa_verified=bool(adj["slsa_verified"]),
            yanked_or_deprecated=bool(adj["yanked_or_deprecated"]),
            corroborated=bool(adj["corroborated"]),
            digest_matched=bool(adj["digest_matched"]),
            submitter=sender_hex,
            challenge_status="NONE",
            challenge_reason="",
        )
        self.record_ids.append(rid)
        self.total_verifications = u256(int(self.total_verifications) + 1)

        return {
            "record_id": rid,
            "verdict": str(adj["verdict"]),
            "trust_score": int(adj["trust_score"]),
            "slsa_verified": bool(adj["slsa_verified"]),
            "advisory_count": int(adj["advisory_count"]),
        }

    @gl.public.write
    def challenge_record(self, record_id: str, reason: str) -> dict:
        rid = record_id.strip()
        if rid not in self.records:
            raise gl.vm.UserError(f"Unknown record '{rid}'")
        clean_reason = reason.strip()
        if len(clean_reason) < 4 or len(clean_reason) > 256:
            raise gl.vm.UserError("Challenge reason must be 4..256 characters")

        rec = self.records[rid]
        if rec.challenge_status == "OVERTURNED":
            raise gl.vm.UserError("Record already overturned")
        policy = self.policies[rec.policy_id]

        snap = self._fetch_registry_snapshot(
            rec.ecosystem, rec.package_name, rec.version
        )
        adj = self._adjudicate(policy, rec.version, rec.expected_digest, snap)
        new_verdict = str(adj["verdict"])
        new_score = int(adj["trust_score"])

        overturned = (new_verdict != rec.verdict) or (new_score != int(rec.trust_score))
        status = "OVERTURNED" if overturned else "UPHELD"

        self.records[rid] = VerificationRecord(
            record_id=rec.record_id,
            policy_id=rec.policy_id,
            ecosystem=rec.ecosystem,
            package_name=rec.package_name,
            version=rec.version,
            expected_digest=rec.expected_digest,
            verdict=new_verdict,
            trust_score=u256(new_score),
            advisory_count=u256(int(adj["advisory_count"])),
            slsa_verified=bool(adj["slsa_verified"]),
            yanked_or_deprecated=bool(adj["yanked_or_deprecated"]),
            corroborated=bool(adj["corroborated"]),
            digest_matched=bool(adj["digest_matched"]),
            submitter=rec.submitter,
            challenge_status=status,
            challenge_reason=clean_reason,
        )

        challenger_hex = gl.message.sender_address.as_hex
        if overturned:
            prev = (
                int(self.challenger_points[challenger_hex])
                if challenger_hex in self.challenger_points
                else 0
            )
            self.challenger_points[challenger_hex] = u256(prev + 10)
            self.total_overturns = u256(int(self.total_overturns) + 1)

        return {
            "record_id": rid,
            "challenge_status": status,
            "verdict": new_verdict,
            "trust_score": new_score,
        }

    @gl.public.view
    def get_policy(self, policy_id: str) -> dict:
        pid = policy_id.strip()
        if pid not in self.policies:
            raise gl.vm.UserError(f"Unknown policy '{pid}'")
        p = self.policies[pid]
        return {
            "policy_id": p.policy_id,
            "ecosystem": p.ecosystem,
            "package_name": p.package_name,
            "min_version": p.min_version,
            "max_advisories": int(p.max_advisories),
            "require_not_yanked": p.require_not_yanked,
            "require_corroboration": p.require_corroboration,
            "active": p.active,
            "owner": p.owner,
        }

    @gl.public.view
    def list_policies(self) -> list[str]:
        return list(self.policy_ids)

    @gl.public.view
    def get_record(self, record_id: str) -> dict:
        rid = record_id.strip()
        if rid not in self.records:
            raise gl.vm.UserError(f"Unknown record '{rid}'")
        r = self.records[rid]
        return {
            "record_id": r.record_id,
            "policy_id": r.policy_id,
            "ecosystem": r.ecosystem,
            "package_name": r.package_name,
            "version": r.version,
            "expected_digest": r.expected_digest,
            "verdict": r.verdict,
            "trust_score": int(r.trust_score),
            "advisory_count": int(r.advisory_count),
            "slsa_verified": r.slsa_verified,
            "yanked_or_deprecated": r.yanked_or_deprecated,
            "corroborated": r.corroborated,
            "digest_matched": r.digest_matched,
            "submitter": r.submitter,
            "challenge_status": r.challenge_status,
            "challenge_reason": r.challenge_reason,
        }

    @gl.public.view
    def list_records(self) -> list[str]:
        return list(self.record_ids)

    @gl.public.view
    def get_records_for_policy(self, policy_id: str) -> list[str]:
        pid = policy_id.strip()
        return [rid for rid in self.record_ids if self.records[rid].policy_id == pid]

    @gl.public.view
    def get_challenger_points(self, challenger: str) -> int:
        addr = Address(challenger).as_hex
        if addr not in self.challenger_points:
            return 0
        return int(self.challenger_points[addr])

    @gl.public.view
    def get_summary_stats(self) -> dict:
        passing = 0
        for rid in self.record_ids:
            if self.records[rid].verdict in (
                "VERIFIED_SLSA",
                "VERIFIED_CORROBORATED",
                "VERIFIED_PRIMARY_ONLY",
            ):
                passing += 1
        return {
            "policies_count": len(self.policy_ids),
            "total_verifications": int(self.total_verifications),
            "passing_verifications": passing,
            "total_overturns": int(self.total_overturns),
        }

    @gl.public.view
    def check_semver_order(self, version_a: str, version_b: str) -> int:
        return _compare_semver(version_a, version_b)

    @gl.public.view
    def preview_urls(
        self, ecosystem: str, package_name: str, version: str
    ) -> dict:
        eco = _normalize_ecosystem(ecosystem)
        pkg = _validate_nonempty(package_name, "package_name", 128)
        ver = _validate_nonempty(version, "version", 64)
        primary_url, corroborator_url = _build_urls(eco, pkg, ver)
        return {
            "primary_url": primary_url,
            "corroborator_url": corroborator_url,
        }
