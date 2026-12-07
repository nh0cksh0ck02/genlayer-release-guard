# ReleaseGuard — Cross-Registry Software Release & Advisory Proof on GenLayer

An Intelligent Contract (`contracts/release_guard.py`) that verifies PyPI and npm package releases across **two independent hosts** (`pypi.org` / `registry.npmjs.org` + `api.deps.dev`) under GenLayer's strict equality consensus (`gl.eq_principle.strict_eq`), then adjudicates deterministic policy checks in pure Python:

- **Cross-host corroboration:** Fetches both the primary registry release metadata and Google Open Source Insights (`deps.dev` v3) provenance/advisory metadata.
- **Deterministic digest & integrity checks:** Verifies caller-expected artifact digests (`sha256` 64-hex for PyPI, `shasum` 40-hex / `sha512-...` SRI for npm).
- **Integer-only semver ordering & yank gates:** Enforces minimum semantic version (`major.minor.patch`), `yanked` / `deprecated` status, and maximum allowed advisory count (`advisoryKeys`).
- **SLSA provenance bonus & deterministic trust score (`0..100`):** Awards `VERIFIED_SLSA` (`100`) when corroborated with verified `slsaProvenances` / `attestations`, and `VERIFIED_CORROBORATED` (`90`) when corroborated cleanly with zero advisories.
- **Permissionless challenge & re-adjudication:** Anyone can call `challenge_record(record_id, reason)` to re-verify against live upstream registries and earn challenger reputation points when a prior release becomes yanked or receives a new CVE.

## Live GenLayer Studio Deployment

- **Contract (`ReleaseGuard`):** [`0xF1Bb202a4c18b4F487F0c497F39797cB3b5247F6`](https://explorer-studio.genlayer.com/address/0xF1Bb202a4c18b4F487F0c497F39797cB3b5247F6)
- **Deploy Tx (`FINALIZED`):** `0xa71316760027b1cc792ab70e14c72c68c6c1620e238b87008fe819d98768ce92`
- **Live Policy Tx (`register_policy` `npm-viem`):** `0xbe1126b6cc58d945bb341350ca6ddc3c3265dacb4354ca46c658eefb29f28fc6`
- **Live Verification Tx (`verify_release` `viem@2.21.0` -> `VERIFIED_SLSA`, `trust_score = 100`):** `0x9f3ddaa2c052de81dedb13267827d66a50e72d13bfcd3500c633ead873f82492`

## Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

genvm-lint check contracts/release_guard.py
python -m pytest tests/direct/ -v
```
