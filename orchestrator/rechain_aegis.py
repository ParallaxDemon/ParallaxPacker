#!/usr/bin/env python3
# language: Python 3, file: orchestrator/rechain_aegis.py
# Establish a fresh Aegis trust root for ParallaxPacker and re-sign the policy
# after the merged source changes. Uses the pure-stdlib Ed25519 helper so no
# wheel install is required on the build host. The private seed is written only
# to a local, gitignored file and is never printed.
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519  # noqa: E402

SO = ROOT / "so-protector"
POLICY = SO / "security" / "aegis-policy.json"
SIGNATURE = SO / "security" / "aegis-policy.sig"
PUBKEY = SO / "security" / "aegis-verify.pub"
AEGIS_PY = SO / "scripts" / "parallax_aegis.py"
KEYFILE = ROOT / "parallax-keys" / "aegis-root.key"


def load_anchored() -> list[str]:
    spec = importlib.util.spec_from_file_location(
        "aegis_resign", SO / "scripts" / "aegis_resign.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module.ANCHORED


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed-file", type=Path,
                    help="read existing 32-byte root seed instead of generating")
    args = ap.parse_args()

    if args.seed_file:
        seed = args.seed_file.read_bytes()
    else:
        seed = secrets.token_bytes(32)
    if len(seed) != 32:
        raise SystemExit("Aegis root seed must be 32 raw bytes")
    public = ed25519.public_from_seed(seed)

    KEYFILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(seed)

    text = AEGIS_PY.read_text()
    import re
    text, n = re.subn(r'ROOT_PUBLIC_KEY_HEX = "[0-9a-fA-F]{64}"',
                      f'ROOT_PUBLIC_KEY_HEX = "{public.hex()}"', text)
    if n != 1:
        raise SystemExit("could not update ROOT_PUBLIC_KEY_HEX")
    AEGIS_PY.write_text(text)
    PUBKEY.write_bytes(public)

    policy = json.loads(POLICY.read_text("utf-8"))
    anchors = dict(policy["anchors"])
    for name in load_anchored():
        target = SO / name
        if not target.is_file():
            raise SystemExit(f"anchored file missing: {name}")
        anchors[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    for name in list(anchors):
        if not (SO / name).is_file():
            anchors.pop(name, None)
    policy["anchors"] = dict(sorted(anchors.items()))
    policy["profile"] = "parallax-pvm6-arm64-v4+aegis-2"
    policy["schema"] = "parallax-aegis-policy-v1"
    rules = policy.setdefault("rules", {})
    for inert in ("require_release_attestation", "require_session_binding",
                  "decoy_on_tamper", "nonce_replay_cache_ttl_seconds"):
        rules.pop(inert, None)
    rules["require_keyed_integrity_hashes"] = True
    rules.get("required_protection_flags", {}).pop("safe_dlclose_lifecycle", None)
    rules["min_profile_version"] = "5.0"
    rules.setdefault("revoked_key_ids", [])
    rules["required_protection_flags"] = {
        "aegis_signed_self_integrity": True,
        "parallax_watchdog": True,
        "standard_restore_command_exposed": False,
        "pvm6_keyed_transport": True,
        "pvm6_integrity_tag_bits": 16,
        "pvm6_per_build_key": True,
        "pvm6_all_transport_blocks_tagged": True,
        "keyed_integrity_hashes": True,
        "watchdog_state_keyed_mac": True,
        "randomized_watchdog_signal": True,
        "guarded_syscall_stubs": True,
        "guarded_pvm6_verifier": True,
        "authenticated_artifact_encryption": True,
        "aes_256_gcm_available": True,
        "chacha20_poly1305_available": True,
        "hkdf_sha256_key_derivation": True,
        "aead_tag_bits": 128,
        "license_token_module_verified": True,
        "sbom_generated": True,
        "benchmark_harness_present": True,
        "fuzz_target_present": True,
        "elf_section_header_validation": True,
        "nonce_ledger_never_pruned": True,
        "license_replay_protection": True,
        "certificate_config_validation": True,
        "cert_expiry_validation": True,
        "secret_scan_enabled": True,
        "lto_build_verified": True,
        "clang_build_verified": True,
        "independent_key_hierarchy": True,
        "immutable_release_identity": True,
        "deterministic_sbom_gate": True,
        "safe_dlclose_lifecycle": True,
        "license_token_version_floor": 1,
    }

    raw = (json.dumps(policy, sort_keys=True, indent=2) + "\n").encode("utf-8")
    POLICY.write_bytes(raw)
    SIGNATURE.write_bytes(ed25519.sign(seed, raw))
    assert ed25519.verify(public, raw, SIGNATURE.read_bytes())
    print("Aegis policy digest:", hashlib.sha256(raw).hexdigest())
    print("Anchored files:", len(anchors))
    print(f"Root seed written to {KEYFILE} (mode 600) — add as CI secret "
          "PARALLAX_AEGIS_ROOT_KEY_B64 (base64 of the 32 raw bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
