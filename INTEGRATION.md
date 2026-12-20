# Integration inventory

Everything under `dex-protector/` and `so-protector/` is a copy of the two
upstream repositories. These are the only files changed or added on top:

## New shared/orchestration files

- `orchestrator/parallax_chain.py` — chain build, embed, verify, CLI.
- `orchestrator/parallax_pack.py` — unified DEX + SO packer CLI.
- `orchestrator/gen_stub_chain_header.py` — generates the freestanding stub verifier.
- `orchestrator/rechain_aegis.py` — fresh Aegis root + policy re-sign.
- `orchestrator/ed25519.py` — pure-stdlib RFC 8032 for local re-signing.
- `orchestrator/tests/test_chain.py` — chain + APK verify tests.
- `bridge/parallax_chain.h` — canonical binary format.
- `bridge/chain_crypto.c` — portable SHA-256 / HMAC / HKDF.

## DEX protector edits

- `dex-protector/build.gradle` — `chainBuildKey` from env.
- `dex-protector/shell/build.gradle` — pass `-DPARALLAX_CHAIN_BUILD_KEY`.
- `dex-protector/shell/src/main/cpp/CMakeLists.txt` — add chain source + define.
- `dex-protector/shell/src/main/cpp/parallax.h` — `ShellConfig.chain_token`.
- `dex-protector/shell/src/main/cpp/parallax.cpp` — parse token, call verifier.
- `dex-protector/shell/src/main/cpp/chain/parallax_chain_verify.{h,cpp}` — new.
- `dex-protector/parallax/.../config/ShellConfig.java` — field/getter/setter/JSON.
- `dex-protector/parallax/.../builder/AndroidPackage.java` — seal block in `writeConfig`.
- `dex-protector/parallax/.../util/ChainUtils.java` — new, Java side of the format.
- `dex-protector/parallax/.../util/HexUtils.java` — hex decoder helper.

## Native `.so` protector edits

- `so-protector/upx-devel/src/options.h` — `chain_block` option fields.
- `so-protector/upx-devel/src/main.cpp` — `--parallax-chain-block` (922).
- `so-protector/upx-devel/src/p_lx_elf.cpp` — overlay emit + block validation.
- `so-protector/upx-devel/src/stub/src/amd64-linux.elf-so_main.c` — stub verify + guards.
- `so-protector/upx-devel/src/parallax_chain_key.h` — generated per-build key.
- `so-protector/upx-devel/src/parallax_chain_token.h` — generated verifier.
- `so-protector/scripts/parallax_chain_keygen.py` — new.
- `so-protector/scripts/parallax_ultra.py` — `--chain-block`, manifest fields, verify check.
- `so-protector/scripts/aegis_resign.py` — new anchors.
- `so-protector/scripts/parallax_aegis.py` — new root public key.
- `so-protector/security/aegis-policy.json` / `.sig` / `aegis-verify.pub` — re-signed.

## Root files

- `README.md`, `ARCHITECTURE.md`, `CHAIN-SPEC.md`, `BUILD.md`, `LICENSE`, `.gitignore`,
  `.github/workflows/parallaxpacker.yml`.
