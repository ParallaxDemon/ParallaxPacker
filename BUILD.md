# Building ParallaxPacker

Release builds happen in GitHub Actions. The local toolchain in the AntiGem
environment is not the source of truth (Gradle/NDK fail there); CI is.

## Order

1. Checkout at a pinned commit, with submodules:
   `git submodule update --init --recursive` inside `dex-protector/` and
   `so-protector/upx-devel/`.
2. Generate the per-build chain key:
   - `PARALLAX_CHAIN_BUILD_KEY` = 64 hex chars, passed to Gradle/CMake and to
     `parallax_pack.py protect`.
   - `python3 so-protector/scripts/parallax_chain_keygen.py --out so-protector/upx-devel/src/parallax_chain_key.h --force`
     generates the matching stub byte array. CI supplies the seed, never the
     committed development header.
3. Regenerate the stub verifier after any crypto change:
   `python3 orchestrator/gen_stub_chain_header.py`.
4. Build DPT: `./gradlew -p dex-protector assemble` → `dex-protector/executable/parallax.jar`.
5. Build LibPacker via `so-protector/.github/workflows/build-binaries.yml` →
   fresh `parallax_linux`.
6. Verify Aegis anchors: `python3 so-protector/scripts/parallax_aegis.py enforce`.
   This needs the root public key to match the freshly signed policy.
7. Pack: `python3 orchestrator/parallax_pack.py protect app.apk -o out.apk --chain-key $KEY`.
8. Verify: `python3 orchestrator/parallax_pack.py verify out.apk --chain-key $KEY --build-id $BUILD_ID`.
9. Publish artifact, manifest and signed attestation from `so-protector`.

## Aegis root key for this repo

The merged source changed anchored files, so `so-protector/security/aegis-policy.json`
was re-signed under a new root created by `orchestrator/rechain_aegis.py`.

- Public key: `so-protector/security/aegis-verify.pub` (committed).
- Private seed: `parallax-keys/aegis-root.key` (mode 600, **not** committed).
- CI secret: set `PARALLAX_AEGIS_ROOT_KEY_B64` to base64 of those 32 raw bytes.

`so-protector/scripts/aegis_resign.py` keeps working with that secret. Any
future edit to an anchored file requires a re-sign or verification fails closed.

## Signing the final APK

Default keystore follows the standing rule:

```
/storage/emulated/0/MT2/keystore/PARALLAX FATHER.jks
alias / storepass / keypass = PARALLAX FATHER
```

Override with `--keystore`, `--key-alias`, `--store-pass`, `--key-pass`, or use
`--no-sign` and sign outside the tool. `parallax_pack.py` runs `zipalign -f 4`
and `apksigner verify --print-certs` after signing.

## Local tests that run without Android

```sh
python3 -m unittest discover -s orchestrator/tests -v
python3 orchestrator/gen_stub_chain_header.py
python3 -m py_compile orchestrator/*.py so-protector/scripts/*.py
```

`orchestrator/tests/test_chain.py` compiles `bridge/chain_crypto.c` with the
host C compiler and compares SHA-256/HMAC output to Python vectors. Native
stub regeneration, QEMU smoke tests and device startup tests are CI-only.

## Rollback

Both upstream subsystems are preserved verbatim apart from the files listed in
`INTEGRATION.md`. To roll back the chain layer, remove the three edits in
`parallax.cpp`/`ShellConfig.java`/`AndroidPackage.java`, drop the new CMake
source and restore `so-protector/security/aegis-policy.*` from the previous
signed pair. The two subsystems then build independently again.
