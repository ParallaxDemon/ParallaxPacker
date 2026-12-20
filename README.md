# ParallaxPacker

One source tree that packs **both layers** of an Android package:

- `dex-protector/` — ParallaxDPT lineage: hollows/virtualizes DEX methods,
  seals a `PAR1` config, loads the shell library from anonymous memory.
- `so-protector/` — ParallaxLibPacker lineage: PVM4/PVM6 keyed transport for
  Android ARM64 `.so`, Aegis signed anchors, Ed25519 provenance, runtime
  self-integrity watchdog.
- `orchestrator/` — new unified CLI that runs both stages and binds them with a
  shared **cross-verification chain**.
- `bridge/` — canonical chain format and portable crypto, shared by both runtimes.

If either layer is patched, stripped or swapped, the other layer detects the
broken chain and the process dies. There is no "warn and continue" path for a
chain failure.

## What the chain does

1. Before DEX protection, the orchestrator hashes every native `.so` in the
   input APK. The aggregate becomes `so_digest`.
2. During DEX protection, the DPT build tool computes `dex_digest` over its own
   protected assets (`assets/Parallax.love`, `assets/i11111i111.zip`) and seals
   a 152-byte `PXCB` block into the encrypted `PAR1` config.
3. During native protection, every packed `.so` receives the same block in its
   UPX overlay. The ARM64 stub verifies the block's HMAC before decompression.
4. A file trailer on each packed `.so` plus `assets/parallax_chain_so_manifest.json`
   lets the DPT shell re-verify both the DEX digest and every library inside the
   final APK at `JNI_OnLoad`.
5. Any magic/version/length/HMAC/digest mismatch calls `parallax_crash()` (DEX
   side) or `exit_group(137)` (native side).

See [CHAIN-SPEC.md](CHAIN-SPEC.md) for the exact bytes and [ARCHITECTURE.md](ARCHITECTURE.md)
for the trust boundaries.

## Quick start

```sh
# 1. generate a per-build chain key (keep it secret; both runtimes compile it in)
KEY=$(python3 orchestrator/parallax_pack.py keygen)

# 2. build the two subsystems (normally in GitHub Actions — see BUILD.md)
./gradlew -p dex-protector assemble       # produces dex-protector/executable/parallax.jar
# so-protector/packer build is produced by so-protector/.github/workflows/build-binaries.yml

# 3. pack: DEX + every ARM64 .so + cross chain, then zipalign and sign
python3 orchestrator/parallax_pack.py protect app.apk -o app-protected.apk \
    --chain-key "$KEY"

# 4. offline verification of the chain in the final APK
python3 orchestrator/parallax_pack.py verify app-protected.apk \
    --chain-key "$KEY" --build-id <BUILD_ID printed by protect>
```

`protect` prints `BUILD_ID` and the final SHA-256. Pass the same chain key to
both runtimes at build time (`PARALLAX_CHAIN_BUILD_KEY` for Gradle/CMake, the
generated `upx-devel/src/parallax_chain_key.h` for the stub).

## Local checks

```sh
python3 -m unittest discover -s orchestrator/tests -v
python3 orchestrator/gen_stub_chain_header.py     # regenerate stub verifier
python3 orchestrator/rechain_aegis.py              # only after changing anchored files
```

The C SHA-256/HMAC vector test in `orchestrator/tests/test_chain.py` compares
`bridge/chain_crypto.c` against Python's `hashlib`/`hmac` and runs anywhere with
a C compiler.

## Status

| Piece | State |
| --- | --- |
| Chain format + Python tooling | verified locally (tests pass) |
| DEX shell verification (`chain/parallax_chain_verify.cpp`) | implemented, CI/device build required |
| ARM64 stub overlay verification | implemented, stub regeneration + CI required |
| Native packer option + overlay emit | implemented, CI build required |
| Aegis trust root | re-signed for this repo; root seed must be set as CI secret |

No device matrix has been run from this checkout. Native build and on-device
fail-closed behaviour are verified only by GitHub Actions and device smoke
tests listed in [BUILD.md](BUILD.md).

## Provenance and licensing

`dex-protector/` keeps its upstream MIT notice. `so-protector/` keeps its
"no license granted" wrapper notice and the GPLv2+ UPX fork license. See
[LICENSE](LICENSE) and the notices inside each subsystem.
