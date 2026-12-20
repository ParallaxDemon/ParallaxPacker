# ParallaxPacker architecture

## Pipeline

```
input.apk
   |
   |  source .so digests  ->  so_digest
   v
+--------------------------------------------------------------+
| Stage A — dex-protector (ParallaxDPT)                         |
|  java -jar parallax.jar -f app.apk -o dex.apk --no-sign        |
|  env: PARALLAX_CHAIN_BUILD_KEY / BUILD_ID / SO_DIGEST          |
|  -> hollow/VMP DEX, assets/i11111i111.zip, Parallax.love      |
|  -> PAR1 config carries the 152-byte PXCB block (base64)      |
+--------------------------------------------------------------+
   |
   |  dex_digest = SHA256(SHA256(codeItem) || SHA256(dexZip))
   v
+--------------------------------------------------------------+
| Stage B — so-protector (ParallaxLibPacker)                    |
|  parallax_ultra.py protect lib.so out.so --chain-block <hex> |
|  native packer writes the same PXCB block into the ARM64      |
|  overlay (p_blocksize bit 0x40000000).                        |
|  orchestrator appends a file trailer for the DEX-side check.  |
+--------------------------------------------------------------+
   |
   |  assets/parallax_chain_so_manifest.json
   v
repack -> zipalign -> apksigner -> protected.apk
```

## Runtime, two directions of verification

### Native `.so` → DEX side

The ARM64 stub reads the chain block from its overlay copy before any
decompression or `DT_INIT`:

- `PXCB` magic, version 1, length 152;
- HMAC-SHA256 over bytes `[0:120]` with `chain_key`;
- `exit_group(137)` on failure, before original constructors run.

Because the block also carries `dex_digest`, the stub cannot be tricked into
accepting a library whose sibling DEX chain was replaced: replacing the block
requires the per-build key, which is compiled into the stub and the DEX shell.

### DEX side → native `.so`

`JNI_OnLoad` in `parallax.cpp` calls `parallax_verify_chain(env)` right after
`read_shell_config()` decrypts `PAR1`:

- decode and MAC-check the block from `parallax_chain_block`;
- recompute `dex_digest` from the two protected DEX assets and compare;
- read `assets/parallax_chain_so_manifest.json`, hash every `lib/**/*.so` entry,
  compare with its recorded packed digest, then find its trailer block and
  require identical `dex_digest` and `so_digest`;
- `parallax_crash()` on any mismatch.

This covers patching, removal and substitution of either layer.

## Trust boundaries

| Boundary | Held by | Failure mode |
| --- | --- | --- |
| `chain_key` (32 bytes, per build) | build orchestrator/CI, compiled into both runtimes | attacker cannot re-sign a patched block |
| `build_id` | clear in block, binds both layers | a block from another build fails MAC |
| `PAR1` config MAC | DPT package key + build key | config tamper already fatal |
| Aegis root key | CI secret `PARALLAX_AEGIS_ROOT_KEY_B64` | patched protector emits `quarantine`, `verify` refuses |
| Ed25519 provenance | CI signing key | artifact identity is the signed attestation, not the tag |

## Deliberate limits

- The chain is tamper resistance, not unbreakable DRM. A rooted runtime with a
  full memory dump can still read decrypted code.
- The 16-bit PVM6 transport tag remains a keyed anti-patch tag, not a
  128-bit AEAD. Distribution AEAD is unchanged in `so-protector`.
- Per-build keys are in the executables. They raise static-analysis cost; they
  are not hardware secrets.
- Heuristic environment checks in DPT stay warn-only unless `--strict-checks`;
  chain failures are always fatal and are not affected by `risk_check_flags`.
- Only ARM64 `.so` are stamped by default. Use `--all-abi` to stamp every ABI
  present in the APK (the ARM64 stub still only protects ARM64 libraries).
