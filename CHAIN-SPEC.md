# ParallaxPacker chain format v1

Canonical implementation: `orchestrator/parallax_chain.py`.
C mirrors: `bridge/chain_crypto.c` (DEX shell) and the generated
`so-protector/upx-devel/src/parallax_chain_token.h` (freestanding ARM64 stub).

All integers are little-endian. All digests are SHA-256, MACs are
HMAC-SHA256.

## PXCB block — 152 bytes

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `PXCB` |
| 4 | 1 | version = 1 |
| 5 | 1 | flags (bit0 hollow, bit1 VMP, bit2 strict) |
| 6 | 2 | block length = 152 |
| 8 | 16 | build id (random per build) |
| 24 | 32 | self digest |
| 56 | 32 | dex digest |
| 88 | 32 | so digest (aggregate) |
| 120 | 32 | HMAC-SHA256(key, bytes[0:120]) |

For the DEX config block, `self_digest == dex_digest`. For a packed `.so`,
`self_digest` is SHA-256 of the **source** library bytes. `so_digest` is
SHA-256 of the sorted, de-duplicated set of all source library digests.

## Key derivation

```
salt = b"parallax-packer/chain-salt/v1"
info = b"parallax-packer/chain-key/v1"
prk  = HMAC-SHA256(salt, build_key || build_id)
key  = HMAC-SHA256(prk, info || 0x01)          # 32-byte HKDF output
```

`build_key` is 32 bytes, generated once per build and supplied to both
runtimes. `build_id` travels inside the block.

## Trailer appended to each packed `.so`

```
[ packed ELF bytes ] [ PXCB block: 152 ] [ footer: 16 ]
footer = b"PXTF" | u32 block_offset | u32 152 | u32 0
```

The ELF loader ignores trailing bytes; the UPX stub reads its own copy from
the overlay, not this trailer. The trailer exists so the DEX shell can verify
the same block from the APK zip entry.

## Overlay placement (ARM64 stub)

`p_info.p_blocksize` bit `0x40000000` announces the block. Bytes follow the
optional 32-byte APK certificate pin (bit `0x80000000`):

```
l_info | p_info | [pin: 32] | [PXCB: 152] | b_info | transport ...
```

The stub masks `p_blocksize` with `0x3fffffff` and advances `binfo` by
`32*pin_present + 152*chain_present`.

## DEX digest

```
dex_digest = SHA256( SHA256(assets/Parallax.love) ||
                     SHA256(assets/i11111i111.zip) )
```

The DPT Java tool computes this at `writeConfig` time; the native shell
recomputes it from the same APK assets at startup.

## SO manifest

`assets/parallax_chain_so_manifest.json`:

```json
{"schema":"parallax-chain-so-v1","libs":[
  {"path":"lib/arm64-v8a/libfoo.so",
   "source_sha256":"<64 hex>",
   "packed_sha256":"<64 hex>"}
]}
```

`packed_sha256` is over the final `.so` bytes including its trailer. The DEX
shell checks it and then checks that the trailer block binds the same
`dex_digest` and `so_digest` as its own config block.

## Fail-closed matrix

| Broken thing | Detector | Response |
| --- | --- | --- |
| config block HMAC / magic / length | DEX shell | `parallax_crash()` |
| DEX assets patched | DEX shell | `parallax_crash()` |
| packed `.so` patched in APK | DEX shell | `parallax_crash()` |
| `.so` missing from manifest/APK | DEX shell | `parallax_crash()` |
| overlay chain block patched | ARM64 stub | `exit_group(137)` |
| PVM6 block tag mismatch | ARM64 stub | `exit_group(96)` |
| Aegis anchor patched | protector frontend | manifest `quarantine`, `verify` refuses |
