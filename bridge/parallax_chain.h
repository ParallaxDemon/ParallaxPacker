/*
 * ParallaxPacker — canonical cross-verification chain format (v1).
 *
 * This header is the single source of truth for the bytes shared between the
 * DEX protector (ParallaxDPT lineage) and the native .so protector
 * (ParallaxLibPacker lineage). Both runtimes agree on this layout; the Python
 * implementation in orchestrator/parallax_chain.py produces exactly these bytes.
 *
 * Layout (little endian), 152 bytes:
 *   0   4  magic  'PXCB'
 *   4   1  version (1)
 *   5   1  flags (bit0 hollow, bit1 vmp, bit2 strict)
 *   6   2  block_len (152)
 *   8  16  build_id
 *  24  32  self_digest   SHA-256 of the artifact's own protected payload
 *  56  32  dex_digest    SHA-256 over the protected DEX layer
 *  88  32  so_digest     SHA-256 over all per-.so self digests (sorted)
 * 120  32  hmac          HMAC-SHA256(chain_key, bytes[0:120])
 *
 * chain_key = HKDF-SHA256(ikm = build_key || build_id,
 *                         salt = "parallax-packer/chain-salt/v1",
 *                         info = "parallax-packer/chain-key/v1", 32)
 *
 * The build_key is a 32-byte per-build secret compiled into BOTH runtimes and
 * held by the build-orchestrator. build_id travels in the clear inside the
 * block. An attacker who patches either layer must recompute the HMAC to keep
 * the other layer's verifier happy, and cannot do so without build_key.
 *
 * Fail closed: a magic/version/length/HMAC/digest mismatch kills the process.
 */
#ifndef PARALLAX_CHAIN_H
#define PARALLAX_CHAIN_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PARALLAX_CHAIN_VERSION        1u
#define PARALLAX_CHAIN_BLOCK_LEN      152u
#define PARALLAX_CHAIN_MAC_LEN        32u
#define PARALLAX_CHAIN_FOOTER_LEN     16u
#define PARALLAX_CHAIN_FLAG_HOLLOW    0x01u
#define PARALLAX_CHAIN_FLAG_VMP       0x02u
#define PARALLAX_CHAIN_FLAG_STRICT    0x04u

/* p_blocksize bit used by the ARM64 overlay to announce a chain block.
 * 0x80000000 is already reserved by LibPacker for the APK certificate pin. */
#define PARALLAX_CHAIN_OVERLAY_BIT    0x40000000u

#define PARALLAX_CHAIN_MAGIC_0  'P'
#define PARALLAX_CHAIN_MAGIC_1  'X'
#define PARALLAX_CHAIN_MAGIC_2  'C'
#define PARALLAX_CHAIN_MAGIC_3  'B'
#define PARALLAX_CHAIN_FOOTER_0 'P'
#define PARALLAX_CHAIN_FOOTER_1 'X'
#define PARALLAX_CHAIN_FOOTER_2 'T'
#define PARALLAX_CHAIN_FOOTER_3 'F'

/* Byte offsets inside the block. */
#define PXCB_OFF_MAGIC       0u
#define PXCB_OFF_VERSION     4u
#define PXCB_OFF_FLAGS       5u
#define PXCB_OFF_BLOCKLEN    6u
#define PXCB_OFF_BUILD_ID    8u
#define PXCB_OFF_SELF_DIGEST 24u
#define PXCB_OFF_DEX_DIGEST  56u
#define PXCB_OFF_SO_DIGEST   88u
#define PXCB_OFF_HMAC        120u

/* Portable helpers implemented in bridge/chain_crypto.c (DEX side) and
 * in upx-devel/src/parallax_chain_token.h (freestanding ARM64 stub side).
 * Both implementations are byte-identical in behaviour. */
size_t   parallax_chain_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void     parallax_chain_hmac_sha256(const uint8_t *key, size_t key_len,
                                    const uint8_t *data, size_t data_len,
                                    uint8_t out[32]);
void     parallax_chain_derive_key(const uint8_t *build_key, size_t build_key_len,
                                   const uint8_t build_id[16], uint8_t out[32]);
int      parallax_chain_verify_mac(const uint8_t block[PARALLAX_CHAIN_BLOCK_LEN],
                                   const uint8_t *build_key, size_t build_key_len);
int      parallax_chain_check_header(const uint8_t block[PARALLAX_CHAIN_BLOCK_LEN]);

#ifdef __cplusplus
}
#endif
#endif /* PARALLAX_CHAIN_H */
