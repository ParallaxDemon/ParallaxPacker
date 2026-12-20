/* language: C, file: bridge/chain_crypto.c
 * Portable SHA-256 / HMAC-SHA256 / HKDF32 for the ParallaxPacker chain.
 * Compiled into the ParallaxDPT native shell. The freestanding ARM64 stub uses
 * the byte-identical implementation in upx-devel/src/parallax_chain_token.h.
 */
#include "parallax_chain.h"
#include <string.h>

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
    0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
    0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
    0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
    0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
    0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
    0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
    0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
    0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    unsigned i;
    for (i = 0; i < 16; ++i)
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

size_t parallax_chain_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                     0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    uint8_t block[64];
    size_t i = 0;
    while (len - i >= 64) {
        sha256_compress(h, data + i);
        i += 64;
    }
    size_t rem = len - i;
    memset(block, 0, sizeof(block));
    memcpy(block, data + i, rem);
    block[rem] = 0x80u;
    if (rem >= 56) {
        sha256_compress(h, block);
        memset(block, 0, sizeof(block));
    }
    uint64_t bits = (uint64_t)len * 8u;
    for (i = 0; i < 8; ++i)
        block[56 + i] = (uint8_t)(bits >> (56u - 8u * i));
    sha256_compress(h, block);
    for (i = 0; i < 8; ++i) {
        out[i*4]   = (uint8_t)(h[i] >> 24);
        out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);
        out[i*4+3] = (uint8_t)h[i];
    }
    return 32;
}

/* Streaming-safe HMAC-SHA256 for any data length. */
static void hmac_long(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len, uint8_t out[32]) {
    uint8_t k[64], ipad[64], opad[64];
    size_t i;
    memset(k, 0, sizeof(k));
    if (key_len > 64) parallax_chain_sha256(key, key_len, k);
    else memcpy(k, key, key_len);
    for (i = 0; i < 64; ++i) { ipad[i] = k[i] ^ 0x36u; opad[i] = k[i] ^ 0x5cu; }

    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                     0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    /* Hash ipad || data as one continuous stream. */
    uint8_t block[64];
    memcpy(block, ipad, 64);
    size_t total = 64 + data_len;
    size_t done = 0;
    /* Process the ipad block first. */
    sha256_compress(h, block);
    done = 64;
    while (total - done >= 64) { sha256_compress(h, data + (done - 64)); done += 64; }
    size_t rem = total - done;
    memset(block, 0, sizeof(block));
    if (rem) memcpy(block, data + (done - 64), rem);
    block[rem] = 0x80u;
    if (rem >= 56) { sha256_compress(h, block); memset(block, 0, sizeof(block)); }
    uint64_t bits = (uint64_t)total * 8u;
    for (i = 0; i < 8; ++i) block[56 + i] = (uint8_t)(bits >> (56u - 8u*i));
    sha256_compress(h, block);
    uint8_t inner[32];
    for (i = 0; i < 8; ++i) {
        inner[i*4]=(uint8_t)(h[i]>>24); inner[i*4+1]=(uint8_t)(h[i]>>16);
        inner[i*4+2]=(uint8_t)(h[i]>>8); inner[i*4+3]=(uint8_t)h[i];
    }
    uint8_t finalbuf[96];
    memcpy(finalbuf, opad, 64);
    memcpy(finalbuf + 64, inner, 32);
    parallax_chain_sha256(finalbuf, 96, out);
}

void parallax_chain_hmac_sha256(const uint8_t *key, size_t key_len,
                                 const uint8_t *data, size_t data_len,
                                 uint8_t out[32]) {
    hmac_long(key, key_len, data, data_len, out);
}

void parallax_chain_derive_key(const uint8_t *build_key, size_t build_key_len,
                               const uint8_t build_id[16], uint8_t out[32]) {
    static const uint8_t salt[] = "parallax-packer/chain-salt/v1";
    static const uint8_t info[] = "parallax-packer/chain-key/v1";
    uint8_t ikm[64];
    size_t n = build_key_len < 48 ? build_key_len : 48;
    memcpy(ikm, build_key, n);
    memcpy(ikm + n, build_id, 16);
    uint8_t prk[32];
    /* salt excludes its trailing NUL, matching Python's bytes literal. */
    hmac_long(salt, sizeof(salt) - 1, ikm, n + 16, prk);
    uint8_t info_block[32];
    memcpy(info_block, info, sizeof(info) - 1);
    info_block[sizeof(info) - 1] = 0x01u;
    hmac_long(prk, 32, info_block, sizeof(info), out);
}

int parallax_chain_check_header(const uint8_t block[PARALLAX_CHAIN_BLOCK_LEN]) {
    if (block[PXCB_OFF_MAGIC]   != PARALLAX_CHAIN_MAGIC_0 ||
        block[PXCB_OFF_MAGIC+1] != PARALLAX_CHAIN_MAGIC_1 ||
        block[PXCB_OFF_MAGIC+2] != PARALLAX_CHAIN_MAGIC_2 ||
        block[PXCB_OFF_MAGIC+3] != PARALLAX_CHAIN_MAGIC_3) return 0;
    if (block[PXCB_OFF_VERSION] != PARALLAX_CHAIN_VERSION) return 0;
    uint16_t bl = (uint16_t)((block[PXCB_OFF_BLOCKLEN] << 8) |
                              block[PXCB_OFF_BLOCKLEN + 1]);
    if (bl != PARALLAX_CHAIN_BLOCK_LEN) return 0;
    return 1;
}

int parallax_chain_verify_mac(const uint8_t block[PARALLAX_CHAIN_BLOCK_LEN],
                              const uint8_t *build_key, size_t build_key_len) {
    if (!parallax_chain_check_header(block)) return 0;
    uint8_t key[32];
    parallax_chain_derive_key(build_key, build_key_len,
                              block + PXCB_OFF_BUILD_ID, key);
    uint8_t expected[32];
    hmac_long(key, 32, block, PXCB_OFF_HMAC, expected);
    for (unsigned i = 0; i < 32; ++i)
        if (expected[i] != block[PXCB_OFF_HMAC + i]) return 0;
    return 1;
}
