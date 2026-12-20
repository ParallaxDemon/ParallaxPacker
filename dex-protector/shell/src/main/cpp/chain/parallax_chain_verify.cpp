// language: C++, file: chain/parallax_chain_verify.cpp
// ParallaxPacker DEX-side cross-verification. Uses the same 152-byte block as
// orchestrator/parallax_chain.py and the freestanding ARM64 stub verifier.
#include "parallax_chain_verify.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>

#include <mbedtls/sha256.h>

#include "../external/json/json.hpp"
#include "../parallax.h"
#include "../parallax_crypto.h"
#include "../parallax_risk.h"
#include "../parallax_util.h"
#include "../common/parallax_log.h"
#include "../common/parallax_macro.h"
#include "../../../../../../bridge/parallax_chain.h"

#ifndef PARALLAX_CHAIN_BUILD_KEY
#define PARALLAX_CHAIN_BUILD_KEY "0000000000000000000000000000000000000000000000000000000000000000"
#endif

namespace {

constexpr size_t kBlockLen = PARALLAX_CHAIN_BLOCK_LEN;
constexpr size_t kFooterLen = PARALLAX_CHAIN_FOOTER_LEN;
constexpr char kSoManifest[] = "assets/parallax_chain_so_manifest.json";

int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<uint8_t> hex_decode(const std::string &in) {
    std::vector<uint8_t> out;
    if (in.size() % 2) return out;
    for (size_t i = 0; i < in.size(); i += 2) {
        int hi = nibble(in[i]), lo = nibble(in[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<uint8_t> b64_decode(const std::string &in) {
    static const char *tbl =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::vector<uint8_t> out;
    int val = 0, bits = -8;
    for (char ch : in) {
        if (ch == '=' || ch == '\n' || ch == '\r' || ch == ' ') continue;
        const char *p = strchr(tbl, ch);
        if (!p) return {};
        val = (val << 6) + static_cast<int>(p - tbl);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((val >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

std::array<uint8_t, 32> sha256(const uint8_t *data, size_t len) {
    std::array<uint8_t, 32> out{};
    mbedtls_sha256(data, len, out.data(), 0);
    return out;
}

std::vector<uint8_t> hmac(const std::vector<uint8_t> &key,
                          const uint8_t *data, size_t len) {
    return hmac_sha256(key.data(), key.size(), data, len);
}

bool derive_chain_key(const uint8_t build_id[16], std::vector<uint8_t> &out) {
    auto build_key = hex_decode(PARALLAX_CHAIN_BUILD_KEY);
    if (build_key.size() != 32) return false;
    std::vector<uint8_t> ikm(build_key.begin(), build_key.end());
    ikm.insert(ikm.end(), build_id, build_id + 16);
    static const uint8_t salt[] = "parallax-packer/chain-salt/v1";
    static const uint8_t info[] = "parallax-packer/chain-key/v1";
    auto prk = hmac(std::vector<uint8_t>(salt, salt + sizeof(salt) - 1),
                    ikm.data(), ikm.size());
    uint8_t info_block[32] = {0};
    memcpy(info_block, info, sizeof(info) - 1);
    info_block[sizeof(info) - 1] = 0x01;
    out = hmac(prk, info_block, sizeof(info));
    return out.size() == 32;
}

bool mac_ok(const uint8_t block[kBlockLen]) {
    if (block[PXCB_OFF_MAGIC] != PARALLAX_CHAIN_MAGIC_0 ||
        block[PXCB_OFF_MAGIC + 1] != PARALLAX_CHAIN_MAGIC_1 ||
        block[PXCB_OFF_MAGIC + 2] != PARALLAX_CHAIN_MAGIC_2 ||
        block[PXCB_OFF_MAGIC + 3] != PARALLAX_CHAIN_MAGIC_3 ||
        block[PXCB_OFF_VERSION] != PARALLAX_CHAIN_VERSION ||
        (static_cast<unsigned>(block[PXCB_OFF_BLOCKLEN]) << 8 |
         block[PXCB_OFF_BLOCKLEN + 1]) != kBlockLen) {
        return false;
    }
    std::vector<uint8_t> key;
    if (!derive_chain_key(block + PXCB_OFF_BUILD_ID, key)) return false;
    auto expected = hmac(key, block, PXCB_OFF_HMAC);
    return expected.size() == 32 &&
           constant_time_equal(expected.data(), block + PXCB_OFF_HMAC, 32);
}

std::array<uint8_t, 32> digest_of_entry(void *pkg, size_t pkg_size,
                                        const char *name, bool &ok) {
    ok = false;
    auto entry = read_zip_file_entry(pkg, pkg_size, name);
    if (!entry.has_value()) return {};
    auto [ptr, size] = entry.value();
    std::unique_ptr<uint8_t[]> guard(ptr);
    if (size == 0) return {};
    ok = true;
    return sha256(ptr, size);
}

std::array<uint8_t, 32> dex_digest(void *pkg, size_t pkg_size, bool &ok) {
    bool a = false, b = false;
    auto code = digest_of_entry(pkg, pkg_size, AY_OBFUSCATE(CODE_ITEM_NAME_IN_ZIP), a);
    auto dexes = digest_of_entry(pkg, pkg_size, AY_OBFUSCATE(DEXES_ZIP_NAME), b);
    if (!a || !b) { ok = false; return {}; }
    uint8_t joined[64];
    memcpy(joined, code.data(), 32);
    memcpy(joined + 32, dexes.data(), 32);
    ok = true;
    return sha256(joined, sizeof(joined));
}

bool so_digest_ok(void *pkg, size_t pkg_size, const uint8_t expected[32],
                  const uint8_t block[ kBlockLen]) {
    auto entry = read_zip_file_entry(pkg, pkg_size, kSoManifest);
    if (!entry.has_value()) return false;
    auto [ptr, size] = entry.value();
    std::unique_ptr<uint8_t[]> guard(ptr);
    try {
        auto json = nlohmann::json::parse(
            std::string(reinterpret_cast<const char *>(ptr), size));
        std::vector<std::array<uint8_t, 32>> digests;
        for (const auto &lib : json["libs"]) {
            std::string path = lib.value("path", "");
            std::string source_hex = lib.value("source_sha256", "");
            std::string packed_hex = lib.value("packed_sha256", "");
            if (path.empty() || source_hex.size() != 64 || packed_hex.size() != 64)
                return false;
            bool got = false;
            auto packed = digest_of_entry(pkg, pkg_size, path.c_str(), got);
            if (!got) return false;
            auto want_packed = hex_decode(packed_hex);
            auto source_digest = hex_decode(source_hex);
            if (want_packed.size() != 32 || source_digest.size() != 32 ||
                !constant_time_equal(packed.data(), want_packed.data(), 32))
                return false;
            // Verify the trailer appended to the .so and that its block binds
            // the same dex digest and aggregate as our config block.
            auto so_entry = read_zip_file_entry(pkg, pkg_size, path.c_str());
            if (!so_entry.has_value()) return false;
            auto [so_ptr, so_size] = so_entry.value();
            std::unique_ptr<uint8_t[]> so_guard(so_ptr);
            if (so_size < kBlockLen + kFooterLen) return false;
            const uint8_t *tail = so_ptr + so_size - kFooterLen;
            if (tail[0] != PARALLAX_CHAIN_FOOTER_0 ||
                tail[1] != PARALLAX_CHAIN_FOOTER_1 ||
                tail[2] != PARALLAX_CHAIN_FOOTER_2 ||
                tail[3] != PARALLAX_CHAIN_FOOTER_3) return false;
            uint32_t off = static_cast<uint32_t>(tail[4]) << 24 |
                           static_cast<uint32_t>(tail[5]) << 16 |
                           static_cast<uint32_t>(tail[6]) << 8 | tail[7];
            uint32_t len = static_cast<uint32_t>(tail[8]) << 24 |
                           static_cast<uint32_t>(tail[9]) << 16 |
                           static_cast<uint32_t>(tail[10]) << 8 | tail[11];
            if (len != kBlockLen || off > so_size - kBlockLen - kFooterLen) return false;
            const uint8_t *sb = so_ptr + off;
            if (!mac_ok(sb)) return false;
            if (!constant_time_equal(sb + PXCB_OFF_DEX_DIGEST,
                                     block + PXCB_OFF_DEX_DIGEST, 32)) return false;
            if (!constant_time_equal(sb + PXCB_OFF_SO_DIGEST,
                                     block + PXCB_OFF_SO_DIGEST, 32)) return false;
            if (!constant_time_equal(sb + PXCB_OFF_SELF_DIGEST,
                                     source_digest.data(), 32)) return false;
            std::array<uint8_t, 32> src{};
            memcpy(src.data(), source_digest.data(), 32);
            digests.push_back(src);
        }
        std::sort(digests.begin(), digests.end());
        digests.erase(std::unique(digests.begin(), digests.end()), digests.end());
        uint8_t joined[32 * 64];
        size_t n = 0;
        for (const auto &d : digests) {
            if (n + 32 > sizeof(joined)) return false;
            memcpy(joined + n, d.data(), 32);
            n += 32;
        }
        auto agg = sha256(joined, n);
        return constant_time_equal(agg.data(), expected, 32);
    } catch (const std::exception &e) {
        DLOGE("chain SO manifest parse failed: %s", e.what());
        return false;
    }
}

} // namespace

void parallax_verify_chain(JNIEnv *env) {
    if (g_shell_config.chain_token.empty()) {
        DLOGF("ParallaxPacker chain token missing — failing closed");
        parallax_crash();
        return;
    }
    auto raw = b64_decode(g_shell_config.chain_token);
    if (raw.size() != kBlockLen || !mac_ok(raw.data())) {
        DLOGF("ParallaxPacker chain HMAC failed — failing closed");
        parallax_crash();
        return;
    }

    void *pkg = nullptr;
    size_t pkg_size = 0;
    load_package(env, &pkg, &pkg_size);
    if (!pkg || pkg_size == 0) {
        parallax_crash();
        return;
    }
    bool dex_ok = false;
    auto dd = dex_digest(pkg, pkg_size, dex_ok);
    bool dex_match = dex_ok && constant_time_equal(
        dd.data(), raw.data() + PXCB_OFF_DEX_DIGEST, 32);
    bool so_match = so_digest_ok(pkg, pkg_size,
                                 raw.data() + PXCB_OFF_SO_DIGEST, raw.data());
    unload_package(pkg, pkg_size);

    if (!dex_match || !so_match) {
        DLOGF("ParallaxPacker chain digest mismatch (dex=%d so=%d) — failing closed",
              dex_match ? 1 : 0, so_match ? 1 : 0);
        parallax_crash();
    }
    DLOGI("ParallaxPacker chain verified: dex+so bound by build key");
}
