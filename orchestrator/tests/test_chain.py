#!/usr/bin/env python3
# language: Python 3, file: orchestrator/tests/test_chain.py
"""Cross-chain tests. Pure stdlib, runnable without the Android toolchain."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import parallax_chain as pc  # noqa: E402


KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
BID = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")


class ChainTests(unittest.TestCase):
    def test_roundtrip(self):
        key = pc.chain_key(KEY, BID)
        b = pc.ChainBlock(flags=3, build_id=BID, self_digest=b"\x11" * 32,
                          dex_digest=b"\x22" * 32, so_digest=b"\x33" * 32)
        raw = b.pack(key)
        b.hmac = raw[pc.PXCB_OFF_HMAC:] if hasattr(pc, "PXCB_OFF_HMAC") else raw[120:]
        self.assertEqual(len(raw), pc.BLOCK_LEN)
        got = pc.ChainBlock.unpack(raw)
        self.assertEqual(got.to_dict(), b.to_dict())
        self.assertTrue(got.verify_mac(key))
        self.assertFalse(got.verify_mac(pc.chain_key(secrets.token_bytes(32), BID)))

    def test_tamper_block(self):
        key = pc.chain_key(KEY, BID)
        b = pc.ChainBlock(build_id=BID, self_digest=b"\x01" * 32,
                          dex_digest=b"\x02" * 32, so_digest=b"\x03" * 32)
        raw = bytearray(b.pack(key))
        raw[70] ^= 1
        self.assertFalse(pc.ChainBlock.unpack(bytes(raw)).verify_mac(key))

    def test_trailer_and_config(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "libx.so"
            p.write_bytes(b"\x7fELFpayload")
            cfg = Path(td) / "config.json"
            cfg.write_text('{"package":"x"}')
            key = pc.chain_key(KEY, BID)
            b = pc.ChainBlock(build_id=BID, self_digest=pc.sha256(b"\x7fELFpayload"),
                              dex_digest=b"\x44" * 32, so_digest=b"\x55" * 32)
            off = pc.append_chain_trailer(p, b, key)
            b.hmac = p.read_bytes()[off + 120:off + pc.BLOCK_LEN]
            self.assertEqual(off, len(b"\x7fELFpayload"))
            self.assertEqual(pc.read_chain_trailer(p).to_dict(), b.to_dict())
            self.assertEqual(pc.strip_chain_trailer(p), b"\x7fELFpayload")
            pc.embed_in_config(cfg, b, key)
            self.assertEqual(pc.read_from_config(cfg).to_dict(), b.to_dict())
            # Re-stamping replaces the old trailer.
            pc.append_chain_trailer(p, b, key)
            self.assertEqual(pc.find_chain_trailer(p.read_bytes())[0], off)

    def test_end_to_end_verify_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            dex = [d / "classes.dex", d / "classes2.dex"]
            for f in dex:
                f.write_bytes(secrets.token_bytes(64))
            sos = [d / "libA.so", d / "libB.so"]
            for f in sos:
                f.write_bytes(b"\x7fELF" + secrets.token_bytes(40))
            cfg = d / "config.json"
            cfg.write_text('{}')
            pc_pargs = ["build", "--config", str(cfg), "--build-key", KEY.hex(),
                        "--build-id", BID.hex()]
            for f in dex:
                pc_pargs += ["--dex", str(f)]
            for f in sos:
                pc_pargs += ["--so", str(f)]
            self.assertEqual(pc.main(pc_pargs), 0)
            key = pc.chain_key(KEY, BID)
            packed = {str(f): pc.sha256(f.read_bytes()) for f in sos}
            good = pc.verify_chain(key, cfg, sos, dex, packed_digests=packed)
            self.assertTrue(good.ok, good.details)
            sos[0].write_bytes(sos[0].read_bytes()[:5] + b"X" + sos[0].read_bytes()[6:])
            bad = pc.verify_chain(key, cfg, sos, dex, packed_digests=packed)
            self.assertFalse(bad.ok)
            self.assertIn("mismatch", " ".join(bad.details).lower())


class ApkVerifyTest(unittest.TestCase):
    def test_verify_command_on_synthetic_apk(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            apk = d / "fake.apk"
            key = pc.chain_key(KEY, BID)
            code = b"fake code item"
            dexzip = b"fake dex zip"
            dex_digest = hashlib.sha256(pc.sha256(code) + pc.sha256(dexzip)).digest()
            src1, src2 = b"\x7fELFpacked-one", b"\x7fELFpacked-two"
            so_digest = pc.so_aggregate_digest([pc.sha256(src1), pc.sha256(src2)])
            libs = []
            blocks = []
            for name, payload in (("lib/arm64-v8a/libA.so", src1),
                                  ("lib/arm64-v8a/libB.so", src2)):
                b = pc.ChainBlock(build_id=BID, self_digest=pc.sha256(payload),
                                  dex_digest=dex_digest, so_digest=so_digest)
                blocks.append(b)
                libs.append({"path": name, "source_sha256": pc.sha256(payload).hex(),
                             "packed_sha256": pc.sha256(payload).hex()})
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("assets/Parallax.love", code)
                z.writestr("assets/i11111i111.zip", dexzip)
                z.writestr("assets/parallax_chain_so_manifest.json",
                           json.dumps({"schema": "parallax-chain-so-v1", "libs": libs}))
                for item, b in zip(libs, blocks):
                    payload = b"\x7fELFpacked-one" if item["path"].endswith("A.so") \
                        else b"\x7fELFpacked-two"
                    off = len(payload)
                    z.writestr(item["path"], payload + b.pack(key) +
                               b"PXTF" + off.to_bytes(4, "little") +
                               (152).to_bytes(4, "little") + b"\x00\x00\x00\x00")
            proc = subprocess.run(
                [sys.executable, str(HERE / "parallax_pack.py"), "verify", str(apk),
                 "--chain-key", KEY.hex(), "--build-id", BID.hex()],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn('"ok": true', proc.stdout)


class HkdfVector(unittest.TestCase):
    def test_hkdf_matches_single_block_expand(self):
        out = pc.hkdf_sha256(b"ikm", b"salt", b"info", 32)
        self.assertEqual(len(out), 32)
        self.assertEqual(out, pc.hkdf32(b"ikm", b"salt", b"info"))
        self.assertEqual(pc.hkdf_sha256(b"ikm", b"salt", b"info", 64)[:32], out)


class CCompatibility(unittest.TestCase):
    def test_c_sha256_and_hmac_match_python(self):
        cc = os.environ.get("CC", "cc")
        with tempfile.TemporaryDirectory() as td:
            root = HERE.parent
            src = Path(td) / "vec.c"
            src.write_text(r"""
#include <stdio.h>
#include "bridge/parallax_chain.h"
int main(void) {
    unsigned char out[32]; int i;
    const unsigned char k[] = "parallax-packer/chain-salt/v1";
    const unsigned char m[] = "parallax-packer/chain-key/v1\x01";
    parallax_chain_hmac_sha256(k, sizeof(k)-1, m, sizeof(m)-1, out);
    for (i=0;i<32;i++) printf("%02x", out[i]); printf("\n");
    parallax_chain_sha256((const unsigned char*)"abc", 3, out);
    for (i=0;i<32;i++) printf("%02x", out[i]); printf("\n");
    return 0;
}
""")
            exe = Path(td) / "vec"
            proc = subprocess.run([cc, "-O2", "-I", str(root), str(src),
                                   str(root / "bridge" / "chain_crypto.c"),
                                   "-o", str(exe)], capture_output=True, text=True)
            if proc.returncode != 0:
                self.skipTest("C compiler unavailable: " + proc.stderr[:200])
            lines = subprocess.check_output([str(exe)], text=True).splitlines()
            self.assertEqual(lines[0], pc.hmac.new(
                b"parallax-packer/chain-salt/v1",
                b"parallax-packer/chain-key/v1\x01", hashlib.sha256).hexdigest())
            self.assertEqual(lines[1], hashlib.sha256(b"abc").hexdigest())


if __name__ == "__main__":
    unittest.main()
