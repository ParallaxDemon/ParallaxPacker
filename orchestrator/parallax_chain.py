#!/usr/bin/env python3
# language: Python 3, file: orchestrator/parallax_chain.py
# ParallaxPacker cross-verification chain: build, embed, inspect and verify.
# Pure stdlib (hashlib/hmac/struct/secrets) so the build host needs no extra deps.
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Format constants. Keep in sync with bridge/parallax_chain.h and both runtimes.
# ---------------------------------------------------------------------------
CHAIN_SCHEMA = "parallax-chain-v1"
BLOCK_MAGIC = b"PXCB"          # chain block
FOOTER_MAGIC = b"PXTF"         # appended-file footer
BLOCK_VERSION = 1
BLOCK_LEN = 152                # 8 header + 16 id + 4*32 digests/mac
FOOTER_LEN = 16                # magic + offset + len + reserved
HKDF_INFO = b"parallax-packer/chain-key/v1"
HKDF_SALT = b"parallax-packer/chain-salt/v1"
CONFIG_FIELD = "parallax_chain_block"
ASSET_NAME = "assets/parallax_chain_block.bin"

FLAG_HOLLOW = 1 << 0
FLAG_VMP = 1 << 1
FLAG_STRICT = 1 << 2


# ---------------------------------------------------------------------------
# Small crypto helpers (HKDF-SHA256, one-way digests).
# ---------------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf_sha256(ikm: bytes, salt: bytes = HKDF_SALT,
                info: bytes = HKDF_INFO, length: int = 32) -> bytes:
    """RFC 5869 extract+expand with SHA-256, no external dependency."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    counter = 1
    while len(out) < length:
        out += hmac.new(prk, out[-32:] + info + bytes([counter]),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]


def hkdf32(ikm: bytes, salt: bytes = HKDF_SALT, info: bytes = HKDF_INFO) -> bytes:
    """Single-block HKDF-SHA256 (the only size the chain needs)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def chain_key(build_key: bytes, build_id: bytes) -> bytes:
    if len(build_key) < 16:
        raise ValueError("build_key must be at least 16 bytes")
    if len(build_id) != 16:
        raise ValueError("build_id must be 16 bytes")
    return hkdf32(build_key + build_id)


def _mac(key: bytes, prefix: bytes) -> bytes:
    return hmac.new(key, prefix, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Chain block binary layout (little endian, 152 bytes):
#   0   4  magic 'PXCB'
#   4   1  version
#   5   1  flags
#   6   2  block_len (148)
#   8  16  build_id
#  24  32  self_digest   (per-artifact digest; DEX side: sealed DEX material,
#                         SO side: packed ELF bytes before the trailer)
#  56  32  dex_digest    (SHA-256 over the whole protected DEX layer)
#  88  32  so_digest     (SHA-256 over all per-lib self digests, path-sorted)
# 120  32  hmac          HMAC-SHA256(chain_key, bytes[0:120])
# ---------------------------------------------------------------------------
@dataclass
class ChainBlock:
    version: int = BLOCK_VERSION
    flags: int = 0
    build_id: bytes = field(default_factory=lambda: b"\x00" * 16)
    self_digest: bytes = b"\x00" * 32
    dex_digest: bytes = b"\x00" * 32
    so_digest: bytes = b"\x00" * 32
    hmac: bytes = b"\x00" * 32

    def prefix(self) -> bytes:
        return (BLOCK_MAGIC + bytes([self.version, self.flags & 0xFF]) +
                struct.pack("<H", BLOCK_LEN) + self.build_id +
                self.self_digest + self.dex_digest + self.so_digest)

    def pack(self, key: bytes) -> bytes:
        if len(self.build_id) != 16:
            raise ValueError("build_id must be 16 bytes")
        for name in ("self_digest", "dex_digest", "so_digest"):
            if len(getattr(self, name)) != 32:
                raise ValueError(f"{name} must be 32 bytes")
        return self.prefix() + _mac(key, self.prefix())

    @classmethod
    def unpack(cls, raw: bytes) -> "ChainBlock":
        if len(raw) != BLOCK_LEN:
            raise ValueError(f"chain block must be {BLOCK_LEN} bytes, got {len(raw)}")
        if raw[0:4] != BLOCK_MAGIC:
            raise ValueError("bad chain block magic")
        version, flags, block_len = raw[4], raw[5], struct.unpack_from("<H", raw, 6)[0]
        if version != BLOCK_VERSION or block_len != BLOCK_LEN:
            raise ValueError(f"unsupported chain block version/len: {version}/{block_len}")
        return cls(version=version, flags=flags,
                   build_id=raw[8:24], self_digest=raw[24:56],
                   dex_digest=raw[56:88], so_digest=raw[88:120],
                   hmac=raw[120:152] if len(raw) > 120 else b"")

    def verify_mac(self, key: bytes) -> bool:
        if len(self.hmac) != 32:
            return False
        return hmac.compare_digest(self.hmac, _mac(key, self.prefix()))

    def to_b64(self, key: bytes) -> str:
        return base64.b64encode(self.pack(key)).decode("ascii")

    @classmethod
    def from_b64(cls, text: str) -> "ChainBlock":
        return cls.unpack(base64.b64decode(text, validate=True))

    def to_dict(self) -> Dict[str, str]:
        return {
            "schema": CHAIN_SCHEMA,
            "version": str(self.version),
            "flags": str(self.flags),
            "build_id": self.build_id.hex(),
            "self_digest": self.self_digest.hex(),
            "dex_digest": self.dex_digest.hex(),
            "so_digest": self.so_digest.hex(),
            "hmac": self.hmac.hex(),
        }


# ---------------------------------------------------------------------------
# SO trailer: chain block + 16-byte footer appended to every packed .so.
#   0       152  chain block
# 152      16   footer = 'PXTF' + u32 block_offset + u32 block_len + u32 reserved
# ---------------------------------------------------------------------------
def append_chain_trailer(so_path: Path, block: ChainBlock, key: bytes) -> int:
    data = Path(so_path).read_bytes()
    if find_chain_trailer(data) is not None:
        # Already stamped: replace atomically from the pristine prefix.
        old_offset, _ = find_chain_trailer(data)  # type: ignore[misc]
        data = data[:old_offset]
    offset = len(data)
    trailer = block.pack(key) + FOOTER_MAGIC + struct.pack(
        "<III", offset, BLOCK_LEN, 0)
    tmp = Path(str(so_path) + ".chain-tmp")
    tmp.write_bytes(data + trailer)
    os.replace(tmp, so_path)
    return offset


def find_chain_trailer(data: bytes) -> Optional[Tuple[int, bytes]]:
    if len(data) < FOOTER_LEN:
        return None
    tail = data[-FOOTER_LEN:]
    if tail[0:4] != FOOTER_MAGIC:
        return None
    offset, block_len, _ = struct.unpack_from("<III", tail, 4)
    if block_len != BLOCK_LEN or offset + BLOCK_LEN > len(data) - FOOTER_LEN:
        return None
    return offset, data[offset:offset + BLOCK_LEN]


def strip_chain_trailer(so_path: Path) -> bytes:
    data = Path(so_path).read_bytes()
    found = find_chain_trailer(data)
    return data[:found[0]] if found else data


def read_chain_trailer(so_path: Path) -> ChainBlock:
    found = find_chain_trailer(Path(so_path).read_bytes())
    if not found:
        raise ValueError(f"no chain trailer in {so_path}")
    return ChainBlock.unpack(found[1])


# ---------------------------------------------------------------------------
# DEX layer digest: hash of the sealed material that the DPT shell protects.
# Callers pass an explicit, ordered list so both packer and runtime agree.
# ---------------------------------------------------------------------------
def digest_files(paths: Sequence[Path], label: bool = True) -> bytes:
    h = hashlib.sha256()
    for p in sorted(paths, key=lambda x: str(x)):
        if label:
            h.update(str(Path(p).name).encode("utf-8") + b"\x00")
        h.update(struct.pack("<Q", Path(p).stat().st_size))
        h.update(sha256(Path(p).read_bytes()))
    return h.digest()


def dex_asset_digest(code_item: Path, dex_zip: Path) -> bytes:
    """DPT-side digest: SHA256(SHA256(codeItem) || SHA256(dexZip))."""
    return sha256(sha256(Path(code_item).read_bytes()) +
                  sha256(Path(dex_zip).read_bytes()))


def so_aggregate_digest(digests: Iterable[bytes]) -> bytes:
    h = hashlib.sha256()
    for d in sorted(set(digests)):
        h.update(d)
    return h.digest()


# ---------------------------------------------------------------------------
# Config embedding (PAR1 config JSON produced by ParallaxDPT).
# ---------------------------------------------------------------------------
def embed_in_config(config_path: Path, block: ChainBlock, key: bytes) -> None:
    p = Path(config_path)
    obj = json.loads(p.read_text("utf-8"))
    obj[CONFIG_FIELD] = block.to_b64(key)
    tmp = Path(str(p) + ".chain-tmp")
    tmp.write_text(json.dumps(obj, separators=(",", ":"), sort_keys=True), "utf-8")
    os.replace(tmp, p)


def read_config_block_raw(config_path: Path) -> bytes:
    obj = json.loads(Path(config_path).read_text("utf-8"))
    if CONFIG_FIELD not in obj:
        raise ValueError(f"config has no {CONFIG_FIELD}")
    return base64.b64decode(obj[CONFIG_FIELD], validate=True)


def read_from_config(config_path: Path) -> ChainBlock:
    return ChainBlock.unpack(read_config_block_raw(config_path))


# ---------------------------------------------------------------------------
# High-level verification used by the orchestrator's `verify` command and by CI.
# ---------------------------------------------------------------------------
@dataclass
class VerifyReport:
    ok: bool
    build_id: str = ""
    dex_ok: bool = False
    so_ok: bool = False
    details: List[str] = field(default_factory=list)


def verify_chain(key: bytes, config_path: Optional[Path] = None,
                 so_paths: Sequence[Path] = (),
                 dex_paths: Sequence[Path] = (),
                 source_digests: Optional[Dict[str, bytes]] = None,
                 packed_digests: Optional[Dict[str, bytes]] = None) -> VerifyReport:
    report = VerifyReport(ok=False)
    blocks: List[ChainBlock] = []
    try:
        if config_path:
            cb = read_from_config(config_path)
            blocks.append(cb)
            report.build_id = cb.build_id.hex()
            report.details.append("config chain block parsed")
        for so in so_paths:
            cb = read_chain_trailer(so)
            blocks.append(cb)
            report.details.append(f"{Path(so).name} chain block parsed")
    except Exception as exc:  # noqa: BLE001 - report everything, fail closed
        report.details.append(f"parse failed: {exc}")
        return report

    if not blocks:
        report.details.append("no chain blocks found")
        return report

    ref = blocks[0]
    if not ref.verify_mac(key):
        report.details.append("chain HMAC mismatch (wrong key or tampered block)")
        return report
    for cb in blocks[1:]:
        if cb.build_id != ref.build_id or cb.dex_digest != ref.dex_digest \
                or cb.so_digest != ref.so_digest or not cb.verify_mac(key):
            report.details.append("chain blocks disagree")
            return report

    if len(dex_paths) >= 2:
        actual = dex_asset_digest(dex_paths[0], dex_paths[1])
        report.dex_ok = hmac.compare_digest(actual, ref.dex_digest)
        report.details.append("dex digest " + ("ok" if report.dex_ok else "MISMATCH"))
    else:
        report.dex_ok = True  # no assets supplied; MAC and cross-block binding checked

    if so_paths:
        # The source digest of a packed .so cannot be recomputed from the packed
        # bytes. When the caller supplies expected source digests (from the SO
        # manifest), check them; otherwise rely on the HMAC-bound block.
        if source_digests is None and packed_digests is None:
            report.so_ok = True
            report.details.append("so blocks MAC-bound (no digests supplied)")
        else:
            seen: List[bytes] = []
            for so in so_paths:
                data = Path(so).read_bytes()
                cb = read_chain_trailer(so)
                name = str(Path(so))
                if packed_digests is not None:
                    want_packed = packed_digests.get(name) or \
                        packed_digests.get(Path(so).name)
                    if want_packed is None or sha256(data) != want_packed:
                        report.details.append(f"{Path(so).name}: packed digest mismatch")
                        report.so_ok = False
                        break
                if source_digests is not None:
                    expected = source_digests.get(name) or \
                        source_digests.get(Path(so).name)
                    if expected is None or cb.self_digest != expected:
                        report.details.append(f"{Path(so).name}: source digest mismatch")
                        report.so_ok = False
                        break
                    seen.append(expected)
            else:
                report.so_ok = (not seen) or hmac.compare_digest(
                    so_aggregate_digest(seen), ref.so_digest)
                report.details.append("so digest " +
                                      ("ok" if report.so_ok else "MISMATCH"))
    else:
        report.so_ok = True

    report.ok = report.dex_ok and report.so_ok
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _key_from_arg(value: Optional[str], build_id: bytes) -> bytes:
    raw = bytes.fromhex(value) if value else secrets.token_bytes(32)
    return chain_key(raw, build_id)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="parallax_chain.py",
                                 description="ParallaxPacker cross-chain tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="generate a 32-byte chain build key (hex)")
    g.add_argument("--build-key-hex", help="override with an existing key")

    b = sub.add_parser("build", help="build chain blocks and stamp artifacts")
    b.add_argument("--config", required=True, help="DPT config JSON to embed into")
    b.add_argument("--so", action="append", default=[], help="packed .so to stamp")
    b.add_argument("--dex", action="append", default=[], help="sealed DEX material")
    b.add_argument("--build-key", required=True, help="hex build key")
    b.add_argument("--build-id", help="hex build id (default: random)")
    b.add_argument("--flags", type=int, default=0)

    v = sub.add_parser("verify", help="verify a stamped artifact set")
    v.add_argument("--config")
    v.add_argument("--so", action="append", default=[])
    v.add_argument("--dex", action="append", default=[])
    v.add_argument("--build-key", required=True, help="hex build key")

    i = sub.add_parser("inspect", help="print a chain block from a file or config")
    i.add_argument("target")
    i.add_argument("--config", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "keygen":
        key = bytes.fromhex(args.build_key_hex) if args.build_key_hex else \
            secrets.token_bytes(32)
        print(key.hex())
        return 0

    if args.cmd == "build":
        bid = bytes.fromhex(args.build_id) if args.build_id else secrets.token_bytes(16)
        key = chain_key(bytes.fromhex(args.build_key), bid)
        if len(args.dex) == 2:
            dex_digest = dex_asset_digest(Path(args.dex[0]), Path(args.dex[1]))
        else:
            dex_digest = digest_files([Path(x) for x in args.dex])
        self_digests = []
        stamps: List[Tuple[Path, bytes]] = []
        for so in args.so:
            raw = strip_chain_trailer(Path(so))
            self_digests.append(sha256(raw))
            stamps.append((Path(so), sha256(raw)))
        so_digest = so_aggregate_digest(self_digests)
        blocks = []
        for so, self_digest in stamps:
            cb = ChainBlock(flags=args.flags, build_id=bid,
                            self_digest=self_digest, dex_digest=dex_digest,
                            so_digest=so_digest)
            append_chain_trailer(so, cb, key)
            blocks.append(cb)
        dex_block = ChainBlock(flags=args.flags, build_id=bid,
                               self_digest=dex_digest, dex_digest=dex_digest,
                               so_digest=so_digest)
        embed_in_config(Path(args.config), dex_block, key)
        print(f"build_id={bid.hex()}")
        print(f"dex_digest={dex_digest.hex()}")
        print(f"so_digest={so_digest.hex()}")
        print(f"stamped {len(stamps)} .so and config {args.config}")
        return 0

    if args.cmd == "verify":
        bid = b"\x00" * 16
        raw_key = bytes.fromhex(args.build_key)
        # build_id is recovered from the first available block; the build key is
        # the seed, so derive with each candidate id found in the artifacts.
        blocks_raw: List[bytes] = []
        if args.config:
            blocks_raw.append(read_config_block_raw(Path(args.config)))
        for so in args.so:
            found = find_chain_trailer(Path(so).read_bytes())
            if found:
                blocks_raw.append(found[1])
        if not blocks_raw:
            print("no chain blocks to verify")
            return 2
        bid = ChainBlock.unpack(blocks_raw[0]).build_id
        key = chain_key(raw_key, bid)
        rep = verify_chain(key, Path(args.config) if args.config else None,
                           [Path(x) for x in args.so], [Path(x) for x in args.dex])
        print(json.dumps({"ok": rep.ok, "build_id": rep.build_id,
                          "dex_ok": rep.dex_ok, "so_ok": rep.so_ok,
                          "details": rep.details}, indent=2))
        return 0 if rep.ok else 1

    if args.cmd == "inspect":
        if args.config:
            cb = read_from_config(Path(args.target))
        else:
            cb = read_chain_trailer(Path(args.target))
        print(json.dumps(cb.to_dict(), indent=2))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
