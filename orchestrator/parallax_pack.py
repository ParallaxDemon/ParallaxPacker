#!/usr/bin/env python3
# language: Python 3, file: orchestrator/parallax_pack.py
# ParallaxPacker — one build that packs DEX and native .so and binds both with
# a signed cross-verification chain. Pure stdlib; DPT and LibPacker stay intact
# as subsystems and are driven as tools.
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import parallax_chain as chain  # noqa: E402

DEFAULT_DEX_JAR = ROOT / "dex-protector" / "executable" / "parallax.jar"
DEFAULT_SO_PACKER = ROOT / "so-protector" / "parallax_linux"
DEFAULT_SO_FRONTEND = ROOT / "so-protector" / "scripts" / "parallax_ultra.py"
DEFAULT_KEYSTORE = Path("/storage/emulated/0/MT2/keystore/PARALLAX FATHER.jks")
SO_MANIFEST = "assets/parallax_chain_so_manifest.json"


def run(cmd: Sequence[str], env: Optional[Dict[str, str]] = None,
        check: bool = True) -> subprocess.CompletedProcess:
    e = os.environ.copy()
    if env:
        e.update(env)
    proc = subprocess.run([str(x) for x in cmd], text=True, env=e,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): "
                           f"{' '.join(str(x) for x in cmd)}\n{proc.stdout[-8000:]}")
    return proc


def sha256_file(path: Path) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def apk_lib_entries(apk: Path, all_abi: bool) -> List[str]:
    with zipfile.ZipFile(apk) as z:
        names = [n for n in z.namelist()
                 if n.startswith("lib/") and n.endswith(".so")]
    if not all_abi:
        names = [n for n in names if n.startswith("lib/arm64-v8a/")]
    return sorted(names)


def extract_apk(apk: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk) as z:
        z.extractall(dest)


def repack_apk(src_dir: Path, out_apk: Path) -> None:
    files = sorted(p for p in src_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(out_apk, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in files:
            z.write(f, f.relative_to(src_dir).as_posix())


def write_so_manifest(work: Path, libs: List[dict]) -> None:
    target = work / SO_MANIFEST
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({
        "schema": "parallax-chain-so-v1",
        "libs": sorted(libs, key=lambda x: x["path"]),
    }, sort_keys=True, separators=(",", ":")))


def run_dex_stage(args: argparse.Namespace, work: Path, build_id: bytes,
                  so_digest: bytes) -> Path:
    jar = Path(args.dex_jar).resolve(strict=True)
    out = work / "dex.apk"
    env = {
        "PARALLAX_CHAIN_BUILD_KEY": args.chain_key.lower(),
        "PARALLAX_CHAIN_BUILD_ID": build_id.hex(),
        "PARALLAX_CHAIN_SO_DIGEST": so_digest.hex(),
    }
    run(["java", "-jar", str(jar), "-f", str(Path(args.input).resolve(strict=True)),
         "-o", str(out), "--no-sign"], env=env)
    if not out.is_file():
        raise RuntimeError("DPT stage produced no APK")
    return out


def run_so_stage(args: argparse.Namespace, work: Path, build_id: bytes,
                 dex_digest: bytes, so_digest: bytes,
                 source_digests: Dict[str, bytes]) -> List[dict]:
    frontend = Path(args.so_frontend).resolve(strict=True)
    packer = Path(args.so_packer).resolve(strict=True)
    manifest = []
    for path, src_digest in source_digests.items():
        src = work / path
        dst = work / ("packed_" + Path(path).name)
        if dst.exists():
            dst.unlink()
        block = chain.ChainBlock(flags=args.flags, build_id=build_id,
                                 self_digest=src_digest, dex_digest=dex_digest,
                                 so_digest=so_digest)
        block_hex = block.pack(chain.chain_key(
            bytes.fromhex(args.chain_key), build_id)).hex()
        run([sys.executable, str(frontend), "protect", str(src), str(dst),
             "--packer", str(packer), "--unsigned-dev", "--no-preserve-size",
             "--chain-block", block_hex])
        # Validate the LibPacker artifact before our own trailer changes its
        # bytes (the protector manifest hashes the pre-trailer file).
        run([sys.executable, str(frontend), "verify", str(dst)])
        # The file trailer lets the DEX shell find and verify the same block
        # inside the final APK; the overlay copy is what the stub verifies.
        chain.append_chain_trailer(dst, block,
                                   chain.chain_key(bytes.fromhex(args.chain_key),
                                                   build_id))
        packed_digest = sha256_file(dst)
        dst.replace(src)
        manifest.append({
            "path": path,
            "source_sha256": src_digest.hex(),
            "packed_sha256": packed_digest.hex(),
        })
        print(f"  packed {path}: {src_digest.hex()[:12]} -> "
              f"{packed_digest.hex()[:12]}")
    return manifest


def compute_dex_digest(work: Path) -> bytes:
    code = work / "assets" / "Parallax.love"
    dexes = work / "assets" / "i11111i111.zip"
    if not code.is_file() or not dexes.is_file():
        raise RuntimeError("DPT stage did not produce protected DEX assets")
    joined = sha256_file(code) + sha256_file(dexes)
    return hashlib.sha256(joined).digest()


def sign_apk(args: argparse.Namespace, unsigned: Path, final: Path) -> None:
    if args.no_sign:
        shutil.copyfile(unsigned, final)
        return
    keystore = Path(args.keystore).resolve(strict=True)
    cmd = ["apksigner", "sign",
           "--ks", str(keystore),
           "--ks-key-alias", args.key_alias,
           "--ks-pass", f"pass:{args.store_pass}",
           "--key-pass", f"pass:{args.key_pass}",
           "--out", str(final), str(unsigned)]
    run(cmd)
    run(["apksigner", "verify", "--print-certs", str(final)])


def cmd_protect(args: argparse.Namespace) -> int:
    build_id = bytes.fromhex(args.build_id) if args.build_id else secrets.token_bytes(16)
    chain_seed = bytes.fromhex(args.chain_key.lower())
    if len(chain_seed) < 16:
        raise RuntimeError("--chain-key must be at least 16 bytes of hex")
    work = Path(args.work_dir).resolve() if args.work_dir else \
        Path(os.environ.get("TMPDIR", "/tmp")) / f"parallax-pack-{secrets.token_hex(6)}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    print("[1/6] source native libraries")
    with zipfile.ZipFile(Path(args.input).resolve(strict=True)) as z:
        source_digests = {p: hashlib.sha256(z.read(p)).digest()
                          for p in apk_lib_entries(Path(args.input), args.all_abi)}
    so_digest = chain.so_aggregate_digest(source_digests.values())
    print(f"  {len(source_digests)} libs, so_digest={so_digest.hex()}")

    print("[2/6] DEX protection (ParallaxDPT)")
    dex_apk = run_dex_stage(args, work, build_id, so_digest)

    print("[3/6] protected DEX digest")
    extract_apk(dex_apk, work / "tree")
    tree = work / "tree"
    dex_digest = compute_dex_digest(tree)
    print(f"  dex_digest={dex_digest.hex()}")

    print("[4/6] native .so protection + chain stamping (ParallaxLibPacker)")
    manifest = run_so_stage(args, tree, build_id, dex_digest, so_digest,
                            {p: source_digests[p] for p in source_digests})
    write_so_manifest(tree, manifest)

    print("[5/6] repack + align")
    unsigned = work / "unsigned.apk"
    repack_apk(tree, unsigned)
    aligned = work / "aligned.apk"
    run(["zipalign", "-f", "4", str(unsigned), str(aligned)])

    print("[6/6] sign")
    sign_apk(args, aligned, Path(args.output).resolve())
    out = Path(args.output).resolve()
    print(f"OUTPUT {out}")
    print(f"SHA256 {sha256_file(out).hex()}")
    print(f"BUILD_ID {build_id.hex()}")
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    key = secrets.token_bytes(32)
    print(key.hex())
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    apk = Path(args.apk).resolve(strict=True)
    key = chain.chain_key(bytes.fromhex(args.chain_key),
                          bytes.fromhex(args.build_id))
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        if chain.ASSET_NAME not in names and SO_MANIFEST not in names:
            raise RuntimeError("no ParallaxPacker chain artifacts in APK")
        report = chain.VerifyReport(ok=True, build_id=args.build_id)
        so_digests = []
        manifest = json.loads(z.read(SO_MANIFEST)) if SO_MANIFEST in names else {"libs": []}
        for lib in manifest.get("libs", []):
            data = z.read(lib["path"])
            found = chain.find_chain_trailer(data)
            if not found:
                report.ok = False
                report.details.append(f"{lib['path']}: no chain trailer")
                continue
            block = chain.ChainBlock.unpack(found[1])
            if not block.verify_mac(key) or block.build_id.hex() != args.build_id:
                report.ok = False
                report.details.append(f"{lib['path']}: chain HMAC/build id mismatch")
                continue
            if hashlib.sha256(data[:found[0]]).hexdigest() != lib.get("packed_sha256"):
                report.ok = False
                report.details.append(f"{lib['path']}: packed digest mismatch")
            so_digests.append(bytes.fromhex(lib["source_sha256"]))
        dex_files = [n for n in ("assets/Parallax.love", "assets/i11111i111.zip")
                     if n in names]
        if len(dex_files) != 2:
            raise RuntimeError("protected DEX assets missing from APK")
        joined = b"".join(hashlib.sha256(z.read(n)).digest() for n in dex_files)
        dex_digest = hashlib.sha256(joined).digest()
        blocks_ok = all(
            chain.ChainBlock.unpack(chain.find_chain_trailer(z.read(l["path"]))[1])
            .dex_digest == dex_digest for l in manifest.get("libs", [])
            if chain.find_chain_trailer(z.read(l["path"])))
        report.ok = report.ok and blocks_ok
        if so_digests:
            agg = chain.so_aggregate_digest(so_digests)
            first = chain.ChainBlock.unpack(
                chain.find_chain_trailer(z.read(manifest["libs"][0]["path"]))[1])
            report.ok = report.ok and agg == first.so_digest
        report.details.append(f"dex_digest={dex_digest.hex()}")
        print(json.dumps({"ok": report.ok, "build_id": report.build_id,
                          "details": report.details}, indent=2))
        return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="parallax_pack.py",
                                 description="ParallaxPacker unified DEX + SO packer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen", help="generate a 32-byte chain build key")
    p = sub.add_parser("protect", help="pack an APK's DEX and .so with a cross chain")
    p.add_argument("input")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--chain-key", default=os.environ.get("PARALLAX_CHAIN_BUILD_KEY"),
                   help="hex chain build key (or env PARALLAX_CHAIN_BUILD_KEY)")
    p.add_argument("--build-id", help="hex 16-byte build id (default random)")
    p.add_argument("--flags", type=int, default=0)
    p.add_argument("--dex-jar", default=str(DEFAULT_DEX_JAR))
    p.add_argument("--so-packer", default=str(DEFAULT_SO_PACKER))
    p.add_argument("--so-frontend", default=str(DEFAULT_SO_FRONTEND))
    p.add_argument("--keystore", default=str(DEFAULT_KEYSTORE))
    p.add_argument("--key-alias", default="PARALLAX FATHER")
    p.add_argument("--store-pass", default="PARALLAX FATHER")
    p.add_argument("--key-pass", default="PARALLAX FATHER")
    p.add_argument("--no-sign", action="store_true")
    p.add_argument("--all-abi", action="store_true")
    p.add_argument("--work-dir")
    v = sub.add_parser("verify", help="verify a packed APK's cross chain")
    v.add_argument("apk")
    v.add_argument("--chain-key", required=True)
    v.add_argument("--build-id", required=True)
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "keygen":
        return cmd_keygen(args)
    if args.cmd == "protect":
        if not args.chain_key:
            raise RuntimeError("chain key required: --chain-key or PARALLAX_CHAIN_BUILD_KEY")
        return cmd_protect(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
