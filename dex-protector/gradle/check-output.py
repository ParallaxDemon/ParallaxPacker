"""Verify the released shell package and CLI archive, without executing either."""
from pathlib import Path
from subprocess import check_output
from zipfile import ZipFile
from tempfile import TemporaryDirectory

with ZipFile("executable/parallax.jar") as cli:
    if any(name.lower().endswith((".jks", ".keystore", ".p12")) for name in cli.namelist()):
        raise SystemExit("Unexpected signing material in CLI")

apk, = Path("shell/build/outputs/apk/release").glob("*.apk")
abis = {"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}
with ZipFile(apk) as package, TemporaryDirectory() as temp:
    if b"Lcom/parallax/parallax/AppData;" not in package.read("classes.dex"):
        raise SystemExit("Missing release AppData API")
    for abi in sorted(abis):
        lib = Path(temp) / "shell.so"
        lib.write_bytes(package.read(f"lib/{abi}/ParallaxLover.so"))
        headers = check_output(["readelf", "-lW", lib], text=True)
        alignments = [int(line.split()[-1], 16) for line in headers.splitlines()
                      if line.strip().startswith("LOAD ")]
        if not alignments or min(alignments) < 16384:
            raise SystemExit(f"{abi}: invalid PT_LOAD alignment")
        print(f"{abi}: PT_LOAD alignments {alignments}")
