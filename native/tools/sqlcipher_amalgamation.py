"""Generate development-only dependency inputs; no package installation or database access."""
import argparse
import hashlib
import pathlib
import shutil
import subprocess
import tarfile
import tempfile

COMMIT = "367f8d64f4252a7c1dd478a56ebe4b31c66b1867"
SHA256 = "d8f55dc37dcb76d23f0ee68c279a34929e152e3593cf61f01333c08478c0e5a2"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=pathlib.Path)
    p.add_argument("output", type=pathlib.Path)
    args = p.parse_args()
    with args.archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SHA256:
            p.error("unexpected SQLCipher 4.21.0 source archive")
    # Upstream configure rejects spaces in its source pathname. This scratch
    # tree contains only verified third-party release sources, never Sealed data.
    with tempfile.TemporaryDirectory() as d:
        with tarfile.open(args.archive) as tar:
            tar.extractall(d, filter="data")
        src = pathlib.Path(d) / ("sqlcipher-sqlcipher-" + COMMIT[:7])
        subprocess.run(["./configure", "--with-tempstore=yes", "--disable-shared", "--disable-tcl"],
                       cwd=src, check=True)
        subprocess.run(["make", "-j3", "sqlite3.c"], cwd=src, check=True)
        args.output.mkdir(parents=True, exist_ok=True)
        for name in ("sqlite3.c", "sqlite3.h", "LICENSE.md"):
            shutil.copyfile(src / name, args.output / name)


if __name__ == "__main__":
    main()
