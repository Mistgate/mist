"""Build the committed Mist RC with Go and the Python standard library."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
GO = "go1.27.5"
TARGETS = {
    "windows-amd64": ("mist-bench", "mist-soak", "mist-memory"),
    "linux-amd64": ("mist-bench", "mist-soak"),
    "linux-arm64": ("mist-bench", "mist-soak"),
    "darwin-amd64": ("mist-bench", "mist-soak"),
    "darwin-arm64": ("mist-bench", "mist-soak"),
}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def release_version(source, tag):
    match = re.search(rb'^const Version = "(v[0-9]+\.[0-9]+\.[0-9]+-rc\.[1-9][0-9]*)"$',
                      source, re.MULTILINE)
    if not match:
        raise ValueError("version.go must declare a release candidate")
    version = match[1].decode("ascii")
    if tag and tag != version:
        raise ValueError(f"Git tag {tag} differs from {version}")
    return version


def source_tree(revision):
    # Use the actual Git blobs even on a Windows checkout with autocrlf.
    files = {}
    data = git("-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=zip", revision)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            path = PurePosixPath(info.filename)
            if (path.is_absolute() or ".." in path.parts or "\\" in info.filename
                    or ":" in info.filename or stat.S_ISLNK(info.external_attr >> 16)):
                raise ValueError(f"unsupported archive entry {path}")
            files[str(path)] = (archive.read(info), bool(info.external_attr >> 16 & 0o111))
    return files


def write_zip(path, files):
    with zipfile.ZipFile(path, "x") as archive:
        for name, (body, executable) in sorted(files.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
            archive.writestr(info, body, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise ValueError(f"bad CRC in {path.name}")


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build(files, revision, version, output):
    output.mkdir()
    prefix = f"mist-{version}"
    # A new empty directory ensures ignored files and local Go workspaces
    # cannot affect the source distribution or any diagnostic executable.
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "src"
        for name, (body, _) in files.items():
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
        env = dict(os.environ, GOENV="off", GOWORK="off", GOFLAGS="", GOEXPERIMENT="",
                   CGO_ENABLED="0", GOAMD64="v1", GOARM64="v8.0", GOPROXY="off")
        actual = subprocess.check_output(["go", "env", "GOVERSION"], cwd=source, env=env,
                                         text=True).strip()
        if actual != GO:
            raise ValueError(f"expected {GO}, got {actual}")
        write_zip(output / f"{prefix}-source.zip",
                  {f"{prefix}/{name}": item for name, item in files.items()})
        for target, tools in TARGETS.items():
            env["GOOS"], env["GOARCH"] = target.split("-")
            suffix = ".exe" if env["GOOS"] == "windows" else ""
            package = {"LICENSE": files["LICENSE"], "README.md": files["docs/rc-tools.md"]}
            package["BUILD.json"] = (json.dumps({
                "commit": revision, "go": GO, "target": target, "version": version,
                "commands": list(tools), "source": f"{prefix}-source.zip",
            }, indent=2, sort_keys=True).encode() + b"\n", False)
            for tool in tools:
                dest = Path(work) / target / (tool + suffix)
                dest.parent.mkdir(exist_ok=True)
                subprocess.run(["go", "build", "-mod=readonly", "-trimpath",
                                "-buildvcs=false", "-ldflags=-buildid=", "-o", str(dest),
                                "./cmd/" + tool], check=True, cwd=source, env=env)
                package["bin/" + dest.name] = (dest.read_bytes(), True)
            write_zip(output / f"{prefix}-tools-{target}.zip", package)
            print("Built", target, flush=True)
    sums = "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(output.glob("*.zip")))
    (output / "SHA256SUMS").write_bytes(sums.encode("ascii"))
    return sums


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory for release assets")
    parser.add_argument("--tag", help="require an exact match to the Git tag")
    parser.add_argument("--verify-rebuild", action="store_true", help="repeat and compare every archive")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("output already exists, choose a new directory")
    if git("status", "--porcelain", "--untracked-files=no").strip():
        parser.error("tracked changes present, build from a clean checkout")
    revision = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    files = source_tree(revision)
    version = release_version(files["version.go"][0], args.tag)
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        first = Path(temp) / "first"
        sums = build(files, revision, version, first)
        if args.verify_rebuild:
            again = build(files, revision, version, Path(temp) / "second")
            if again != sums:
                raise RuntimeError("repeated builds differ")
        first.rename(output)
    print(f"{version} {revision}\n{sums}")


if __name__ == "__main__":
    main()
