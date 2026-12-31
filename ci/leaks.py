#!/usr/bin/env python3
"""Find private keys and local settings in files and inside archives. Values are never printed.

  leaks.py PATH...    repositories, folders or archives
"""
import io
import pathlib
import re
import sys
import tarfile
import zipfile

SKIPPED = {".git", "node_modules", "target", "dist", ".local", "__pycache__"}
KEY = re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{40}")
STORE = re.compile(r"\.(p12|pfx|jks|keystore)$", re.I)
# Ignored by git, so in a checkout they are nobody's business, but an archive carries them away.
LOCAL = re.compile(r"(^|/)(\.local/.*(\.json|\.sql|\.key)|\.env(\.(?!example$)[^/]+)?)$")
ARCHIVE = re.compile(r"\.(tgz|tar|tar\.gz|zip|jar)$", re.I)
LARGEST = 1024 * 1024 * 1024
DEPTH = 3


def content(name, data, inside, depth=0):
    """Yields (name, reason) for one file."""
    if name.rsplit("/", 1)[-1].startswith("._"):
        # File attributes that macOS adds to archives under the name of the file.
        return
    if data is None:
        # Not checked, which is not the same as clean.
        yield name, "too large to check"
        return
    if ARCHIVE.search(name):
        # An archive that is too deep or broken was not checked, which is not the same as clean.
        if depth == DEPTH:
            yield name, "archives are nested too deeply to check"
            return
        try:
            for inner, inner_data in members(data):
                for found, reason in content(inner, inner_data, True, depth + 1):
                    yield f"{name}!{found}", reason
        except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError, RuntimeError) as broken:
            yield name, f"cannot be read ({type(broken).__name__})"
        return
    if KEY.search(data):
        yield name, "private key"
    elif STORE.search(name):
        yield name, "key store"
    elif inside and LOCAL.search(name):
        yield name, "local settings"


def members(data):
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for item in archive.infolist():
                if not item.is_dir():
                    yield item.filename, archive.read(item) if item.file_size <= LARGEST else None
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for item in archive:
                if item.isfile():
                    yield item.name, archive.extractfile(item).read() if item.size <= LARGEST else None


def files(path):
    if path.is_file():
        yield path
        return
    for item in sorted(path.iterdir()):
        if item.is_symlink():
            continue
        if item.is_dir():
            if item.name not in SKIPPED:
                yield from files(item)
        elif item.is_file():
            yield item


def scan(paths):
    return [(name, reason) for path in paths for file in files(path) for name, reason in content(str(file), file.read_bytes() if file.stat().st_size <= LARGEST else None, False)]


def main(arguments):
    paths = [pathlib.Path(argument) for argument in arguments]
    if not paths or (missing := [str(path) for path in paths if not path.exists()]):
        raise SystemExit(f"Not found: {', '.join(missing)}" if paths else __doc__)
    found = scan(paths)
    for name, reason in found:
        print(f"{name}: {reason}")
    print(f"{len(found)} files with secrets" if found else "No secrets found")
    return not found


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1:]) else 1)
