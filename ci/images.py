#!/usr/bin/env python3
"""Refuse a Dockerfile whose base images can change or whose container runs as root.

  images.py REPOSITORY...
"""
import pathlib
import re
import sys

BANKING = pathlib.Path(__file__).resolve().parents[2]


def problems(text):
    found, stages, user = [], set(), None
    for line in re.sub(r"\\\n", " ", text).splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0].upper() == "FROM":
            words = [word for word in words if not word.startswith("--")]
            if words[1] not in stages and words[1] != "scratch" and not re.search(r"@sha256:[0-9a-f]{64}$", words[1]):
                found.append(f"{words[1]} is not pinned by its digest")
            if len(words) == 4:
                stages.add(words[3])
            user = None
        elif words[0].upper() == "USER":
            user = words[1]
    # A name could be root in disguise, and Kubernetes cannot check it before the start.
    if not re.fullmatch(r"[1-9][0-9]*(:[0-9]+)?", user or ""):
        found.append("the last stage needs USER with a numeric ID other than 0")
    return found


def main(names):
    if not names:
        raise SystemExit(__doc__)
    failed = False
    for name in names:
        for file in sorted((BANKING / name).glob("Dockerfile*")):
            if file.suffix != ".dockerignore":
                for problem in problems(file.read_text()):
                    print(f"{name}/{file.name}: {problem}")
                    failed = True
    return not failed


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1:]) else 1)
