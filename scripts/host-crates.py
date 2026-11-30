#!/usr/bin/env python3
# Crates run on the build host for the phone library: every procedural macro of the phone tree and
# everything under it (Otaku D-423: a platform restriction of an advisory never exempts them, the
# Linux runner being x86_64). Reads, on standard input,
#   cargo tree --locked -p matrix-sdk-crypto-ffi --target <target> -e normal --no-dedupe \
#     --prefix depth --format '{p}'
# and prints "<crate> v<version>" lines. Any unexpected line fails. Standard library only.
import re
import sys

LINE = re.compile(r"^(\d+)([^ ]+ v[^ ]+)( .*)?$")


def main():
    crates = set()
    macro_depth = None
    lines = 0
    for raw in sys.stdin:
        line = raw.rstrip("\n")
        if not line:
            continue
        match = LINE.match(line)
        if not match:
            raise SystemExit(f"::error::unexpected cargo tree line: {line!r}")
        lines += 1
        depth, crate, rest = int(match[1]), match[2], match[3] or ""
        if macro_depth is not None and depth <= macro_depth:
            macro_depth = None
        if macro_depth is None and "(proc-macro)" in rest:
            macro_depth = depth
        if macro_depth is not None:
            crates.add(crate)
    if lines == 0:
        raise SystemExit("::error::empty cargo tree")
    for crate in sorted(crates):
        print(crate)


main()
