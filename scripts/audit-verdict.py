#!/usr/bin/env python3
# Verdict of `cargo audit --json` for the release (Otaku ADR-0034 §3 and §9.4, D-423). Fails on:
# - a vulnerability of a crate linked for the phone (linked-crates.txt: union of the cargo trees
#   of every shipped target), unless its advisory explicitly restricts itself to architectures, or
#   to operating systems, that no shipped target has (`affected.arch`, `affected.os`);
# - an `unsound` or `yanked` warning on such a crate, same platform rule, unless it is written in
#   the exception list (scripts/audit-exceptions.txt, reviewed by Kurapika and Killua);
# - an unreadable report, a report produced with a filter (ignore, target, severity), a malformed
#   `affected`, an unknown shipped target, or cargo audit failing without reporting a vulnerability.
# Fail closed: no information (`affected` null or absent, empty `arch` and `os`) means every
# platform; a name not listed below as foreign means "may be ours". Only the exact names of
# FOREIGN_ARCHES and FOREIGN_OSES exempt. `affected.functions` never exempts.
# Exempted findings are printed for review. Unlinked crates and `unmaintained`: printed only.
# A crate run on the build host (host-crates.txt: procedural macros of the phone tree and what they
# use, scripts/host-crates.py) is never exempted by platform: the Linux runner is x86_64.
# Usage: audit-verdict.py <cargo-audit.json> <linked-crates.txt> <exit status> <exceptions file>
#        <host-crates.txt> <target>... (targets: TARGETS and IOS_TARGET of UPSTREAM.env)
# Standard library only.
import json
import sys

# Shipped targets and their Rust cfg values (target_arch, target_os). Never x86_64, never a
# simulator (D-227, ADR-0039 §2): any other target fails the verdict until reviewed here.
SHIPPED_TARGETS = {
    "aarch64-linux-android": ("aarch64", "android"),
    "armv7-linux-androideabi": ("arm", "android"),
    "aarch64-apple-ios": ("aarch64", "ios"),
}
# Values of target_arch (RustSec spelling) that may exempt: no shipped target is built for them.
FOREIGN_ARCHES = frozenset({
    "x86", "x86_64", "wasm32", "wasm64", "mips", "mips64", "powerpc", "powerpc64",
    "riscv32", "riscv64", "s390x", "sparc", "sparc64", "loongarch64",
})
# Values of target_os that may exempt. Never "linux" (code shared with Android) nor an Apple
# system (code shared with iOS): an advisory naming them blocks.
FOREIGN_OSES = frozenset({
    "windows", "freebsd", "netbsd", "openbsd", "dragonfly", "solaris", "illumos", "redox",
    "fuchsia", "wasi", "emscripten", "haiku",
})
# Systems whose code a shipped system may share (cfg families): never foreign.
OS_FAMILY = {
    "android": {"android", "linux"},
    "ios": {"ios", "macos", "tvos", "watchos", "visionos"},
}


class Malformed(Exception):
    pass


def check_targets(targets):
    if not targets:
        raise SystemExit("::error::no shipped target given to the audit verdict")
    for target in targets:
        if target not in SHIPPED_TARGETS:
            raise SystemExit(f"::error::target {target} is not a reviewed shipped target")
        arch, system = SHIPPED_TARGETS[target]
        if arch in FOREIGN_ARCHES or OS_FAMILY[system] & FOREIGN_OSES:
            raise SystemExit(f"::error::target {target} is listed as foreign")


def check_settings(report):
    settings = report["settings"]
    if not isinstance(settings, dict):
        raise TypeError("settings")
    for key in ("ignore", "target_arch", "target_os"):
        if settings.get(key):
            raise SystemExit(f"::error::cargo audit ran with a filter ({key}): run it without")
    if settings.get("severity") is not None:
        raise SystemExit("::error::cargo audit ran with a severity filter: run it without")


def names(affected, key):
    value = affected.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise Malformed(key)
    return value


def foreign_platform(finding):
    """Why the advisory excludes every shipped target, or None when it may touch one."""
    affected = finding.get("affected")
    if affected is None:
        return None
    if not isinstance(affected, dict):
        raise Malformed("affected")
    arches = names(affected, "arch")
    systems = names(affected, "os")
    if arches and all(arch in FOREIGN_ARCHES for arch in arches):
        return f"arch {','.join(arches)} only"
    if systems and all(system in FOREIGN_OSES for system in systems):
        return f"os {','.join(systems)} only"
    return None


def platform_verdict(finding, label, host_run):
    """(blocks, note) for a finding on a linked crate."""
    if host_run:
        return True, ""
    try:
        reason = foreign_platform(finding)
    except Malformed as error:
        print(f"::error::{label}: malformed affected.{error} (treated as every platform)")
        return True, ""
    if reason is None:
        return True, ""
    return False, f"{reason}, not built for the shipped targets"


def main():
    report_path, linked_path, status, exceptions_path = (
        sys.argv[1],
        sys.argv[2],
        int(sys.argv[3]),
        sys.argv[4],
    )
    host_path = sys.argv[5]
    targets = sys.argv[6:]
    check_targets(targets)
    with open(host_path, encoding="utf-8") as f:
        host = {line.strip() for line in f if line.strip()}
    with open(linked_path, encoding="utf-8") as f:
        linked = {line.strip() for line in f if line.strip()}
    # One exception per line: "<advisory id or yanked> <crate> v<version>"; "#" starts a comment.
    with open(exceptions_path, encoding="utf-8") as f:
        exceptions = {
            " ".join(line.split("#", 1)[0].split())
            for line in f
            if line.split("#", 1)[0].strip()
        }
    try:
        with open(report_path, encoding="utf-8") as f:
            report = json.load(f)
        check_settings(report)
        found = report["vulnerabilities"]["list"]
        if not isinstance(found, list):
            raise TypeError("list")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"::error::unreadable cargo audit report ({type(error).__name__})")

    blocking = []
    exempted = []
    for entry in found:
        package = entry["package"]
        name_version = f"{package['name']} v{package['version']}"
        advisory = entry["advisory"]["id"]
        if name_version not in linked:
            print(f"::warning::{advisory}: {name_version} (in Cargo.lock, not linked for the phone)")
            continue
        blocks, note = platform_verdict(entry, f"{advisory} {name_version}", name_version in host)
        if blocks:
            blocking.append(f"{advisory} {name_version}")
            print(f"::error::{advisory}: {name_version} is linked for the phone")
        else:
            exempted.append(f"{advisory} {name_version}")
            print(f"::warning::{advisory}: {name_version} is linked for the phone ({note})")
    for kind, warnings in sorted((report.get("warnings") or {}).items()):
        for warning in warnings or []:
            package = warning.get("package") or {}
            advisory = (warning.get("advisory") or {}).get("id") or kind
            name_version = f"{package.get('name')} v{package.get('version')}"
            is_linked = name_version in linked
            excepted = f"{advisory} {name_version}" in exceptions
            if kind in ("unsound", "yanked") and is_linked and not excepted:
                blocks, note = platform_verdict(
                    warning, f"{kind} {advisory} {name_version}", name_version in host
                )
                if blocks:
                    blocking.append(f"{kind} {advisory} {name_version}")
                    print(f"::error::{kind} {advisory}: {name_version} is linked for the phone")
                else:
                    exempted.append(f"{kind} {advisory} {name_version}")
                    print(f"::warning::{kind} {advisory}: {name_version} is linked ({note})")
                continue
            where = "linked" if is_linked else "not linked"
            note = ", listed exception" if excepted else ""
            print(f"::warning::{kind} {advisory}: {name_version} ({where} for the phone{note})")
    if exempted:
        print(f"exempted by platform, for review: {'; '.join(exempted)}")
    if blocking:
        raise SystemExit(f"{len(blocking)} blocking finding(s) on crates linked for the phone")
    if status != 0 and not found:
        raise SystemExit("::error::cargo audit failed without reporting a vulnerability")
    print(f"cargo audit: nothing blocking in the {len(linked)} crates linked for the phone "
          f"({' '.join(targets)})")


main()
