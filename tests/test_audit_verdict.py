# Tests of scripts/audit-verdict.py (Otaku ADR-0034 §3, D-423). Standard library only.
# Run: python3 -I -m unittest discover -s tests -p 'test_*.py'  (from the repository root)
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "audit-verdict.py")
TARGETS = ["aarch64-linux-android", "armv7-linux-androideabi", "aarch64-apple-ios"]
LINKED = "curve25519-dalek v5.0.0\nvodozemac v0.11.2\n"
SETTINGS = {"target_arch": [], "target_os": [], "severity": None, "ignore": [],
            "informational_warnings": ["unmaintained", "unsound", "notice"]}


def vuln(affected, name="curve25519-dalek", version="5.0.0", ident="RUSTSEC-2026-0620", drop=False):
    entry = {"advisory": {"id": ident}, "package": {"name": name, "version": version},
             "versions": {"patched": [">=5.1.0"], "unaffected": []}, "affected": affected}
    if drop:
        del entry["affected"]
    return entry


def report(vulns=(), warnings=None, settings=SETTINGS):
    return {"settings": copy.deepcopy(settings), "database": {}, "lockfile": {},
            "vulnerabilities": {"found": bool(vulns), "count": len(vulns), "list": list(vulns)},
            "warnings": warnings or {}}


def aff(arch=(), os_=(), functions=None):
    return {"arch": list(arch), "os": list(os_), "functions": functions or {}}


class Verdict(unittest.TestCase):
    def run_verdict(self, rep, status=None, targets=TARGETS, linked=LINKED, host=""):
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, n) for n in ("audit.json", "linked.txt", "exceptions.txt", "host.txt")]
            with open(paths[0], "w") as f:
                json.dump(rep, f) if not isinstance(rep, str) else f.write(rep)
            with open(paths[1], "w") as f:
                f.write(linked)
            with open(paths[2], "w") as f:
                f.write("# empty\n")
            with open(paths[3], "w") as f:
                f.write(host)
            if status is None:
                status = 1 if not isinstance(rep, str) and rep["vulnerabilities"]["list"] else 0
            return subprocess.run([sys.executable, "-I", SCRIPT, paths[0], paths[1], str(status),
                                   paths[2], paths[3], *targets], capture_output=True, text=True)

    def assertBlocks(self, rep, **kw):
        r = self.run_verdict(rep, **kw)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def assertPasses(self, rep, **kw):
        r = self.run_verdict(rep, **kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    # Always blocking: no platform information.
    def test_affected_null_blocks(self):
        self.assertBlocks(report([vuln(None)]))

    def test_affected_absent_blocks(self):
        self.assertBlocks(report([vuln(None, drop=True)]))

    def test_empty_lists_block_even_with_functions(self):
        self.assertBlocks(report([vuln(aff(functions={"curve25519_dalek::x": ["<5.1.0"]}))]))

    # No longer blocking: RUSTSEC-2026-0620 shape, x86_64 only, still printed.
    def test_x86_64_only_passes_and_is_printed(self):
        r = self.assertPasses(report([vuln(aff(arch=["x86_64"]))]))
        self.assertIn("RUSTSEC-2026-0620", r.stdout)
        self.assertIn("exempted by platform", r.stdout)

    def test_foreign_os_only_passes(self):
        self.assertPasses(report([vuln(aff(os_=["windows"]))]))
        self.assertPasses(report([vuln(aff(arch=["aarch64"], os_=["windows"]))]))

    # Overlap with a shipped target: blocks.
    def test_overlap_blocks(self):
        for arches in (["x86_64", "aarch64"], ["aarch64"], ["arm"]):
            with self.subTest(arches=arches):
                self.assertBlocks(report([vuln(aff(arch=arches))]))
        for systems in (["android"], ["ios"], ["linux"], ["macos"], ["linux", "windows"]):
            with self.subTest(systems=systems):
                self.assertBlocks(report([vuln(aff(os_=systems))]))

    # Ambiguous names: blocks, never the reverse.
    def test_unknown_or_variant_names_block(self):
        for arches in (["armv7"], ["arm64"], ["X86_64"], ["amd64"], ["x86-64"], [" x86_64"], [""]):
            with self.subTest(arches=arches):
                self.assertBlocks(report([vuln(aff(arch=arches))]))
        for systems in (["Windows"], ["unix"], ["androideabi"]):
            with self.subTest(systems=systems):
                self.assertBlocks(report([vuln(aff(os_=systems))]))

    # Malformed: blocks.
    def test_malformed_blocks(self):
        for affected in ("x86_64", ["x86_64"], 1, {"arch": "x86_64"}, {"arch": [None]},
                         {"arch": [["x86_64"]]}, {"arch": ["x86_64"], "os": "windows"}):
            with self.subTest(affected=affected):
                self.assertBlocks(report([vuln(affected)]))

    # A crate run on the build host (x86_64 runner) is never exempted by platform.
    def test_host_crate_x86_64_only_blocks(self):
        self.assertBlocks(report([vuln(aff(arch=["x86_64"]))]), host="curve25519-dalek v5.0.0\n")

    # Unlinked crates: printed only, as before.
    def test_unlinked_stays_a_warning(self):
        self.assertPasses(report([vuln(None, name="zstd-sys", version="2.0.16")]))

    # Warnings: unsound follows the same rule, yanked always blocks when linked.
    def test_unsound_and_yanked(self):
        def w(kind, affected, ident="RUSTSEC-2026-9999"):
            return {kind: [{"kind": kind, "package": {"name": "curve25519-dalek", "version": "5.0.0"},
                            "advisory": {"id": ident} if kind != "yanked" else None,
                            "affected": affected, "versions": None}]}
        self.assertBlocks(report(warnings=w("unsound", None)))
        self.assertPasses(report(warnings=w("unsound", aff(arch=["x86_64"]))))
        self.assertBlocks(report(warnings=w("yanked", None)))

    # A filter in the run would hide findings before the verdict.
    def test_filtered_run_fails(self):
        for key, value in (("ignore", ["RUSTSEC-2026-0620"]), ("target_arch", ["aarch64"]),
                           ("target_os", ["android"]), ("severity", "high")):
            with self.subTest(key=key):
                s = dict(SETTINGS, **{key: value})
                self.assertBlocks(report(settings=s), status=0)
        rep = report()
        del rep["settings"]
        self.assertBlocks(rep, status=0)

    # Targets: only the reviewed shipped ones.
    def test_targets(self):
        for targets in ([], ["x86_64-linux-android"], ["aarch64-apple-ios-sim"],
                        TARGETS + ["x86_64-apple-ios"]):
            with self.subTest(targets=targets):
                self.assertBlocks(report(), status=0, targets=targets)
        self.assertPasses(report(), status=0)

    def test_unreadable_and_silent_failure(self):
        self.assertBlocks("{not json", status=1)
        self.assertBlocks(report(), status=1)


if __name__ == "__main__":
    unittest.main()
