#!/usr/bin/env python3
"""Enforce strict cryptographic isolation for vpqc (ADR-001 / ADR-004).

Verifies:
1. `v.mod` declares `dependencies: []`.
2. Zero V files import `vsl`, `vtl`, or `vql` (or any submodule thereof).
3. `x.crypto.slhdsa` is imported ONLY in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`.
4. No `#flag` links `-lcrypto` anywhere in `vpqc`.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

FORBIDDEN_MODULES = ("vsl", "vtl", "vql")
ALLOWED_SLHDSA_FILE = "slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v"
IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)")
VMOD_DEPS_RE = re.compile(r"dependencies\s*:\s*\[([^\]]*)\]", re.DOTALL)


def check_repo(root: Path) -> list[str]:
    violations: list[str] = []

    vmod_path = root / "v.mod"
    if not vmod_path.exists():
        violations.append("v.mod is missing")
    else:
        vmod_text = vmod_path.read_text(encoding="utf-8")
        match = VMOD_DEPS_RE.search(vmod_text)
        if not match:
            violations.append("v.mod must declare `dependencies: []`")
        elif match.group(1).strip() != "":
            violations.append(
                f"v.mod must declare `dependencies: []`, found `dependencies: [{match.group(1).strip()}]`"
            )

    for vfile in sorted(root.rglob("*.v")):
        if ".git" in vfile.parts:
            continue
        rel = vfile.relative_to(root).as_posix()
        lines = vfile.read_text(encoding="utf-8", errors="replace").splitlines()
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#flag") and "-lcrypto" in stripped:
                violations.append(
                    f"{rel}:{lineno}: direct `#flag -lcrypto` is forbidden in vpqc"
                )
            imp = IMPORT_RE.match(line)
            if not imp:
                continue
            mod = imp.group(1)
            top = mod.split(".", 1)[0]
            if top in FORBIDDEN_MODULES:
                violations.append(
                    f"{rel}:{lineno}: forbidden dependency import `{mod}` (vpqc must remain isolated from vsl/vtl/vql)"
                )
            if mod == "x.crypto.slhdsa" and rel != ALLOWED_SLHDSA_FILE:
                violations.append(
                    f"{rel}:{lineno}: `import x.crypto.slhdsa` is allowed ONLY in `{ALLOWED_SLHDSA_FILE}`"
                )

    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    violations = check_repo(root)
    if violations:
        for v in violations:
            print(f"ISOLATION VIOLATION: {v}")
        return 1
    print("vpqc isolation check passed: dependencies=[], 0 forbidden imports, SLH-DSA FFI properly gated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
