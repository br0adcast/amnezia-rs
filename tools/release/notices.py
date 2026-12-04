#!/usr/bin/env python3
"""THIRD-PARTY-NOTICES from `cargo metadata` JSON on standard input: every
crate the amnezia-rs binary links (normal dependencies, for every platform
asked for), each with the licence text(s) its authors require. A crate
offered under several licences (an SPDX `OR`) reproduces one text, the MIT
one when it ships one; a crate whose SPDX expression joins terms with `AND`
reproduces every licence file it ships, since each term is a separate
requirement and over-inclusion is the safe direction. A crate without a
licence file stops the run, so that nobody ships it without its notice."""
import json
import pathlib
import sys

PREFERRED = ["LICENSE-MIT", "LICENSE-MIT.md", "LICENSE-MIT.txt", "LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"]


def licence_files(folder, license_expr):
    """The licence file(s) to reproduce for a crate in `folder`, whose
    Cargo.toml declares `license_expr`. All files in the crate directory
    named LICENSE*, LICENCE* or COPYING* (case-insensitively), sorted by
    name; every one of them if the expression has an `AND` term, else the
    first `PREFERRED` match (falling back to the first file found)."""
    candidates = sorted(
        (p for p in folder.iterdir()
         if p.is_file() and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING"))),
        key=lambda p: p.name,
    )
    if not candidates:
        return []
    if license_expr and " and " in license_expr.lower():
        return candidates
    for name in PREFERRED:
        for candidate in candidates:
            if candidate.name == name:
                return [candidate]
    return [candidates[0]]


meta = json.load(sys.stdin)
packages = {package["id"]: package for package in meta["packages"]}
nodes = {node["id"]: node for node in meta["resolve"]["nodes"]}
root = meta["resolve"]["root"]
linked, stack = set(), [root]
while stack:
    package_id = stack.pop()
    if package_id in linked:
        continue
    linked.add(package_id)
    for dep in nodes[package_id]["deps"]:
        if any(kind["kind"] is None for kind in dep["dep_kinds"]):
            stack.append(dep["pkg"])
linked.discard(root)

out = [
    "Third-party software in amnezia-rs",
    "==================================",
    "",
    "The amnezia-rs binary links the Rust crates below. Each is listed with the",
    "licence its authors declare, followed by the licence text(s) it requires (one",
    "text, or every text an `AND` expression requires). The container image adds",
    "the Alpine packages it holds at the end of its copy of this file.",
    "",
]
for package_id in sorted(linked, key=lambda i: (packages[i]["name"], packages[i]["version"])):
    package = packages[package_id]
    folder = pathlib.Path(package["manifest_path"]).parent
    license_expr = package.get("license")
    files = licence_files(folder, license_expr)
    if not files:
        sys.exit(f"no licence file for {package['name']} {package['version']} in {folder}")
    out += [
        "-" * 78,
        f"{package['name']} {package['version']} ({license_expr or 'no SPDX expression'})",
        package.get("repository") or "",
        "",
    ]
    for licence_file in files:
        out += [
            f"-- {licence_file.name} --",
            "",
            licence_file.read_text(errors="replace").rstrip(),
            "",
        ]
print("\n".join(out))
