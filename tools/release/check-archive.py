#!/usr/bin/env python3
"""Checks a `docker save` archive the way RouterOS and universal Docker need it:
manifest.json present, one image, single-manifest index.json (no BuildKit
attestation index wrapper that RouterOS rejects), verified OCI blob SHA-256
digests and OCI-vs-manifest.json parity, rejection of absolute paths and `..`
path traversal, expected architecture, no ENTRYPOINT, /entrypoint.sh as its
Cmd, non-empty existing layers, required runtime files and executables present
in the merged layer filesystem (handling hardlinks and symlink resolution), and
optional SHA-256 parity between /usr/local/bin/amnezia-rs and a standalone
release binary.

    python3 tools/release/check-archive.py ARCHIVE amd64|arm64|armv7 [--binary PATH]
"""
import argparse
import hashlib
import json
import posixpath
import sys
import tarfile

EXPECTED = {"amd64": ("amd64", None), "arm64": ("arm64", None), "armv7": ("arm", "v7")}

REQUIRED_FILES = {
    "entrypoint.sh",
    "usr/local/bin/amnezia-rs",
    "amnezia-rs",
    "usr/share/doc/amnezia-rs/LICENSE",
    "usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES",
    "config/README.txt",
    "bin/sh",
    "sbin/ip",
}

IPTABLES_CANDIDATES = (
    "sbin/iptables",
    "sbin/iptables-legacy",
    "usr/sbin/iptables",
    "usr/sbin/iptables-legacy",
)

HEX_DIGITS = frozenset("0123456789abcdef")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_stream(fh) -> str:
    h = hashlib.sha256()
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
    return h.hexdigest()


def parse_sha256_digest(digest: object, context: str) -> str:
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        sys.exit(f"{context}: invalid sha256 digest: {digest!r}")
    hex_part = digest[7:]
    if len(hex_part) != 64 or any(c not in HEX_DIGITS for c in hex_part):
        sys.exit(f"{context}: malformed sha256 hex digest: {digest!r}")
    return hex_part


def validate_rel_path(
    name: str,
    context: str,
    allow_root: bool = False,
    allow_trailing_slash: bool = False,
) -> str:
    """Validate and normalize an archive path without collapsing `..` or
    stripping arbitrary leading dots/slashes. Allows at most one leading `./`
    prefix and optional trailing slashes only on directory entries."""
    if not isinstance(name, str):
        sys.exit(f"{context}: path must be a string, got {type(name).__name__}")
    if "\x00" in name:
        sys.exit(f"{context}: NUL byte in path: {name!r}")
    if name.startswith("/"):
        sys.exit(f"{context}: absolute path not allowed: {name!r}")

    stripped = name[2:] if name.startswith("./") else name
    if stripped in ("", "."):
        if allow_root:
            return ""
        sys.exit(f"{context}: root/empty path not allowed: {name!r}")

    if allow_trailing_slash:
        stripped = stripped.rstrip("/")
        if not stripped:
            if allow_root:
                return ""
            sys.exit(f"{context}: empty path not allowed: {name!r}")
    elif stripped.endswith("/"):
        sys.exit(f"{context}: trailing slash not allowed on non-directory: {name!r}")

    parts = stripped.split("/")
    for part in parts:
        if part == "..":
            sys.exit(f"{context}: path traversal ('..') not allowed: {name!r}")
        if part in ("", "."):
            sys.exit(f"{context}: non-canonical path component in {name!r}")

    return "/".join(parts)


def require_regular(
    members: dict[str, tarfile.TarInfo], key: str, label: str, archive_path: str
) -> tarfile.TarInfo:
    if key not in members:
        sys.exit(f"{archive_path}: missing {label}: {key}")
    member = members[key]
    if not member.isreg():
        sys.exit(f"{archive_path}: {label} ({key}) must be a regular file")
    return member


def open_regular_stream(
    tar: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    key: str,
    label: str,
    archive_path: str,
):
    member = require_regular(members, key, label, archive_path)
    fh = tar.extractfile(member)
    if fh is None:
        sys.exit(f"{archive_path}: failed to extract {label} ({key})")
    return member, fh


def read_regular_bytes(
    tar: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    key: str,
    label: str,
    archive_path: str,
) -> bytes:
    _, fh = open_regular_stream(tar, members, key, label, archive_path)
    with fh:
        return fh.read()


def verify_json_blob(
    tar: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    desc: object,
    label: str,
    archive_path: str,
) -> tuple[str, dict]:
    if not isinstance(desc, dict):
        sys.exit(f"{archive_path}: {label} descriptor must be an object")
    want_hex = parse_sha256_digest(desc.get("digest"), f"{archive_path}: {label}")
    blob_key = f"blobs/sha256/{want_hex}"
    data = read_regular_bytes(tar, members, blob_key, f"{label} blob", archive_path)
    if "size" in desc and desc["size"] != len(data):
        sys.exit(
            f"{archive_path}: {label} blob {blob_key} size mismatch "
            f"(got {len(data)}, expected {desc['size']})"
        )
    got_hex = hashlib.sha256(data).hexdigest()
    if got_hex != want_hex:
        sys.exit(
            f"{archive_path}: {label} blob {blob_key} sha256 mismatch "
            f"(got {got_hex}, expected {want_hex})"
        )
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.exit(f"{archive_path}: invalid JSON in {label} ({blob_key}): {exc}")
    if not isinstance(parsed, dict):
        sys.exit(f"{archive_path}: {label} JSON must be an object")
    return want_hex, parsed


def verify_layer_blob(
    tar: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    desc: object,
    label: str,
    archive_path: str,
) -> str:
    if not isinstance(desc, dict):
        sys.exit(f"{archive_path}: {label} descriptor must be an object")
    want_hex = parse_sha256_digest(desc.get("digest"), f"{archive_path}: {label}")
    blob_key = f"blobs/sha256/{want_hex}"
    member, fh = open_regular_stream(tar, members, blob_key, f"{label} blob", archive_path)
    with fh:
        if "size" in desc and desc["size"] != member.size:
            sys.exit(
                f"{archive_path}: {label} blob {blob_key} size mismatch "
                f"(got {member.size}, expected {desc['size']})"
            )
        got_hex = sha256_stream(fh)
    if got_hex != want_hex:
        sys.exit(
            f"{archive_path}: {label} blob {blob_key} sha256 mismatch "
            f"(got {got_hex}, expected {want_hex})"
        )
    return want_hex


def apply_layer(layer_fh, fs: dict, layer_label: str) -> None:
    with tarfile.open(fileobj=layer_fh, mode="r:*") as layer:
        whiteouts: list[tuple[str, str]] = []
        entries: list[tuple[str, tarfile.TarInfo]] = []
        for member in layer.getmembers():
            rel = validate_rel_path(
                member.name,
                layer_label,
                allow_root=True,
                allow_trailing_slash=member.isdir(),
            )
            if not rel:
                if not member.isdir():
                    sys.exit(f"{layer_label}: non-directory root entry: {member.name!r}")
                continue
            parent, base = posixpath.split(rel)
            if base == ".wh..wh..opq" or base.startswith(".wh."):
                whiteouts.append((parent, base))
            else:
                entries.append((rel, member))

        # Per the OCI image layer specification, whiteouts apply only to lower
        # layers; apply all whiteouts before adding this layer's own entries so
        # same-layer replacements survive regardless of tar member ordering.
        for parent, base in whiteouts:
            if base == ".wh..wh..opq":
                prefix = f"{parent}/" if parent else ""
                for existing in list(fs.keys()):
                    if not prefix or existing.startswith(prefix):
                        del fs[existing]
            else:
                name = base[4:]
                if not name:
                    sys.exit(f"{layer_label}: malformed whiteout entry in {parent or '.'}")
                target = posixpath.join(parent, name) if parent else name
                prefix = f"{target}/"
                for existing in list(fs.keys()):
                    if existing == target or existing.startswith(prefix):
                        del fs[existing]

        for rel, member in entries:
            if member.issym():
                fs[rel] = ("symlink", member.mode, 0, member.linkname)
            elif member.islnk():
                target = validate_rel_path(
                    member.linkname,
                    f"{layer_label}: hardlink target for {rel}",
                    allow_root=False,
                )
                if target not in fs:
                    sys.exit(f"{layer_label}: hardlink {rel} references missing target {target}")
                if fs[target][0] == "dir":
                    sys.exit(f"{layer_label}: hardlink {rel} cannot target directory {target}")
                fs[rel] = fs[target]
            elif member.isreg():
                extracted = layer.extractfile(member)
                if extracted is None:
                    sys.exit(f"{layer_label}: failed to extract regular file {rel}")
                with extracted:
                    digest = sha256_stream(extracted)
                fs[rel] = ("file", member.mode, member.size, digest)
            elif member.isdir():
                fs[rel] = ("dir", member.mode, 0, None)
            else:
                fs[rel] = ("other", member.mode, 0, None)


def resolve_in_fs(fs: dict, rel_path: str):
    """Resolve symlinks inside the merged container root filesystem without
    escaping root or looping. Returns the final fs entry tuple or None."""
    cur = rel_path
    seen: set[str] = set()
    for _ in range(16):
        if cur in seen:
            return None
        seen.add(cur)
        entry = fs.get(cur)
        if entry is None:
            return None
        if entry[0] != "symlink":
            return entry
        linkname = entry[3]
        if not isinstance(linkname, str) or not linkname or "\x00" in linkname:
            return None
        if linkname.startswith("/"):
            raw = linkname.lstrip("/")
        else:
            parent = posixpath.dirname(cur)
            raw = posixpath.join(parent, linkname) if parent else linkname
        stack: list[str] = []
        for part in raw.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if not stack:
                    return None
                stack.pop()
            else:
                stack.append(part)
        if not stack:
            return None
        cur = "/".join(stack)
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("arch", choices=sorted(EXPECTED.keys()))
    parser.add_argument("--binary", dest="binary", default=None)
    args = parser.parse_args()

    path, arch = args.archive, args.arch
    want_arch, want_variant = EXPECTED[arch]

    with tarfile.open(path) as tar:
        members: dict[str, tarfile.TarInfo] = {}
        for member in tar.getmembers():
            key = validate_rel_path(
                member.name,
                f"{path}: outer archive",
                allow_root=True,
                allow_trailing_slash=member.isdir(),
            )
            if not key:
                if not member.isdir():
                    sys.exit(f"{path}: outer archive has non-directory root entry: {member.name!r}")
                continue
            if key in members:
                sys.exit(f"{path}: outer archive contains duplicate member {key!r}")
            members[key] = member

        if "manifest.json" not in members:
            sys.exit(f"{path}: no manifest.json, RouterOS refuses such an archive")
        try:
            manifest = json.loads(
                read_regular_bytes(tar, members, "manifest.json", "manifest.json", path).decode("utf-8")
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.exit(f"{path}: invalid manifest.json: {exc}")
        if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
            sys.exit(f"{path}: manifest.json must contain exactly 1 image object")

        oci_cfg_hex: str | None = None
        oci_layer_hexes: list[str] | None = None
        if "index.json" in members:
            try:
                index = json.loads(
                    read_regular_bytes(tar, members, "index.json", "index.json", path).decode("utf-8")
                )
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                sys.exit(f"{path}: invalid index.json: {exc}")
            if not isinstance(index, dict):
                sys.exit(f"{path}: index.json must be a JSON object")
            idx_manifests = index.get("manifests", [])
            if not isinstance(idx_manifests, list) or len(idx_manifests) != 1:
                sys.exit(f"{path}: index.json has {len(idx_manifests) if isinstance(idx_manifests, list) else 'invalid'} manifests, expected 1")
            _, oci_manifest = verify_json_blob(tar, members, idx_manifests[0], "OCI manifest", path)
            if "config" not in oci_manifest:
                sys.exit(
                    f"{path}: index.json points to nested index without 'config' "
                    "(build with --provenance=false --sbom=false for RouterOS)"
                )
            oci_cfg_hex, _ = verify_json_blob(
                tar, members, oci_manifest["config"], "OCI config", path
            )
            oci_layers = oci_manifest.get("layers") or []
            if not isinstance(oci_layers, list) or not oci_layers:
                sys.exit(f"{path}: OCI manifest has no layers")
            oci_layer_hexes = [
                verify_layer_blob(tar, members, layer_desc, "OCI layer", path)
                for layer_desc in oci_layers
            ]

        cfg_ref = manifest[0].get("Config")
        if not isinstance(cfg_ref, str) or not cfg_ref:
            sys.exit(f"{path}: manifest.json missing Config path")
        cfg_key = validate_rel_path(cfg_ref, f"{path}: manifest.json Config", allow_root=False)
        cfg_bytes = read_regular_bytes(tar, members, cfg_key, "image config", path)
        docker_cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()
        if oci_cfg_hex is not None and docker_cfg_sha != oci_cfg_hex:
            sys.exit(
                f"{path}: manifest.json Config sha256 ({docker_cfg_sha}) "
                f"does not match OCI manifest config ({oci_cfg_hex})"
            )
        try:
            config = json.loads(cfg_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.exit(f"{path}: invalid image config JSON ({cfg_key}): {exc}")
        if not isinstance(config, dict):
            sys.exit(f"{path}: image config must be a JSON object")

        got = (config.get("os"), config.get("architecture"), config.get("variant"))
        if got[0] != "linux" or got[1] != want_arch or (want_variant and got[2] != want_variant):
            sys.exit(f"{path}: image is {got}, expected linux/{want_arch}/{want_variant}")
        img_cfg = config.get("config") or {}
        if not isinstance(img_cfg, dict):
            sys.exit(f"{path}: image config.config must be a JSON object")
        entrypoint = img_cfg.get("Entrypoint")
        if entrypoint:
            sys.exit(f"{path}: entrypoint is {entrypoint}, expected none")
        command = img_cfg.get("Cmd")
        if command != ["/entrypoint.sh"]:
            sys.exit(f"{path}: command is {command}, expected ['/entrypoint.sh']")

        docker_layers = manifest[0].get("Layers") or []
        if not isinstance(docker_layers, list) or not docker_layers:
            sys.exit(f"{path}: manifest.json has no Layers")

        docker_layer_shas: list[str] = []
        fs: dict = {}
        for layer_ref in docker_layers:
            if not isinstance(layer_ref, str) or not layer_ref:
                sys.exit(f"{path}: manifest.json contains invalid layer entry: {layer_ref!r}")
            lkey = validate_rel_path(layer_ref, f"{path}: manifest.json layer", allow_root=False)
            _, hash_fh = open_regular_stream(tar, members, lkey, f"layer {layer_ref}", path)
            with hash_fh:
                docker_layer_shas.append(sha256_stream(hash_fh))
            _, layer_fh = open_regular_stream(tar, members, lkey, f"layer {layer_ref}", path)
            with layer_fh:
                apply_layer(layer_fh, fs, f"{path}: layer {layer_ref}")

        if oci_layer_hexes is not None and docker_layer_shas != oci_layer_hexes:
            sys.exit(
                f"{path}: manifest.json Layers digests ({docker_layer_shas}) "
                f"do not match OCI manifest layers ({oci_layer_hexes})"
            )

    for req in sorted(REQUIRED_FILES):
        if req not in fs:
            sys.exit(f"{path}: missing required runtime path /{req} in archive layers")

    ep_kind, ep_mode, ep_size, _ = fs["entrypoint.sh"]
    if ep_kind != "file" or ep_size == 0 or (ep_mode & 0o111) == 0:
        sys.exit(f"{path}: /entrypoint.sh must be a non-empty executable file")

    bin_kind, bin_mode, bin_size, bin_sha = fs["usr/local/bin/amnezia-rs"]
    if bin_kind != "file" or bin_size == 0 or (bin_mode & 0o111) == 0:
        sys.exit(f"{path}: /usr/local/bin/amnezia-rs must be a non-empty executable file")

    link_kind, _, _, link_target = fs["amnezia-rs"]
    if link_kind != "symlink" or link_target not in ("/usr/local/bin/amnezia-rs", "usr/local/bin/amnezia-rs"):
        sys.exit(f"{path}: /amnezia-rs must symlink to /usr/local/bin/amnezia-rs (got {link_kind} -> {link_target})")

    for doc in (
        "usr/share/doc/amnezia-rs/LICENSE",
        "usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES",
        "config/README.txt",
    ):
        dkind, _, dsize, _ = fs[doc]
        if dkind != "file" or dsize == 0:
            sys.exit(f"{path}: /{doc} must be a non-empty regular file")

    for tool in ("bin/sh", "sbin/ip"):
        resolved = resolve_in_fs(fs, tool)
        if resolved is None or resolved[0] != "file" or resolved[2] == 0 or (resolved[1] & 0o111) == 0:
            sys.exit(f"{path}: /{tool} must resolve to a non-empty executable file")

    has_iptables = False
    for cand in IPTABLES_CANDIDATES:
        if cand in fs:
            resolved = resolve_in_fs(fs, cand)
            if resolved is not None and resolved[0] == "file" and resolved[2] > 0 and (resolved[1] & 0o111) != 0:
                has_iptables = True
                break
    if not has_iptables:
        sys.exit(
            f"{path}: archive must provide at least one executable iptables binary "
            f"({', '.join('/' + c for c in IPTABLES_CANDIDATES)})"
        )

    if args.binary is not None:
        want_sha = sha256_file(args.binary)
        if bin_sha != want_sha:
            sys.exit(
                f"{path}: /usr/local/bin/amnezia-rs sha256 ({bin_sha}) "
                f"does not match {args.binary} ({want_sha})"
            )

    print(f"{path}: ok, linux/{want_arch}{'/' + want_variant if want_variant else ''}")


if __name__ == "__main__":
    main()
