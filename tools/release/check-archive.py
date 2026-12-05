#!/usr/bin/env python3
"""Checks a `docker save` archive the way RouterOS and universal Docker need it:
manifest.json present, one image, single-manifest index.json (no BuildKit
attestation index wrapper that RouterOS rejects), expected architecture, no
ENTRYPOINT, /entrypoint.sh as its Cmd, non-empty existing layers, required
runtime files present in the merged layer filesystem, and optional SHA-256
parity between /usr/local/bin/amnezia-rs and a standalone release binary.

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
}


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


def normalize_member(name: str) -> str:
    norm = posixpath.normpath("/" + name).lstrip("/")
    return "" if norm == "." else norm


def apply_layer(layer_fh, fs: dict) -> None:
    with tarfile.open(fileobj=layer_fh, mode="r:*") as layer:
        for member in layer.getmembers():
            rel = normalize_member(member.name)
            if not rel:
                continue
            parent, base = posixpath.split(rel)
            if base == ".wh..wh..opq":
                prefix = f"{parent}/" if parent else ""
                for existing in list(fs.keys()):
                    if not prefix or existing.startswith(prefix):
                        del fs[existing]
                continue
            if base.startswith(".wh."):
                target = posixpath.join(parent, base[4:]) if parent else base[4:]
                prefix = f"{target}/"
                for existing in list(fs.keys()):
                    if existing == target or existing.startswith(prefix):
                        del fs[existing]
                continue
            if member.issym():
                fs[rel] = ("symlink", member.mode, 0, member.linkname)
            elif member.isreg():
                digest = None
                if rel == "usr/local/bin/amnezia-rs":
                    extracted = layer.extractfile(member)
                    if extracted is not None:
                        digest = sha256_stream(extracted)
                fs[rel] = ("file", member.mode, member.size, digest)
            elif member.isdir():
                fs[rel] = ("dir", member.mode, 0, None)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("arch", choices=sorted(EXPECTED.keys()))
    parser.add_argument("--binary", dest="binary", default=None)
    args = parser.parse_args()

    path, arch = args.archive, args.arch
    want_arch, want_variant = EXPECTED[arch]

    with tarfile.open(path) as tar:
        names = {name.lstrip("./"): name for name in tar.getnames()}
        if "manifest.json" not in names:
            sys.exit(f"{path}: no manifest.json, RouterOS refuses such an archive")
        manifest = json.load(tar.extractfile(names["manifest.json"]))
        if len(manifest) != 1:
            sys.exit(f"{path}: {len(manifest)} images, expected 1")

        if "index.json" in names:
            index = json.load(tar.extractfile(names["index.json"]))
            idx_manifests = index.get("manifests", [])
            if len(idx_manifests) != 1:
                sys.exit(f"{path}: index.json has {len(idx_manifests)} manifests, expected 1")
            digest = idx_manifests[0].get("digest", "")
            if not digest.startswith("sha256:"):
                sys.exit(f"{path}: index.json manifest missing sha256 digest")
            blob_key = f"blobs/sha256/{digest.split(':', 1)[1]}"
            if blob_key not in names:
                sys.exit(f"{path}: index.json references missing blob {blob_key}")
            oci_manifest = json.load(tar.extractfile(names[blob_key]))
            if "config" not in oci_manifest:
                sys.exit(
                    f"{path}: index.json points to nested index without 'config' "
                    "(build with --provenance=false --sbom=false for RouterOS)"
                )
            oci_layers = oci_manifest.get("layers") or []
            if not oci_layers:
                sys.exit(f"{path}: OCI manifest has no layers")
            for layer_desc in oci_layers:
                ldigest = layer_desc.get("digest", "")
                if not ldigest.startswith("sha256:"):
                    sys.exit(f"{path}: OCI layer missing sha256 digest: {layer_desc}")
                lkey = f"blobs/sha256/{ldigest.split(':', 1)[1]}"
                if lkey not in names:
                    sys.exit(f"{path}: OCI manifest references missing layer blob {lkey}")

        cfg_name = manifest[0]["Config"].lstrip("./")
        if cfg_name not in names:
            sys.exit(f"{path}: manifest.json references missing config {cfg_name}")
        config = json.load(tar.extractfile(names[cfg_name]))

        got = (config.get("os"), config.get("architecture"), config.get("variant"))
        if got[0] != "linux" or got[1] != want_arch or (want_variant and got[2] != want_variant):
            sys.exit(f"{path}: image is {got}, expected linux/{want_arch}/{want_variant}")
        img_cfg = config.get("config", {})
        entrypoint = img_cfg.get("Entrypoint")
        if entrypoint:
            sys.exit(f"{path}: entrypoint is {entrypoint}, expected none")
        command = img_cfg.get("Cmd")
        if command != ["/entrypoint.sh"]:
            sys.exit(f"{path}: command is {command}, expected ['/entrypoint.sh']")

        docker_layers = manifest[0].get("Layers") or []
        if not docker_layers:
            sys.exit(f"{path}: manifest.json has no Layers")

        fs = {}
        for layer_ref in docker_layers:
            lkey = layer_ref.lstrip("./")
            if lkey not in names:
                sys.exit(f"{path}: manifest.json references missing layer {layer_ref}")
            layer_fh = tar.extractfile(names[lkey])
            if layer_fh is None:
                sys.exit(f"{path}: layer {layer_ref} is not a regular file")
            apply_layer(layer_fh, fs)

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

    for doc in ("usr/share/doc/amnezia-rs/LICENSE", "usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES"):
        dkind, _, dsize, _ = fs[doc]
        if dkind != "file" or dsize == 0:
            sys.exit(f"{path}: /{doc} must be a non-empty regular file")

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
