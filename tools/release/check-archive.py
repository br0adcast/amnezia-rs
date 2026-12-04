#!/usr/bin/env python3
"""Checks a `docker save` archive the way RouterOS and universal Docker need it:
manifest.json present, one image, single-manifest index.json (no BuildKit
attestation index wrapper that RouterOS rejects), expected architecture, no
ENTRYPOINT, and /entrypoint.sh as its Cmd.

    python3 tools/release/check-archive.py ARCHIVE amd64|arm64|armv7
"""
import json
import sys
import tarfile

EXPECTED = {"amd64": ("amd64", None), "arm64": ("arm64", None), "armv7": ("arm", "v7")}

path, arch = sys.argv[1], sys.argv[2]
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
    cfg_name = manifest[0]["Config"].lstrip("./")
    config = json.load(tar.extractfile(names.get(cfg_name, manifest[0]["Config"])))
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
print(f"{path}: ok, linux/{want_arch}{'/' + want_variant if want_variant else ''}")
