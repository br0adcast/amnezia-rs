#!/usr/bin/env bash
# Tests tools/release/check-archive.py on small made-up `docker save`
# archives: the right architecture passes, a wrong one, a missing
# manifest.json, nested OCI index (missing config), a non-empty Entrypoint,
# and a wrong command fail.
#
#   bash tools/release/test-check-archive.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

# archive NAME ARCH VARIANT CMD [FLAG]: a minimal docker save archive.
archive() {
    python3 - "$work/$1.tar" "$2" "$3" "$4" "${5:-}" <<'EOF'
import hashlib, io, json, sys, tarfile
path, arch, variant, cmd, flag = sys.argv[1:6]
cfg_inner = {"Cmd": [cmd]}
if flag == "with-entrypoint":
    cfg_inner["Entrypoint"] = ["/entrypoint.sh"]
config = {"os": "linux", "architecture": arch, "config": cfg_inner}
if variant:
    config["variant"] = variant
cfg_bytes = json.dumps(config).encode()
cfg_digest = hashlib.sha256(cfg_bytes).hexdigest()
files = {f"blobs/sha256/{cfg_digest}": cfg_bytes}
if flag == "nested-index":
    nested = json.dumps({"schemaVersion": 2, "manifests": []}).encode()
    nd = hashlib.sha256(nested).hexdigest()
    files[f"blobs/sha256/{nd}"] = nested
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{nd}", "size": len(nested)}],
    }).encode()
elif flag != "no-manifest":
    m = json.dumps({
        "schemaVersion": 2,
        "config": {"digest": f"sha256:{cfg_digest}", "size": len(cfg_bytes)},
        "layers": [],
    }).encode()
    md = hashlib.sha256(m).hexdigest()
    files[f"blobs/sha256/{md}"] = m
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{md}", "size": len(m)}],
    }).encode()
if flag != "no-manifest":
    files["manifest.json"] = json.dumps([{"Config": f"blobs/sha256/{cfg_digest}", "RepoTags": ["t"], "Layers": []}]).encode()
with tarfile.open(path, "w") as tar:
    for name, data in files.items():
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
EOF
}
expect() { # label, want (pass|fail), archive, arch
    if python3 "$here/check-archive.py" "$work/$3.tar" "$4" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: expected $2, got $got"; failed=1; fi
}

archive armv7 arm v7 /entrypoint.sh
archive arm64 arm64 v8 /entrypoint.sh
archive amd64 amd64 "" /entrypoint.sh
archive nomanifest amd64 "" /entrypoint.sh no-manifest
archive wrongcmd amd64 "" /bin/sh
archive withep amd64 "" /entrypoint.sh with-entrypoint
archive nestedidx amd64 "" /entrypoint.sh nested-index
expect "armv7 passes" pass armv7 armv7
expect "arm64 passes" pass arm64 arm64
expect "amd64 passes" pass amd64 amd64
expect "arm64 is not armv7" fail arm64 armv7
expect "armv7 is not amd64" fail armv7 amd64
expect "no manifest.json fails" fail nomanifest amd64
expect "another command fails" fail wrongcmd amd64
expect "non-empty entrypoint fails" fail withep amd64
expect "nested OCI index without config fails" fail nestedidx amd64
exit "$failed"
