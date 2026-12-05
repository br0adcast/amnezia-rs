#!/usr/bin/env bash
# Tests tools/release/check-archive.py on small made-up `docker save`
# archives: valid layered archives pass (including --binary SHA-256 parity),
# while wrong arch, missing manifest.json, nested OCI index, non-empty
# Entrypoint, wrong Cmd, empty/missing layers, missing/whiteout runtime files,
# and mismatched --binary fail.
#
#   bash tools/release/test-check-archive.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

printf '#!/bin/sh\nexit 0\n' > "$work/fake-bin"
printf 'different-binary\n' > "$work/other-bin"

# archive NAME ARCH VARIANT CMD [FLAG]: a docker save archive with runtime layer(s).
archive() {
    python3 - "$work/$1.tar" "$2" "$3" "$4" "${5:-}" "$work/fake-bin" <<'EOF'
import hashlib, io, json, sys, tarfile

path, arch, variant, cmd, flag, bin_path = sys.argv[1:7]
with open(bin_path, "rb") as fh:
    bin_bytes = fh.read()

def make_layer(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as lt:
        for name, kind, payload, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                lt.addfile(info)
            else:
                info.size = len(payload)
                lt.addfile(info, io.BytesIO(payload))
    return buf.getvalue()

cfg_inner = {"Cmd": [cmd]}
if flag == "with-entrypoint":
    cfg_inner["Entrypoint"] = ["/entrypoint.sh"]
config = {"os": "linux", "architecture": arch, "config": cfg_inner}
if variant:
    config["variant"] = variant
cfg_bytes = json.dumps(config).encode()
cfg_digest = hashlib.sha256(cfg_bytes).hexdigest()
files = {f"blobs/sha256/{cfg_digest}": cfg_bytes}

base_entries = [
    ("entrypoint.sh", "file", b"#!/bin/sh\nexec /usr/local/bin/amnezia-rs\n", 0o755),
    ("usr/local/bin/amnezia-rs", "file", bin_bytes, 0o755),
    ("amnezia-rs", "symlink", "/usr/local/bin/amnezia-rs", 0o777),
    ("usr/share/doc/amnezia-rs/LICENSE", "file", b"MIT License\n", 0o644),
    ("usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES", "file", b"Notices\n", 0o644),
]
if flag == "missing-binary":
    base_entries = [e for e in base_entries if e[0] != "usr/local/bin/amnezia-rs"]
elif flag == "missing-entrypoint":
    base_entries = [e for e in base_entries if e[0] != "entrypoint.sh"]

oci_layers = []
docker_layers = []
if flag == "empty-layers":
    pass
elif flag == "missing-layer-blob":
    missing_digest = "0" * 64
    oci_layers.append({"digest": f"sha256:{missing_digest}", "size": 10})
    docker_layers.append(f"blobs/sha256/{missing_digest}")
else:
    l1 = make_layer(base_entries)
    l1_digest = hashlib.sha256(l1).hexdigest()
    files[f"blobs/sha256/{l1_digest}"] = l1
    oci_layers.append({"digest": f"sha256:{l1_digest}", "size": len(l1)})
    docker_layers.append(f"blobs/sha256/{l1_digest}")
    if flag == "whiteout-binary":
        l2 = make_layer([("usr/local/bin/.wh.amnezia-rs", "file", b"", 0o644)])
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        oci_layers.append({"digest": f"sha256:{l2_digest}", "size": len(l2)})
        docker_layers.append(f"blobs/sha256/{l2_digest}")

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
        "layers": oci_layers,
    }).encode()
    md = hashlib.sha256(m).hexdigest()
    files[f"blobs/sha256/{md}"] = m
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{md}", "size": len(m)}],
    }).encode()

if flag != "no-manifest":
    files["manifest.json"] = json.dumps([{
        "Config": f"blobs/sha256/{cfg_digest}",
        "RepoTags": ["t"],
        "Layers": docker_layers,
    }]).encode()

with tarfile.open(path, "w") as tar:
    for name, data in files.items():
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
EOF
}

expect() { # label, want (pass|fail), archive, arch, [extra args...]
    label=$1 want=$2 arc=$3 arch=$4
    shift 4
    if python3 "$here/check-archive.py" "$work/$arc.tar" "$arch" "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [ "$got" = "$want" ]; then echo "ok   $label"; else echo "FAIL $label: expected $want, got $got"; failed=1; fi
}

archive armv7 arm v7 /entrypoint.sh
archive arm64 arm64 v8 /entrypoint.sh
archive amd64 amd64 "" /entrypoint.sh
archive nomanifest amd64 "" /entrypoint.sh no-manifest
archive wrongcmd amd64 "" /bin/sh
archive withep amd64 "" /entrypoint.sh with-entrypoint
archive nestedidx amd64 "" /entrypoint.sh nested-index
archive emptylayers amd64 "" /entrypoint.sh empty-layers
archive missingblob amd64 "" /entrypoint.sh missing-layer-blob
archive missingbin amd64 "" /entrypoint.sh missing-binary
archive missingep amd64 "" /entrypoint.sh missing-entrypoint
archive whiteoutbin amd64 "" /entrypoint.sh whiteout-binary

expect "armv7 passes" pass armv7 armv7
expect "arm64 passes" pass arm64 arm64
expect "amd64 passes" pass amd64 amd64
expect "amd64 passes with matching --binary" pass amd64 amd64 --binary "$work/fake-bin"
expect "amd64 fails with mismatched --binary" fail amd64 amd64 --binary "$work/other-bin"
expect "arm64 is not armv7" fail arm64 armv7
expect "armv7 is not amd64" fail armv7 amd64
expect "no manifest.json fails" fail nomanifest amd64
expect "another command fails" fail wrongcmd amd64
expect "non-empty entrypoint fails" fail withep amd64
expect "nested OCI index without config fails" fail nestedidx amd64
expect "empty layers fail" fail emptylayers amd64
expect "missing layer blob fails" fail missingblob amd64
expect "missing runtime binary fails" fail missingbin amd64
expect "missing /entrypoint.sh fails" fail missingep amd64
expect "whiteout removing binary fails" fail whiteoutbin amd64
exit "$failed"
