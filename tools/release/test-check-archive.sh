#!/usr/bin/env bash
# Tests tools/release/check-archive.py on small made-up `docker save`
# archives: valid layered archives pass (including --binary SHA-256 parity,
# hardlinks, and symlinked BusyBox/iptables tools), while wrong arch, missing
# manifest.json, nested OCI index, non-empty Entrypoint, wrong Cmd,
# empty/missing layers, missing/whiteout runtime files, mismatched --binary,
# `..` path traversal, absolute paths, non-canonical `././` paths, corrupted
# OCI blob SHA-256 digests, OCI-vs-manifest.json mismatches, non-regular
# manifest.json entries, dangling/traversal hardlinks, FIFO layer replacement,
# trailing-slash non-directory entries, and missing runtime tools
# (`/config/README.txt`, `/bin/sh`, `/sbin/ip`, iptables) fail.
# Also exercises the packagers and smoke check with Cargo and Docker stand-ins.
#
#   bash tools/release/test-check-archive.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

printf '#!/bin/sh\nexit 0\n' > "$work/fake-bin"
printf 'different-binary\n' > "$work/other-bin"

# archive NAME ARCH VARIANT CMD [FLAG [BINARY]]: a docker save archive with runtime layer(s).
archive() {
    if ! python3 - "$work/$1.tar" "$2" "$3" "$4" "${5:-}" "${6:-$work/fake-bin}" <<'EOF'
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
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                lt.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                lt.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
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
    ("config/README.txt", "file", b"Drop profile here\n", 0o644),
    ("bin/busybox", "file", b"#!/bin/sh\n", 0o755),
    ("bin/sh", "symlink", "/bin/busybox", 0o777),
    ("sbin/ip", "symlink", "/bin/busybox", 0o777),
    ("usr/sbin/xtables-legacy-multi", "file", b"#!/bin/sh\n", 0o755),
    ("usr/sbin/iptables-legacy", "symlink", "xtables-legacy-multi", 0o777),
]

if flag == "missing-binary":
    base_entries = [e for e in base_entries if e[0] != "usr/local/bin/amnezia-rs"]
elif flag == "missing-entrypoint":
    base_entries = [e for e in base_entries if e[0] != "entrypoint.sh"]
elif flag == "missing-readme":
    base_entries = [e for e in base_entries if e[0] != "config/README.txt"]
elif flag == "missing-sh":
    base_entries = [e for e in base_entries if e[0] != "bin/sh"]
elif flag == "dangling-sh":
    base_entries = [
        ("bin/sh", "symlink", "/bin/nonexistent", 0o777) if e[0] == "bin/sh" else e
        for e in base_entries
    ]
elif flag == "missing-ip":
    base_entries = [e for e in base_entries if e[0] != "sbin/ip"]
elif flag == "missing-iptables":
    base_entries = [e for e in base_entries if e[0] != "usr/sbin/iptables-legacy"]
elif flag == "sbin-iptables":
    base_entries = [e for e in base_entries if e[0] not in ("usr/sbin/iptables-legacy", "usr/sbin/xtables-legacy-multi")]
    base_entries.append(("sbin/iptables", "file", b"#!/bin/sh\n", 0o755))
elif flag == "hardlink-binary":
    base_entries = [e for e in base_entries if e[0] != "usr/local/bin/amnezia-rs"]
    base_entries.append(("usr/local/bin/amnezia-rs.real", "file", bin_bytes, 0o755))
    base_entries.append(("usr/local/bin/amnezia-rs", "hardlink", "usr/local/bin/amnezia-rs.real", 0o755))
elif flag == "dangling-hardlink":
    base_entries.append(("usr/local/bin/orphan", "hardlink", "usr/local/bin/missing", 0o755))
elif flag == "hardlink-traversal":
    base_entries.append(("usr/local/bin/evil", "hardlink", "../etc/passwd", 0o755))
elif flag == "layer-traversal":
    base_entries.append(("usr/../../etc/evil", "file", b"bad\n", 0o644))
elif flag == "layer-absolute":
    base_entries.append(("/etc/evil", "file", b"bad\n", 0o644))
elif flag == "single-dotslash":
    base_entries = [("./" + e[0], e[1], e[2], e[3]) for e in base_entries]
elif flag == "double-dotslash":
    base_entries.append(("././etc/bad", "file", b"bad\n", 0o644))
elif flag == "trailing-slash-file":
    base_entries = [
        ("entrypoint.sh/", "file", e[2], e[3]) if e[0] == "entrypoint.sh" else e
        for e in base_entries
    ]
elif flag == "trailing-slash-dir":
    base_entries.insert(0, ("./", "dir", b"", 0o755))
    base_entries.insert(1, ("etc/", "dir", b"", 0o755))
elif flag == "baked-config":
    base_entries.append(("etc/amneziawg/awg0.conf", "file", b"private_key=test\n", 0o600))
elif flag == "file-ancestor-before-child":
    base_entries.insert(0, ("usr/local", "file", b"not-a-dir\n", 0o644))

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
    elif flag == "whiteout-opq-only":
        l2 = make_layer([("usr/local/bin/.wh..wh..opq", "file", b"", 0o644)])
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        oci_layers.append({"digest": f"sha256:{l2_digest}", "size": len(l2)})
        docker_layers.append(f"blobs/sha256/{l2_digest}")
    elif flag in ("whiteout-reg-before", "whiteout-reg-after", "whiteout-opq-before", "whiteout-opq-after"):
        # Lower layer has a different binary; upper layer replaces it alongside a
        # regular or opaque whiteout in either tar member order.
        base_alt = [
            (e[0], e[1], b"old-lower-binary\n", e[3]) if e[0] == "usr/local/bin/amnezia-rs" else e
            for e in base_entries
        ]
        l1 = make_layer(base_alt)
        l1_digest = hashlib.sha256(l1).hexdigest()
        files = {f"blobs/sha256/{cfg_digest}": cfg_bytes, f"blobs/sha256/{l1_digest}": l1}
        oci_layers = [{"digest": f"sha256:{l1_digest}", "size": len(l1)}]
        docker_layers = [f"blobs/sha256/{l1_digest}"]
        wh_entry = (
            ("usr/local/bin/.wh..wh..opq", "file", b"", 0o644)
            if "opq" in flag
            else ("usr/local/bin/.wh.amnezia-rs", "file", b"", 0o644)
        )
        rep_entry = ("usr/local/bin/amnezia-rs", "file", bin_bytes, 0o755)
        l2_entries = [wh_entry, rep_entry] if flag.endswith("-before") else [rep_entry, wh_entry]
        l2 = make_layer(l2_entries)
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        oci_layers.append({"digest": f"sha256:{l2_digest}", "size": len(l2)})
        docker_layers.append(f"blobs/sha256/{l2_digest}")
    elif flag == "fifo-replace-binary":
        l2 = make_layer([("usr/local/bin/amnezia-rs", "fifo", b"", 0o755)])
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        oci_layers.append({"digest": f"sha256:{l2_digest}", "size": len(l2)})
        docker_layers.append(f"blobs/sha256/{l2_digest}")
    elif flag == "replace-usr-local-file":
        l2 = make_layer([("usr/local", "file", b"not-a-dir\n", 0o644)])
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        oci_layers.append({"digest": f"sha256:{l2_digest}", "size": len(l2)})
        docker_layers.append(f"blobs/sha256/{l2_digest}")
    elif flag == "corrupt-layer-blob":
        # Tamper with layer bytes while keeping the digest path unchanged (same length).
        files[f"blobs/sha256/{l1_digest}"] = b"\x00" + l1[1:]
    elif flag == "oci-layer-mismatch":
        l2 = make_layer([("tmp/extra", "file", b"extra\n", 0o644)])
        l2_digest = hashlib.sha256(l2).hexdigest()
        files[f"blobs/sha256/{l2_digest}"] = l2
        # Add l2 to manifest.json Layers but omit from OCI manifest layers.
        docker_layers.append(f"blobs/sha256/{l2_digest}")

oci_cfg_digest = cfg_digest
if flag == "oci-config-mismatch":
    alt_cfg = json.dumps({"os": "linux", "architecture": arch, "config": {"Cmd": ["/bin/sh"]}}).encode()
    oci_cfg_digest = hashlib.sha256(alt_cfg).hexdigest()
    files[f"blobs/sha256/{oci_cfg_digest}"] = alt_cfg

if flag == "nested-index":
    nested = json.dumps({"schemaVersion": 2, "manifests": []}).encode()
    nd = hashlib.sha256(nested).hexdigest()
    files[f"blobs/sha256/{nd}"] = nested
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{nd}", "size": len(nested)}],
    }).encode()
elif flag not in ("no-manifest", "no-index"):
    m = json.dumps({
        "schemaVersion": 2,
        "config": {"digest": f"sha256:{oci_cfg_digest}", "size": len(files[f"blobs/sha256/{oci_cfg_digest}"])},
        "layers": oci_layers,
    }).encode()
    md = hashlib.sha256(m).hexdigest()
    files[f"blobs/sha256/{md}"] = m
    if flag == "corrupt-manifest-blob":
        files[f"blobs/sha256/{md}"] = m[:-1] + b" "
    if flag == "corrupt-config-blob":
        files[f"blobs/sha256/{cfg_digest}"] = cfg_bytes[:-1] + b" "
    files["index.json"] = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": f"sha256:{md}", "size": len(m)}],
    }).encode()

if flag != "no-manifest":
    manifest_key = "manifest.json"
    if flag == "outer-double-dotslash":
        manifest_key = "././manifest.json"
    files[manifest_key] = json.dumps([{
        "Config": f"blobs/sha256/{cfg_digest}",
        "RepoTags": ["t"],
        "Layers": docker_layers,
    }]).encode()

if flag == "outer-traversal":
    files["../escape.txt"] = b"bad\n"

with tarfile.open(path, "w") as tar:
    for name, data in files.items():
        if flag == "manifest-symlink" and name == "manifest.json":
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = "index.json"
            tar.addfile(info)
            continue
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
EOF
    then
        echo "FAIL archive generator for $1 failed" >&2
        exit 1
    fi
}

expect() { # label, want (pass|fail), archive, arch, [extra args...]
    label=$1 want=$2 arc=$3 arch=$4
    shift 4
    tar="$work/$arc.tar"
    if [ ! -f "$tar" ]; then
        echo "FAIL $label: missing archive $tar"
        failed=1
        return
    fi
    out=""
    if out=$(python3 "$here/check-archive.py" "$tar" "$arch" "$@" 2>&1); then got=pass; else got=fail; fi
    if [ "$want" = fail ]; then
        case "$out" in
            *FileNotFoundError*|*Traceback*|*"usage:"*)
                echo "FAIL $label: unexpected crash/usage error: $out"
                failed=1
                return
                ;;
            *"$tar:"*) ;;
            *)
                echo "FAIL $label: failure message did not identify archive '$tar': $out"
                failed=1
                return
                ;;
        esac
    fi
    if [ "$got" = "$want" ]; then echo "ok   $label"; else echo "FAIL $label: expected $want, got $got ($out)"; failed=1; fi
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
archive missingreadme amd64 "" /entrypoint.sh missing-readme
archive missingsh amd64 "" /entrypoint.sh missing-sh
archive danglingsh amd64 "" /entrypoint.sh dangling-sh
archive missingip amd64 "" /entrypoint.sh missing-ip
archive missingiptables amd64 "" /entrypoint.sh missing-iptables
archive sbiniptables amd64 "" /entrypoint.sh sbin-iptables
archive hardlinkbin amd64 "" /entrypoint.sh hardlink-binary
archive danglinghl amd64 "" /entrypoint.sh dangling-hardlink
archive hltrav amd64 "" /entrypoint.sh hardlink-traversal
archive layertrav amd64 "" /entrypoint.sh layer-traversal
archive layerabs amd64 "" /entrypoint.sh layer-absolute
archive singledotslash amd64 "" /entrypoint.sh single-dotslash
archive doubledotslash amd64 "" /entrypoint.sh double-dotslash
archive outertrav amd64 "" /entrypoint.sh outer-traversal
archive outerdoubleds amd64 "" /entrypoint.sh outer-double-dotslash
archive corruptmanifest amd64 "" /entrypoint.sh corrupt-manifest-blob
archive corruptconfig amd64 "" /entrypoint.sh corrupt-config-blob
archive corruptlayer amd64 "" /entrypoint.sh corrupt-layer-blob
archive ocilayermismatch amd64 "" /entrypoint.sh oci-layer-mismatch
archive ociconfigmismatch amd64 "" /entrypoint.sh oci-config-mismatch
archive manifestsymlink amd64 "" /entrypoint.sh manifest-symlink
archive fiforeplace amd64 "" /entrypoint.sh fifo-replace-binary
archive trailfile amd64 "" /entrypoint.sh trailing-slash-file
archive traildir amd64 "" /entrypoint.sh trailing-slash-dir
archive whopqonly amd64 "" /entrypoint.sh whiteout-opq-only
archive whregbefore amd64 "" /entrypoint.sh whiteout-reg-before
archive whregafter amd64 "" /entrypoint.sh whiteout-reg-after
archive whopqbefore amd64 "" /entrypoint.sh whiteout-opq-before
archive whopqafter amd64 "" /entrypoint.sh whiteout-opq-after
archive replaceusrlocal amd64 "" /entrypoint.sh replace-usr-local-file
archive noindex amd64 "" /entrypoint.sh no-index
archive bakedconf amd64 "" /entrypoint.sh baked-config
archive fileancestor amd64 "" /entrypoint.sh file-ancestor-before-child

expect "armv7 passes" pass armv7 armv7
expect "arm64 passes" pass arm64 arm64
expect "amd64 passes" pass amd64 amd64
expect "amd64 passes with matching --binary" pass amd64 amd64 --binary "$work/fake-bin"
expect "amd64 fails with mismatched --binary" fail amd64 amd64 --binary "$work/other-bin"
expect "single ./ prefix in layer passes" pass singledotslash amd64 --binary "$work/fake-bin"
expect "sbin/iptables regular file passes" pass sbiniptables amd64
expect "hardlinked binary passes with matching --binary" pass hardlinkbin amd64 --binary "$work/fake-bin"
expect "hardlinked binary fails with mismatched --binary" fail hardlinkbin amd64 --binary "$work/other-bin"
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
expect "missing /config/README.txt fails" fail missingreadme amd64
expect "missing /bin/sh fails" fail missingsh amd64
expect "dangling /bin/sh symlink fails" fail danglingsh amd64
expect "missing /sbin/ip fails" fail missingip amd64
expect "missing iptables binary fails" fail missingiptables amd64
expect "dangling hardlink in layer fails" fail danglinghl amd64
expect "hardlink with .. target fails" fail hltrav amd64
expect "layer .. path traversal fails" fail layertrav amd64
expect "layer absolute path fails" fail layerabs amd64
expect "layer ././ non-canonical path fails" fail doubledotslash amd64
expect "outer archive .. path traversal fails" fail outertrav amd64
expect "outer archive ././manifest.json fails" fail outerdoubleds amd64
expect "corrupted OCI manifest blob sha256 fails" fail corruptmanifest amd64
expect "corrupted OCI config blob sha256 fails" fail corruptconfig amd64
expect "corrupted OCI layer blob sha256 fails" fail corruptlayer amd64
expect "OCI vs manifest.json layer mismatch fails" fail ocilayermismatch amd64
expect "OCI vs manifest.json config mismatch fails" fail ociconfigmismatch amd64
expect "symlink manifest.json fails" fail manifestsymlink amd64
expect "upper-layer FIFO replacing binary fails" fail fiforeplace amd64
expect "regular file with trailing slash fails" fail trailfile amd64
expect "directory entries with trailing slash pass" pass traildir amd64
expect "opaque whiteout removing binary fails" fail whopqonly amd64
expect "regular whiteout before same-layer replacement passes" pass whregbefore amd64 --binary "$work/fake-bin"
expect "regular whiteout after same-layer replacement passes" pass whregafter amd64 --binary "$work/fake-bin"
expect "opaque whiteout before same-layer replacement passes" pass whopqbefore amd64 --binary "$work/fake-bin"
expect "opaque whiteout after same-layer replacement passes" pass whopqafter amd64 --binary "$work/fake-bin"
expect "upper-layer file replacing /usr/local fails" fail replaceusrlocal amd64
expect "missing index.json fails" fail noindex amd64
expect "baked /etc/amneziawg/awg0.conf fails" fail bakedconf amd64
expect "baked /etc/amneziawg/awg0.conf passes with --allow-baked-config" pass bakedconf amd64 --allow-baked-config
expect "non-directory ancestor /usr/local before child fails" fail fileancestor amd64

# Run the actual scripts from outside a scratch checkout. No release artifacts
# in the source tree, local Cargo settings or Docker daemon are needed.
set -e
work="$(cd "$work" && pwd)"
repo="$work/checkout"
release="$repo/tools/release"
mkdir -p "$release" "$repo/docker" "$work/bin"
cp "$here"/{common.sh,build-binaries.sh,build-images.sh,check-archive.py,smoke-archive.sh} "$release/"
cp "$here"/../../docker/{build-image.sh,entrypoint.sh,config-README.txt} "$repo/docker/"
cp "$here"/../../{Dockerfile,LICENSE,THIRD-PARTY-NOTICES} "$repo/"
version=1.2.3-rc.4
printf '[package]\nversion = "%s"\n' "$version" > "$repo/Cargo.toml"
cd "$work"

cat > bin/cargo <<'EOF'
#!/usr/bin/env bash
set -eu
[ "$1" = build ]
dir="$CARGO_TARGET_DIR"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --target) target="$2"; shift ;;
        --target-dir) dir="$2"; shift ;;
    esac
    shift
done
mkdir -p "$dir/$target/release"
printf 'built %s\n' "$target" > "$dir/$target/release/amnezia-rs"
chmod +x "$dir/$target/release/amnezia-rs"
EOF
cat > bin/docker <<'EOF'
#!/usr/bin/env bash
set -eu
case "$1" in
    build)
        if [ "$2" = --help ]; then exit 0; fi
        cmp "$work/expected-$AWG_ARCH" "${!#}/amnezia-rs"
        ;;
    save) cat "$work/expected-$AWG_ARCH.tar" ;;
    load) echo 'Loaded image: amnezia-rs:local' ;;
    run)
        case "$6" in
            amnezia-rs)
                printf 'amnezia-rs %s\n\nUserspace AmneziaWG daemon for linux-%s.\n' "$BANNER_VERSION" "$BANNER_ARCH"
                echo 'Information available at https://amnezia.org'
                ;;
            /entrypoint.sh) echo 'AWG_MODE WG_MTU' ;;
            sh) ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
EOF
chmod +x bin/{cargo,docker}
export PATH="$work/bin:$PATH" DOCKER=docker TMPDIR="$work" work
unset AWG_DOCKERFILE_ONLY

smoke() {
    local want="$1" arch="$2" ver="$3" cpu="$4" got out
    if out="$(BANNER_VERSION="$ver" BANNER_ARCH="$cpu" bash "$release/smoke-archive.sh" "$arch.tar" "$arch" 2>&1)"; then
        got=pass
    else
        got=fail
    fi
    if [ "$got" != "$want" ]; then
        echo "FAIL smoke $arch with $ver linux-$cpu: expected $want, got $got ($out)"
        failed=1
    else
        echo "ok   smoke $arch with $ver linux-$cpu ($got)"
    fi
}
smoke pass amd64 "$version" amd64
smoke pass arm64 "$version" arm64
smoke pass armv7 "$version" arm
smoke fail amd64 1.2.2 amd64
smoke fail amd64 "${version}0" amd64
smoke fail armv7 "$version" arm64
smoke fail arm64 "$version" arm64extra
smoke fail amd64 "$version" amd64.extra

declare -A targets=(
    [amd64]=x86_64-unknown-linux-musl
    [arm64]=aarch64-unknown-linux-musl
    [armv7]=armv7-unknown-linux-musleabihf
)
for arch in "${!targets[@]}"; do
    target="${targets[$arch]}"
    mkdir -p "$repo/target/$target/release"
    echo stale > "$repo/target/$target/release/amnezia-rs"
    chmod +x "$repo/target/$target/release/amnezia-rs"
    printf 'built %s\n' "$target" > "expected-$arch"
done
archive expected-amd64 amd64 "" /entrypoint.sh "" expected-amd64
archive expected-arm64 arm64 v8 /entrypoint.sh "" expected-arm64
archive expected-armv7 arm v7 /entrypoint.sh "" expected-armv7

check_build() {
    local script="$1" suffix="$2" arch out
    if ! out="$(bash "$release/$script" "v$version" 2>&1)"; then
        echo "FAIL $script ($out)"
        exit 1
    fi
    for arch in "${!targets[@]}"; do
        cmp "expected-$arch" "$CARGO_TARGET_DIR/${targets[$arch]}/release/amnezia-rs"
        cmp "expected-$arch$suffix" "$repo/dist/amnezia-rs-$version-$arch$suffix"
        echo "ok   $script packages the configured Cargo output for $arch"
    done
}

export CARGO_TARGET_DIR="binary outputs"
check_build build-binaries.sh ""

# Run without dist/ binaries to exercise the standalone digest check.
mv "$repo/dist" "$work/binaries"
export CARGO_TARGET_DIR="$work/image outputs"
check_build build-images.sh .tar

expect_digest_failure() {
    local label="$1" out
    if out="$(bash "$release/build-images.sh" "$version" 2>&1)" || [[ "$out" != *"sha256 ("*") does not match "* ]]; then
        echo "FAIL $label ($out)"
        failed=1
    else
        echo "ok   $label"
    fi
}

# An existing release binary must still take precedence for the digest check.
echo mismatch > "$repo/dist/amnezia-rs-$version-amd64"
expect_digest_failure "images must match dist/ binaries"
rm "$repo/dist/amnezia-rs-$version-amd64"
cp amd64.tar expected-amd64.tar
expect_digest_failure "standalone images must match Cargo binaries"
exit "$failed"
