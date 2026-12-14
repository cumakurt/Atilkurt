#!/usr/bin/env bash
# Build one portable AtilKurt AppImage for this machine's CPU architecture.
#
# The file contains the application, its Python dependencies, and a private
# CPython runtime. Copy it to another Linux machine with the same architecture
# and a new enough glibc, then run it. That machine does not need Python.
#
#   ./build-appimage.sh
#   ./dist/AtilKurt-<version>-<arch>.AppImage --help
#
# Optional environment:
#   ATILKURT_APPIMAGE_PYTHON              CPython series to bundle (default: 3.12)
#   ATILKURT_APPIMAGE_OUTPUT              Output path
#   ATILKURT_PYTHON_TARBALL_URL           Use this CPython archive instead of the latest release
#   ATILKURT_PYTHON_TARBALL_SHA256_URL    Checksum URL for the override archive
#   ATILKURT_APPIMAGETOOL                 Local appimagetool executable
#   ATILKURT_APPIMAGETOOL_URL             Download URL for appimagetool
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
scratch=""
trap 'if [[ -n "${scratch}" ]]; then rm -rf -- "$scratch"; fi' EXIT

log() { printf '[AtilKurt] %s\n' "$*"; }
fail() { printf '[AtilKurt] Error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Build a portable AtilKurt AppImage for this Linux machine.

The output is one executable file under dist/. Copy that file to another
Linux computer with the same CPU architecture. The build prints the minimum
glibc version it requires. The target does not need Python or this repository.

Usage: ./build-appimage.sh

Password authentication and the report generators are included. Kerberos
(gssapi) is an optional extra and is not part of the image.
EOF
}

need() {
    command -v "$1" >/dev/null 2>&1 || fail "Missing required command: $1"
}

fetch() {
    local url="$1" dest="$2" quiet="${3:-}"
    local -a args=(
        --proto '=https' --tlsv1.2 --fail --location
        --retry 3 --retry-delay 2
        --user-agent 'AtilKurt-AppImage-Build'
    )
    if [[ "$quiet" == "quiet" ]]; then
        args+=(--silent --show-error)
    fi
    mkdir -p -- "$(dirname -- "$dest")"
    log "Downloading ${url}"
    if ! curl "${args[@]}" --output "${dest}.partial" "$url"; then
        rm -f -- "${dest}.partial"
        return 1
    fi
    mv -- "${dest}.partial" "$dest"
}

fetch_verified() {
    local url="$1" dest="$2" checksum_url="$3"
    local sumfile="${dest}.sha256" expected="" actual=""
    if [[ -f "$dest" && -f "$sumfile" ]]; then
        expected="$(awk 'NF { print $1; exit }' "$sumfile")"
        actual="$(sha256sum "$dest" | awk '{print $1}')"
        if [[ "$expected" =~ ^[0-9A-Fa-f]{64}$ && "${actual,,}" == "${expected,,}" ]]; then
            log "Reusing cached $(basename -- "$dest")"
            return 0
        fi
        log "Replacing cached $(basename -- "$dest") because the checksum does not match"
        rm -f -- "$dest"
    fi
    fetch "$url" "$dest"
    fetch "$checksum_url" "$sumfile" quiet
    expected="$(awk 'NF { print $1; exit }' "$sumfile")"
    [[ "$expected" =~ ^[0-9A-Fa-f]{64}$ ]] || fail "Checksum for $(basename -- "$dest") is not a SHA-256 hash"
    actual="$(sha256sum "$dest" | awk '{print $1}')"
    [[ "${actual,,}" == "${expected,,}" ]] || fail "Checksum mismatch for $(basename -- "$dest")"
}

fetch_checked() {
    local url="$1" dest="$2" expected="$3" actual=""
    [[ "$expected" =~ ^[0-9A-Fa-f]{64}$ ]] || fail "Checksum for $(basename -- "$dest") is not a SHA-256 hash"
    if [[ -f "$dest" ]]; then
        actual="$(sha256sum "$dest" | awk '{print $1}')"
        if [[ "${actual,,}" == "${expected,,}" ]]; then
            log "Reusing cached $(basename -- "$dest")"
            return 0
        fi
        log "Replacing cached $(basename -- "$dest") because the checksum does not match"
        rm -f -- "$dest"
    fi
    if ! fetch "$url" "$dest"; then
        fail "Download failed: ${url}"
    fi
    actual="$(sha256sum "$dest" | awk '{print $1}')"
    [[ "${actual,,}" == "${expected,,}" ]] || fail "Checksum mismatch for $(basename -- "$dest")"
}

require_https_name() {
    local url="$1" name="$2"
    case "$url" in
        https://*) ;;
        *) fail "Refusing non-HTTPS download: ${url}" ;;
    esac
    case "$name" in
        *[!A-Za-z0-9._+-]*) fail "Unexpected archive name: ${name}" ;;
    esac
}

select_python_asset() {
    local release_json="$1" version="$2" triple="$3" selection="$4"
    python3 - "$release_json" "$version" "$triple" >"$selection" <<'PY'
import json
import re
import sys

release_path, version, triple = sys.argv[1:]
release = json.load(open(release_path, encoding="utf-8"))
assets = release.get("assets")
if not isinstance(assets, list):
    message = release.get("message", "GitHub release response has no assets")
    raise SystemExit(message)

parts = version.split(".")
if len(parts) >= 3:
    prefix = f"cpython-{version}+"
elif len(parts) == 2:
    prefix = f"cpython-{version}."
else:
    raise SystemExit("CPython version must look like 3.12 or 3.12.8")

suffixes = (
    f"-{triple}-install_only_stripped.tar.gz",
    f"-{triple}-install_only.tar.gz",
    f"-{triple}-install_only_stripped.tar.zst",
    f"-{triple}-install_only.tar.zst",
)

def sort_key(name):
    match = re.search(r"cpython-(\d+)\.(\d+)\.(\d+)\+", name)
    if not match:
        return (0, 0, 0)
    return tuple(int(part) for part in match.groups())

by_name = {asset.get("name", ""): asset for asset in assets}
sums = by_name.get("SHA256SUMS")
if sums is None:
    raise SystemExit("Release has no SHA256SUMS asset")
for suffix in suffixes:
    matches = []
    for name, asset in by_name.items():
        if "freethread" in name or "debug" in name:
            continue
        if name.startswith(prefix) and name.endswith(suffix):
            matches.append(asset)
    if not matches:
        continue
    chosen = max(matches, key=lambda asset: sort_key(asset["name"]))
    print(chosen["browser_download_url"])
    print(sums["browser_download_url"])
    print(chosen["name"])
    raise SystemExit(0)

raise SystemExit(f"No CPython {version} build for {triple} in the latest release")
PY
}

stage_source() {
    local dest="$1" package=""
    mkdir -p -- "$dest"
    cp -a -- "$ROOT/pyproject.toml" "$ROOT/README.md" "$ROOT/LICENSE" "$ROOT/AtilKurt.py" "$dest/"
    for package in analysis core reporting scoring risk; do
        tar -C "$ROOT" --exclude='__pycache__' --exclude='*.pyc' -cf - "$package" | tar -C "$dest" -xf -
    done
}

assert_runtime_libraries() {
    local root="$1" binary="" signature="" linked="" missing=""
    command -v ldd >/dev/null 2>&1 || return 0
    while IFS= read -r -d '' binary; do
        signature="$(head -c 4 "$binary" 2>/dev/null || true)"
        [[ "$signature" == $'\177ELF' ]] || continue
        linked="$(ldd "$binary" 2>/dev/null || true)"
        if printf '%s\n' "$linked" | grep -q 'not found'; then
            missing="${missing}${binary}"$'\n'"${linked}"$'\n'
        fi
    done < <(find "$root" \( -name '*.so' -o -name '*.so.*' -o -path '*/bin/*' \) -type f -print0)
    if [[ -n "$missing" ]]; then
        printf '%s\n' "$missing" >&2
        fail "Bundled files are linked to shared libraries that are not installed on this machine"
    fi
}

rewrite_python_shebangs() {
    local bin_dir="$1" script="" first=""
    while IFS= read -r -d '' script; do
        first=""
        IFS= read -r -n 256 first <"$script" || true
        case "$first" in
            '#!'*python*)
                sed -i '1s|^#!.*|#!/usr/bin/env python3|' "$script"
                ;;
        esac
    done < <(find "$bin_dir" -type f -print0)
}

write_apprun() {
    local dest="$1"
    cat >"$dest" <<'EOF'
#!/bin/sh
# Launch the bundled AtilKurt command. Host CA certificates stay in use.
set -eu
if [ -z "${APPDIR:-}" ]; then
    APPDIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
    export APPDIR
fi
export PATH="${APPDIR}/usr/bin:${PATH:-/usr/bin:/bin}"
export PYTHONNOUSERSITE=1
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
if [ -z "${SSL_CERT_FILE:-}" ] && [ -z "${SSL_CERT_DIR:-}" ]; then
    for bundle in \
        /etc/ssl/certs/ca-certificates.crt \
        /etc/pki/tls/certs/ca-bundle.crt \
        /etc/ssl/ca-bundle.pem \
        /etc/ssl/cert.pem
    do
        if [ -f "$bundle" ]; then
            SSL_CERT_FILE=$bundle
            export SSL_CERT_FILE
            break
        fi
    done
fi
if [ -z "${SSL_CERT_FILE:-}" ] && [ -z "${SSL_CERT_DIR:-}" ]; then
    bundled=$("${APPDIR}/usr/bin/python3" -c 'import certifi; print(certifi.where())' 2>/dev/null || true)
    if [ -n "$bundled" ]; then
        SSL_CERT_FILE=$bundled
        export SSL_CERT_FILE
    fi
fi
exec "${APPDIR}/usr/bin/atilkurt" "$@"
EOF
    chmod 755 "$dest"
}

write_desktop() {
    local dest="$1" version="$2"
    cat >"$dest" <<EOF
[Desktop Entry]
Type=Application
Name=AtilKurt
Comment=Active Directory security health check
Exec=atilkurt
Icon=atilkurt
Categories=System;Security;
Terminal=true
StartupNotify=false
X-AppImage-Version=${version}
EOF
}

extract_python() {
    local archive="$1" dest="$2"
    local tmp="" python_link="" prefix=""
    tmp="$(mktemp -d "${work}/python.XXXXXX")"
    case "$archive" in
        *.tar.zst) tar --zstd -xf "$archive" -C "$tmp" ;;
        *.tar.gz) tar -xzf "$archive" -C "$tmp" ;;
        *) fail "Unsupported CPython archive: $(basename -- "$archive")" ;;
    esac
    python_link="$(find "$tmp" -path '*/bin/python3' -print -quit)"
    [[ -n "$python_link" ]] || fail "The CPython archive does not contain bin/python3"
    prefix="$(CDPATH='' cd -- "$(dirname -- "$python_link")/.." && pwd -P)"
    mkdir -p -- "$dest"
    cp -a -- "$prefix"/. "$dest"/
    rm -rf -- "$tmp"
    [[ -x "${dest}/bin/python3" && -d "${dest}/lib" ]] || fail "The CPython tree is incomplete"
}

glibc_floor() {
    local root="$1" binary="" signature="" raw="" floor="" highest=""
    if ! command -v objdump >/dev/null 2>&1 && ! command -v readelf >/dev/null 2>&1; then
        return 0
    fi
    while IFS= read -r -d '' binary; do
        signature="$(head -c 4 "$binary" 2>/dev/null || true)"
        [[ "$signature" == $'\177ELF' ]] || continue
        raw=""
        if command -v objdump >/dev/null 2>&1; then
            raw="$(objdump -T "$binary" 2>/dev/null || true)"
        else
            raw="$(readelf -V "$binary" 2>/dev/null || true)"
        fi
        floor="$(printf '%s\n' "$raw" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -Vu | tail -n 1 || true)"
        if [[ -n "$floor" ]]; then
            highest="$(printf '%s\n%s\n' "$highest" "$floor" | sed '/^$/d' | sort -Vu | tail -n 1)"
        fi
    done < <(find "$root" \( -name '*.so' -o -name '*.so.*' -o -path '*/bin/*' \) -type f -print0)
    printf '%s' "$highest"
}

smoke_env() {
    env -u PYTHONPATH -u PYTHONHOME -u PYTHONNOUSERSITE \
        -u ATILKURT_DOMAIN -u ATILKURT_USER -u ATILKURT_PASS \
        -u ATILKURT_DC_IP -u ATILKURT_OUTPUT \
        APPIMAGE_EXTRACT_AND_RUN=1 PYTHONIOENCODING=utf-8 \
        "$@"
}

run_bundled() {
    local target="$1"
    shift
    (
        cd -- "$scratch" || exit 1
        HOME=$scratch TMPDIR=$scratch smoke_env "$target" "$@" 2>&1
    )
}

assert_smoke() {
    local label="$1" target="$2" full="${3:-}"
    local version_output="" help_output="" doctor_output="" quality_output=""
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/atilkurt-appimage.XXXXXX")"
    log "Checking ${label}"
    if ! version_output="$(run_bundled "$target" --version)"; then
        printf '%s\n' "$version_output" >&2
        fail "${label} --version failed"
    fi
    if ! printf '%s\n' "$version_output" | grep -q '^AtilKurt '; then
        fail "Unexpected version output: ${version_output}"
    fi
    log "${label} version: ${version_output}"
    if ! help_output="$(run_bundled "$target" --help)"; then
        printf '%s\n' "$help_output" >&2
        fail "${label} --help failed"
    fi
    if ! printf '%s\n' "$help_output" | grep -q -- '--domain'; then
        fail "${label} help text does not mention --domain"
    fi
    if ! doctor_output="$(run_bundled "$target" doctor)"; then
        printf '%s\n' "$doctor_output" >&2
        fail "${label} doctor failed"
    fi
    printf '%s\n' "$doctor_output"
    if ! printf '%s\n' "$doctor_output" | grep -q '\[pass\] impacket:'; then
        fail "${label} did not load impacket"
    fi
    if ! printf '%s\n' "$doctor_output" | grep -q '\[pass\] ca_store:'; then
        fail "${label} did not load a certificate store"
    fi
    if printf '%s\n' "$doctor_output" | grep -q '\[fail\]'; then
        fail "${label} doctor reported a failed check"
    fi
    if [[ "$full" == "full" ]]; then
        if ! quality_output="$(run_bundled "$target" quality)"; then
            printf '%s\n' "$quality_output" >&2
            fail "${label} quality command failed"
        fi
        printf '%s\n' "$quality_output"
    fi
    rm -rf -- "$scratch"
    scratch=""
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi
[[ $# -eq 0 ]] || fail "This script does not take arguments. Run it with --help for usage."
[[ "$(uname -s)" == "Linux" ]] || fail "AppImage builds require Linux."
need curl
need tar
need python3
need sha256sum
need awk
need find

umask 022
case "$(uname -m)" in
    x86_64)
        arch="x86_64"
        triple="x86_64-unknown-linux-gnu"
        ;;
    aarch64 | arm64)
        arch="aarch64"
        triple="aarch64-unknown-linux-gnu"
        ;;
    *) fail "Unsupported architecture: $(uname -m). Build on x86_64 or aarch64 Linux." ;;
esac

python_version="${ATILKURT_APPIMAGE_PYTHON:-3.12}"
[[ "$python_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || fail "ATILKURT_APPIMAGE_PYTHON must look like 3.12 or 3.12.8"
version="$(python3 - "$ROOT/pyproject.toml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
if not match:
    raise SystemExit("version was not found in pyproject.toml")
print(match.group(1))
PY
)"
[[ "$version" =~ ^[A-Za-z0-9._+-]+$ ]] || fail "Unsupported project version: ${version}"

work="${ROOT}/build/appimage"
cache="${work}/cache"
app_dir="${work}/AtilKurt.AppDir"
stage="${work}/source"
mkdir -p -- "$cache"
rm -rf -- "$app_dir" "$stage"

if [[ -n "${ATILKURT_PYTHON_TARBALL_URL:-}" ]]; then
    python_url="$ATILKURT_PYTHON_TARBALL_URL"
    python_name="$(basename -- "$python_url")"
    python_sha_url="${ATILKURT_PYTHON_TARBALL_SHA256_URL:-${python_url}.sha256}"
else
    release_json="${work}/python-build-standalone-release.json"
    selection="${work}/python-asset.txt"
    log "Resolving CPython ${python_version} for ${triple}"
    fetch "https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest" "$release_json" quiet
    if ! select_python_asset "$release_json" "$python_version" "$triple" "$selection"; then
        fail "Could not select a CPython build"
    fi
    python_url="$(sed -n '1p' "$selection")"
    python_sums_url="$(sed -n '2p' "$selection")"
    python_name="$(sed -n '3p' "$selection")"
    [[ -n "$python_url" && -n "$python_sums_url" && -n "$python_name" ]] || fail "CPython asset selection was incomplete"
fi
require_https_name "$python_url" "$python_name"
log "CPython archive: ${python_name}"
if [[ -n "${ATILKURT_PYTHON_TARBALL_URL:-}" ]]; then
    fetch_verified "$python_url" "${cache}/${python_name}" "$python_sha_url"
else
    require_https_name "$python_sums_url" "SHA256SUMS"
    fetch "$python_sums_url" "${work}/SHA256SUMS" quiet || fail "Download failed: ${python_sums_url}"
    python_sha="$(
        awk -v name="$python_name" '
            function base(path) {
                sub(/^.*\//, "", path)
                return path
            }
            {
                hash = $1
                file = $2
                sub(/^\*/, "", file)
                if (file == name || base(file) == name) {
                    print hash
                    exit
                }
            }
        ' "${work}/SHA256SUMS"
    )"
    fetch_checked "$python_url" "${cache}/${python_name}" "$python_sha"
fi

log "Extracting the private CPython runtime"
extract_python "${cache}/${python_name}" "${app_dir}/usr"
python="${app_dir}/usr/bin/python3"
python_elf="$(readlink -f "$python")"
if command -v ldd >/dev/null 2>&1 && ldd "$python_elf" | grep -q 'not found'; then
    ldd "$python_elf" >&2 || true
    fail "Bundled Python is missing shared libraries on this machine"
fi

log "Installing AtilKurt and its runtime dependencies"
stage_source "$stage"
if ! env -u PYTHONPATH -u PYTHONHOME PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
    "$python" -m pip --version >/dev/null 2>&1; then
    env -u PYTHONPATH -u PYTHONHOME PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
        "$python" -m ensurepip --upgrade
fi
env -u PYTHONPATH -u PYTHONHOME \
    PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore \
    "$python" -m pip install --no-cache-dir "$stage" certifi
rm -rf -- "$stage"
[[ -f "${app_dir}/usr/bin/atilkurt" ]] || fail "pip did not install the atilkurt command"
rewrite_python_shebangs "${app_dir}/usr/bin"
ln -sfn atilkurt "${app_dir}/usr/bin/AtilKurt"
ln -sfn atilkurt "${app_dir}/usr/bin/Atilkurt"
rm -rf -- "${app_dir}/usr/include" "${app_dir}/usr/share/man"
assert_runtime_libraries "${app_dir}/usr"

log "Checking bundled imports and report assets"
env -u PYTHONPATH -u PYTHONHOME PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
    "$python" - <<'PY'
import certifi
import cryptography
import ldap3
import Crypto
import OpenSSL
import PIL
import impacket
import reportlab
from importlib.metadata import version
from pathlib import Path
import reporting.html_report as html_report

root = Path(html_report.__file__).resolve().parent
required = (
    "logo.png",
    "assessment_workspace.js",
    "governance.js",
    "governance.css",
    "product_workspace.js",
    "vendor/fonts/DejaVuSans.ttf",
    "vendor/bootstrap.min.css",
    "vendor/webfonts/fa-solid-900.woff2",
)
missing = [name for name in required if not (root / name).is_file()]
if missing:
    raise SystemExit("missing report assets: " + ", ".join(missing))
print("imports-ok", version("atilkurt"), certifi.where())
PY

icon_source="${ROOT}/reporting/logo.png"
icon_dest="${app_dir}/atilkurt.png"
[[ -f "$icon_source" ]] || fail "Missing application icon: ${icon_source}"
if command -v magick >/dev/null 2>&1 &&
    magick "$icon_source" -background none -gravity center -extent 1:1 -resize 256x256 "$icon_dest"; then
    :
elif command -v convert >/dev/null 2>&1 &&
    convert "$icon_source" -background none -gravity center -extent 1:1 -resize 256x256 "$icon_dest"; then
    :
else
    cp -a -- "$icon_source" "$icon_dest"
fi
write_desktop "${app_dir}/atilkurt.desktop" "$version"
write_apprun "${app_dir}/AppRun"
assert_smoke "AppDir" "${app_dir}/AppRun"

if [[ -n "${ATILKURT_APPIMAGETOOL:-}" ]]; then
    [[ -x "${ATILKURT_APPIMAGETOOL}" ]] || fail "ATILKURT_APPIMAGETOOL is not executable: ${ATILKURT_APPIMAGETOOL}"
    appimagetool="$ATILKURT_APPIMAGETOOL"
else
    tool_url="${ATILKURT_APPIMAGETOOL_URL:-https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${arch}.AppImage}"
    tool_name="$(basename -- "$tool_url")"
    require_https_name "$tool_url" "$tool_name"
    appimagetool="${cache}/${tool_name}"
    fetch "$tool_url" "$appimagetool"
    chmod 755 "$appimagetool"
    if fetch "${tool_url}.sha256" "${appimagetool}.sha256" quiet; then
        tool_expected="$(awk 'NF { print $1; exit }' "${appimagetool}.sha256")"
        tool_actual="$(sha256sum "$appimagetool" | awk '{print $1}')"
        if [[ ! "$tool_expected" =~ ^[0-9A-Fa-f]{64}$ || "${tool_actual,,}" != "${tool_expected,,}" ]]; then
            fail "Checksum mismatch for appimagetool"
        fi
    else
        rm -f -- "${appimagetool}.sha256"
        log "No checksum published for appimagetool; downloaded the upstream continuous release"
    fi
fi

output="${ATILKURT_APPIMAGE_OUTPUT:-${ROOT}/dist/AtilKurt-${version}-${arch}.AppImage}"
mkdir -p -- "$(dirname -- "$output")"
output="$(cd -- "$(dirname -- "$output")" && pwd -P)/$(basename -- "$output")"
log "Packing ${output}"
env -u PYTHONPATH APPIMAGE_EXTRACT_AND_RUN=1 ARCH="$arch" VERSION="$version" \
    "$appimagetool" "$app_dir" "$output"
chmod 755 "$output"
assert_smoke "AppImage" "$output" full

floor="$(glibc_floor "${app_dir}/usr")"
size="$(du -h -- "$output" | awk '{print $1}')"
if command -v file >/dev/null 2>&1; then
    file -- "$output" || true
fi
log "AppImage: ${output}"
log "Size: ${size}"
if [[ -n "$floor" ]]; then
    log "Minimum glibc: ${floor}"
else
    log "Minimum glibc: unknown (install binutils and rebuild to print it)"
fi
log "Copy this file to another Linux ${arch} machine and run it. Python is inside the file."
rm -rf -- "$app_dir"
