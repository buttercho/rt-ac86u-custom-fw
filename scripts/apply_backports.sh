#!/usr/bin/env bash
# ==============================================================================
# apply_backports.sh — Deterministic Dependency Backport & Patch Orchestrator
# Target: ASUS RT-AC86U (BCM4906 / 94908HND) — Asuswrt-Merlin 386.14_2-sec2026
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FW_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PATCH_DIR="${FW_ROOT}/patches"

EXPECTED_BASE_COMMIT="6a5df61aab6f3fa2dffc518994d42e4f2a27fb2b" # 386.14_2
MERLIN_388_COMMIT="da266b3ee3694fd7b2de2f6ae2be42fac7988ac7"    # 3004.388.13_2 (2026-12-11)

# Cryptographically pinned upstream release tarballs (zero unverified downloads)
ZLIB_VERSION="1.3.2"
ZLIB_URL="https://github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz"
ZLIB_SHA256="bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16"

EXPAT_VERSION="2.11.0"
EXPAT_URL="https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.gz"
EXPAT_SHA256="b3e3fcbb629e4d357a9cc0af5b146b85959bcf1cefe87e529d2c0a9234be737f"

SQLITE_AMALGAMATION="3540100"
SQLITE_URL="https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip"
SQLITE_SHA3_256="92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30"

OPENVPN_BASE_VER="2.6.12"
OPENVPN_BASE_URL="https://github.com/OpenVPN/openvpn/releases/download/v2.6.12/openvpn-2.6.12.tar.gz"
OPENVPN_BASE_SHA256="1c610fddeb686e34f1367c347e027e418e07523a10f4d8ce4a2c2af2f61a1929"

OPENVPN_NEW_VER="2.6.23"
OPENVPN_NEW_URL="https://github.com/OpenVPN/openvpn/releases/download/v2.6.23/openvpn-2.6.23.tar.gz"
OPENVPN_NEW_SHA256="4041c709162bec1325abf5aa8cf27a255cc477c634b15ee310411c701fc40a96"

DROPBEAR_BASE_VER="2026.94"
DROPBEAR_BASE_URL="https://matt.ucc.asn.au/dropbear/releases/dropbear-2026.94.tar.bz2"
DROPBEAR_BASE_SHA256="e098034a843699200c8c977a991fff73159735bf795d5f72ef672c41a6b1ae81"

DROPBEAR_NEW_VER="2026.95"
DROPBEAR_NEW_URL="https://matt.ucc.asn.au/dropbear/releases/dropbear-2026.95.tar.bz2"
DROPBEAR_NEW_SHA256="931b8ed5e8f5493951af656bf0e52164e7cc49a073f8942fabb580472680ad36"

MODE="full"
MERLIN_DIR=""

usage() {
    cat <<EOF
Usage: $0 [--patches-only | --check-only] <path-to-asuswrt-merlin.ng>

Modes:
  (default)       Full CI mode: verifies 386.14_2 commit, syncs pinned 3004.388
                  drop-in packages, fetches & hash-verifies upstream tarballs,
                  applies surgical C backports, and applies patches/001..005.
  --patches-only  Offline mode: applies patches/001..005 directly without network.
  --check-only    Dry-run mode: verifies patches/001..005 apply cleanly with
                  zero fuzz via 'git apply --check --verbose' (mutates nothing).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --patches-only)
            MODE="patches-only"
            shift
            ;;
        --check-only)
            MODE="check-only"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            MERLIN_DIR="$1"
            shift
            ;;
    esac
done

if [[ -z "${MERLIN_DIR}" || ! -d "${MERLIN_DIR}/.git" ]]; then
    echo "ERROR: Valid path to asuswrt-merlin.ng git checkout required." >&2
    usage >&2
    exit 1
fi

MERLIN_DIR="$(cd "${MERLIN_DIR}" && pwd)"
echo "==> [apply_backports] Target repo: ${MERLIN_DIR} (mode=${MODE})"

HEAD_COMMIT="$(git -C "${MERLIN_DIR}" rev-parse HEAD)"
if [[ "${HEAD_COMMIT}" != "${EXPECTED_BASE_COMMIT}" ]]; then
    echo "ERROR: Expected baseline commit ${EXPECTED_BASE_COMMIT} (386.14_2), got ${HEAD_COMMIT}" >&2
    exit 1
fi
echo "==> [apply_backports] Verified baseline HEAD = ${HEAD_COMMIT} (386.14_2)"

if [[ "${MODE}" == "check-only" ]]; then
    echo "==> [apply_backports] Dry-run checking modular patches (001..005)..."
    # Note: patches 001..005 are sequential; verify them in an isolated temporary index/worktree
    # or sequentially when files don't overlap. Since 002 & 005 both touch shared/defaults.c and
    # 003 & 004 both touch rc/services.c, verify sequential application in a tiny scratch git repo!
    python3 - "${MERLIN_DIR}" "${PATCH_DIR}" <<'PYEOF'
import glob, os, shutil, subprocess, sys, tempfile

merlin_dir, patch_dir = sys.argv[1], sys.argv[2]
patches = sorted(glob.glob(os.path.join(patch_dir, "*.patch")))
if len(patches) < 5:
    raise SystemExit(f"ERROR: Expected >=5 patches in {patch_dir}, found {len(patches)}")

touched = set()
for p in patches:
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("+++ b/"):
                touched.add(line[6:].strip())

with tempfile.TemporaryDirectory(prefix="stage1_patch_check_") as tmp:
    subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
    for rel in sorted(touched):
        src = os.path.join(merlin_dir, rel)
        if not os.path.isfile(src):
            raise SystemExit(f"ERROR: Missing target file in baseline checkout: {rel}")
        dst = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
    for p in patches:
        print(f"  -> git apply --verbose {os.path.basename(p)}")
        subprocess.run(["git", "apply", "--verbose", p], cwd=tmp, check=True)
print(f"==> [apply_backports] All {len(patches)} sequential patches verified with ZERO fuzz/rejects.")
PYEOF
    exit 0
fi

download_and_verify() {
    local url="$1"
    local dest="$2"
    local algo="$3"
    local expected_hash="$4"

    echo "  -> Downloading $(basename "${dest}")..."
    curl -fsSL --retry 3 --connect-timeout 20 -o "${dest}" "${url}"

    local actual_hash
    if [[ "${algo}" == "sha256" ]]; then
        actual_hash="$(sha256sum "${dest}" | awk '{print $1}')"
    elif [[ "${algo}" == "sha3_256" ]]; then
        actual_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha3_256(open(sys.argv[1],"rb").read()).hexdigest())' "${dest}")"
    else
        echo "ERROR: Unsupported hash algorithm ${algo}" >&2
        exit 1
    fi

    if [[ "${actual_hash}" != "${expected_hash}" ]]; then
        echo "FATAL: Hash mismatch for $(basename "${dest}")!" >&2
        echo "  Expected (${algo}): ${expected_hash}" >&2
        echo "  Actual   (${algo}): ${actual_hash}" >&2
        exit 1
    fi
    echo "  -> Verified ${algo}: ${actual_hash}"
}

if [[ "${MODE}" == "full" ]]; then
    echo "==> [Step 1/4] Syncing proven Tier-1/Tier-2 packages from Merlin 3004.388 (${MERLIN_388_COMMIT})..."
    if ! git -C "${MERLIN_DIR}" cat-file -e "${MERLIN_388_COMMIT}^{commit}" 2>/dev/null; then
        git -C "${MERLIN_DIR}" fetch --depth=1 origin "${MERLIN_388_COMMIT}"
    fi

    BACKPORT_PATHS=(
        "release/src/router/dnsmasq"
        "release/src/router/nettle"
        "release/src/router/dropbear"
        "release/src/router/miniupnpd"
        "release/src/router/curl"
        "release/src/router/wget"
        "release/src/router/haveged"
        "release/src/router/nano"
        "release/src/router/libcap-ng"
        "release/src/router/wsdd2"
        "release/src/router/wireguard-tools"
        "release/src/router/openssl-1.1"
        "release/src/router/rom/certs/ca-bundle.crt"
    )

    for rel_path in "${BACKPORT_PATHS[@]}"; do
        echo "  -> Syncing ${rel_path} from 3004.388..."
        rm -rf "${MERLIN_DIR}/${rel_path}"
        git -C "${MERLIN_DIR}" checkout "${MERLIN_388_COMMIT}" -- "${rel_path}"
    done

    # Normalize wget 1.25.0 version metadata (3004.388 NEWS is 1.25.0 while .tarball-version stayed 1.24.5)
    if [[ -f "${MERLIN_DIR}/release/src/router/wget/NEWS" ]] && grep -q '1\.25\.0' "${MERLIN_DIR}/release/src/router/wget/NEWS"; then
        printf '1.25.0\n' > "${MERLIN_DIR}/release/src/router/wget/.tarball-version"
        if [[ -f "${MERLIN_DIR}/release/src/router/wget/configure" ]]; then
            sed -i \
                -e "s/PACKAGE_VERSION='1\.24\.5'/PACKAGE_VERSION='1.25.0'/g" \
                -e "s/PACKAGE_STRING='wget 1\.24\.5'/PACKAGE_STRING='wget 1.25.0'/g" \
                -e 's/ VERSION="1\.24\.5"/ VERSION="1.25.0"/g' \
                "${MERLIN_DIR}/release/src/router/wget/configure"
        fi
    fi

    # Preserve pre-generated Autotools timestamps on 3004.388 dropbear (AC_PREREQ 2.70) & wget (automake 1.17)
    # so Ubuntu 20.04 (autoconf 2.69 / automake 1.16.1) never attempts spurious maintainer-mode regeneration
    python3 - "${MERLIN_DIR}" <<'PYEOF'
import os, re, sys, time

router_dir = os.path.join(sys.argv[1], "release/src/router")

def stamp_package(pkg_dir: str, src_names: set[str], stages: list[tuple[set[str], float]]) -> None:
    if not os.path.isdir(pkg_dir):
        return
    max_src = 0.0
    paths_by_name: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(pkg_dir):
        for fn in files:
            full = os.path.join(root, fn)
            st = os.stat(full)
            if fn in src_names or fn.endswith(".m4") or fn.endswith(".ac") or fn == "Makefile.am":
                if fn != "aclocal.m4":
                    max_src = max(max_src, st.st_mtime)
            paths_by_name.setdefault(fn, []).append(full)
    base = max(time.time(), max_src)
    for target_names, offset in stages:
        ts = base + offset
        for fn, matched in paths_by_name.items():
            if fn in target_names or any(fn.startswith(t[:-1]) for t in target_names if t.endswith("*")):
                for full in matched:
                    os.utime(full, (ts, ts))

stamp_package(
    os.path.join(router_dir, "dropbear"),
    {"configure.ac", "configure.in"},
    [({"aclocal.m4"}, 4.0), ({"configure"}, 5.0), ({"config.h.in", "stamp-h.in"}, 6.0)],
)
stamp_package(
    os.path.join(router_dir, "wget"),
    {"configure.ac", "Makefile.am", ".tarball-version"},
    [({"aclocal.m4"}, 5.0), ({"configure"}, 6.0), ({"config.h.in*"}, 7.0), ({"Makefile.in"}, 8.0)],
)
PYEOF

    # Fail-closed sanity assertions on 3004.388.13_2 backports
    grep -q '(MAXDNAME \* 2) + 1' "${MERLIN_DIR}/release/src/router/dnsmasq/src/dnsmasq.h" \
        || { echo "FATAL: dnsmasq union bigname overflow fix missing!" >&2; exit 1; }
    grep -q 'EC_R_INVALID_GROUP_ORDER' "${MERLIN_DIR}/release/src/router/openssl-1.1/crypto/ec/ec_key.c" \
        || { echo "FATAL: openssl-1.1 CVE-2026-107496 EC order guard missing!" >&2; exit 1; }
    grep -q 'preserve_cnt' "${MERLIN_DIR}/release/src/router/openssl-1.1/crypto/pem/pem_info.c" \
        || { echo "FATAL: openssl-1.1 CVE-2026-107493 PEM_X509_INFO fix missing!" >&2; exit 1; }
    grep -q 'mx_value <= 0' "${MERLIN_DIR}/release/src/router/miniupnpd/minissdp.c" \
        || { echo "FATAL: miniupnpd CVE-2026-107159 mx_value guard missing!" >&2; exit 1; }
    if grep -q 'emSign ECC Root CA - G3' "${MERLIN_DIR}/release/src/router/rom/certs/ca-bundle.crt"; then
        echo "FATAL: Distrusted emSign ECC Root CA - G3 still present in ca-bundle.crt!" >&2
        exit 1
    fi

    echo "==> [Step 2/4] Downloading & verifying SONAME-locked upstream release tarballs..."
    TMP_DL="$(mktemp -d -t ac86u_backports_XXXXXX)"
    trap 'rm -rf "${TMP_DL}"' EXIT

    # 2a. zlib 1.3.2 (keeps libz.so.1, fixes CVE-2022-37434, CVE-2023-45853, CVE-2026-27171)
    download_and_verify "${ZLIB_URL}" "${TMP_DL}/zlib.tar.gz" "sha256" "${ZLIB_SHA256}"
    rm -rf "${MERLIN_DIR}/release/src/router/zlib"
    mkdir -p "${MERLIN_DIR}/release/src/router/zlib"
    tar -xzf "${TMP_DL}/zlib.tar.gz" --strip-components=1 -C "${MERLIN_DIR}/release/src/router/zlib"

    # 2b. expat 2.11.0 (replaces expat-2.0.1 in-place, keeps libexpat.so.1; fixes CVE-2026-134703/124317/128241)
    download_and_verify "${EXPAT_URL}" "${TMP_DL}/expat.tar.gz" "sha256" "${EXPAT_SHA256}"
    rm -rf "${MERLIN_DIR}/release/src/router/expat-2.0.1"
    mkdir -p "${MERLIN_DIR}/release/src/router/expat-2.0.1"
    tar -xzf "${TMP_DL}/expat.tar.gz" --strip-components=1 -C "${MERLIN_DIR}/release/src/router/expat-2.0.1"

    # 2c. SQLite 3.54.1 amalgamation (keeps Merlin's configure.ac/Makefile.am & libsqlite3.so.0)
    download_and_verify "${SQLITE_URL}" "${TMP_DL}/sqlite.zip" "sha3_256" "${SQLITE_SHA3_256}"
    python3 -c '
import shutil, sys, zipfile
zip_path, dst_dir = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zip_path) as zf:
    for member in zf.namelist():
        base = member.rsplit("/", 1)[-1]
        if base in ("sqlite3.c", "sqlite3.h", "sqlite3ext.h", "shell.c"):
            with zf.open(member) as src, open(f"{dst_dir}/{base}", "wb") as dst:
                shutil.copyfileobj(src, dst)
' "${TMP_DL}/sqlite.zip" "${MERLIN_DIR}/release/src/router/sqlite"
    grep -q '3.54.1' "${MERLIN_DIR}/release/src/router/sqlite/sqlite3.h" \
        || { echo "FATAL: SQLite 3.54.1 amalgamation replacement failed!" >&2; exit 1; }

    # 2d. OpenVPN 2.6.23 while preserving 100% of Merlin's #ifdef ASUSWRT custom patches
    download_and_verify "${OPENVPN_BASE_URL}" "${TMP_DL}/openvpn-base.tar.gz" "sha256" "${OPENVPN_BASE_SHA256}"
    download_and_verify "${OPENVPN_NEW_URL}" "${TMP_DL}/openvpn-new.tar.gz" "sha256" "${OPENVPN_NEW_SHA256}"
    mkdir -p "${TMP_DL}/ovpn-stock-base" "${TMP_DL}/ovpn-new"
    tar -xzf "${TMP_DL}/openvpn-base.tar.gz" --strip-components=1 -C "${TMP_DL}/ovpn-stock-base"
    tar -xzf "${TMP_DL}/openvpn-new.tar.gz" --strip-components=1 -C "${TMP_DL}/ovpn-new"

    # Preserve Merlin's autogen.sh (absent from upstream make dist tarballs, needed by Makefile)
    cp -p "${MERLIN_DIR}/release/src/router/openvpn/autogen.sh" "${TMP_DL}/ovpn-new/autogen.sh"
    chmod +x "${TMP_DL}/ovpn-new/autogen.sh"

    # Extract exact .c/.h and Makefile.am diffs only (ignoring Automake Makefile.in drift)
    # and copy Merlin-only source files (e.g., src/openvpn/clinat.{c,h}) into ovpn-new/src.
    python3 - "${TMP_DL}/ovpn-stock-base/src" "${MERLIN_DIR}/release/src/router/openvpn/src" "${TMP_DL}/ovpn-new/src" "${TMP_DL}/merlin-openvpn-c.patch" "${TMP_DL}/merlin-openvpn-am.patch" <<'PYEOF'
import os, shutil, subprocess, sys

base_src, merlin_src, new_src, c_patch_path, am_patch_path = sys.argv[1:6]
c_chunks, am_chunks = [], []

for root, _dirs, files in os.walk(merlin_src):
    for fn in sorted(files):
        if not (fn.endswith(".c") or fn.endswith(".h") or fn == "Makefile.am"):
            continue
        merlin_f = os.path.join(root, fn)
        rel = os.path.relpath(merlin_f, merlin_src)
        base_f = os.path.join(base_src, rel)
        if not os.path.exists(base_f):
            dst_f = os.path.join(new_src, rel)
            os.makedirs(os.path.dirname(dst_f), exist_ok=True)
            shutil.copy2(merlin_f, dst_f)
            print(f"  -> Copied Merlin-only OpenVPN file: src/{rel}")
            continue
        proc = subprocess.run(
            ["diff", "-u", "--label", f"a/{rel}", base_f, "--label", f"b/{rel}", merlin_f],
            capture_output=True,
            text=True,
        )
        if proc.returncode not in (0, 1):
            raise SystemExit(f"FATAL: diff failed for {rel}: {proc.stderr}")
        if proc.returncode == 1:
            if fn == "Makefile.am":
                am_chunks.append(proc.stdout)
            else:
                c_chunks.append(proc.stdout)

with open(c_patch_path, "w", encoding="utf-8") as fh:
    fh.write("".join(c_chunks))
with open(am_patch_path, "w", encoding="utf-8") as fh:
    fh.write("".join(am_chunks))
print(f"  -> Extracted OpenVPN diffs: {len(c_chunks)} .c/.h file(s), {len(am_chunks)} Makefile.am file(s)")
PYEOF

    if [[ -s "${TMP_DL}/merlin-openvpn-c.patch" ]]; then
        echo "  -> Re-applying Merlin custom OpenVPN .c/.h patch onto OpenVPN ${OPENVPN_NEW_VER}..."
        patch -p1 --no-backup-if-mismatch --fuzz=0 -d "${TMP_DL}/ovpn-new/src" < "${TMP_DL}/merlin-openvpn-c.patch"
    fi
    if [[ -s "${TMP_DL}/merlin-openvpn-am.patch" ]]; then
        echo "  -> Re-applying Merlin custom OpenVPN Makefile.am patch onto OpenVPN ${OPENVPN_NEW_VER}..."
        patch -p1 --no-backup-if-mismatch --fuzz=2 -d "${TMP_DL}/ovpn-new/src" < "${TMP_DL}/merlin-openvpn-am.patch"
    fi
    OVPN_ORIG_REJ="$(find "${TMP_DL}/ovpn-new" \( -name '*.orig' -o -name '*.rej' \) | head -n 10 || true)"
    if [[ -n "${OVPN_ORIG_REJ}" ]]; then
        echo "FATAL: Leftover .orig/.rej files in OpenVPN ${OPENVPN_NEW_VER} tree:" >&2
        echo "${OVPN_ORIG_REJ}" >&2
        exit 1
    fi
    rm -rf "${MERLIN_DIR}/release/src/router/openvpn"
    mv "${TMP_DL}/ovpn-new" "${MERLIN_DIR}/release/src/router/openvpn"
    grep -rq 'ASUSWRT' "${MERLIN_DIR}/release/src/router/openvpn/src" \
        || { echo "FATAL: Merlin #ifdef ASUSWRT hooks missing after OpenVPN upgrade!" >&2; exit 1; }
    test -f "${MERLIN_DIR}/release/src/router/openvpn/src/openvpn/clinat.c" \
        || { echo "FATAL: Merlin clinat.c missing after OpenVPN upgrade!" >&2; exit 1; }
    test -x "${MERLIN_DIR}/release/src/router/openvpn/autogen.sh" \
        || { echo "FATAL: Merlin openvpn/autogen.sh missing after OpenVPN upgrade!" >&2; exit 1; }

    # 2e. Dropbear 2026.95 (fixes CVE-2026-146431 32-bit ECDSA timing leak + -c/-m OOB + authorized_keys perm)
    download_and_verify "${DROPBEAR_BASE_URL}" "${TMP_DL}/dropbear-base.tar.bz2" "sha256" "${DROPBEAR_BASE_SHA256}"
    download_and_verify "${DROPBEAR_NEW_URL}" "${TMP_DL}/dropbear-new.tar.bz2" "sha256" "${DROPBEAR_NEW_SHA256}"
    mkdir -p "${TMP_DL}/db-stock-base" "${TMP_DL}/db-new"
    tar -xjf "${TMP_DL}/dropbear-base.tar.bz2" --strip-components=1 -C "${TMP_DL}/db-stock-base"
    tar -xjf "${TMP_DL}/dropbear-new.tar.bz2" --strip-components=1 -C "${TMP_DL}/db-new"

    python3 - "${TMP_DL}/db-stock-base" "${MERLIN_DIR}/release/src/router/dropbear" "${TMP_DL}/db-new" "${TMP_DL}/merlin-dropbear.patch" <<'PYEOF'
import os, shutil, subprocess, sys

base_dir, merlin_dir, new_dir, patch_path = sys.argv[1:5]
chunks = []
skip_dirs = {".git", "autom4te.cache"}

for root, dirs, files in os.walk(merlin_dir):
    dirs[:] = [d for d in dirs if d not in skip_dirs]
    for fn in sorted(files):
        if not (fn.endswith(".c") or fn.endswith(".h") or fn == "Makefile.in"):
            continue
        merlin_f = os.path.join(root, fn)
        rel = os.path.relpath(merlin_f, merlin_dir)
        # src/sysoptions.h changed DROPBEAR_SERVER_TCP_FAST_OPEN 1->0 in 2026.95; patched explicitly in Step 3
        if rel == "src/sysoptions.h":
            continue
        base_f = os.path.join(base_dir, rel)
        if not os.path.exists(base_f):
            dst_f = os.path.join(new_dir, rel)
            os.makedirs(os.path.dirname(dst_f), exist_ok=True)
            shutil.copy2(merlin_f, dst_f)
            print(f"  -> Copied Merlin-only Dropbear file: {rel}")
            continue
        proc = subprocess.run(
            ["diff", "-u", "--label", f"a/{rel}", base_f, "--label", f"b/{rel}", merlin_f],
            capture_output=True,
            text=True,
        )
        if proc.returncode not in (0, 1):
            raise SystemExit(f"FATAL: diff failed for dropbear/{rel}: {proc.stderr}")
        if proc.returncode == 1:
            chunks.append(proc.stdout)

with open(patch_path, "w", encoding="utf-8") as fh:
    fh.write("".join(chunks))
print(f"  -> Extracted Dropbear Merlin diffs: {len(chunks)} file(s)")
PYEOF

    if [[ -s "${TMP_DL}/merlin-dropbear.patch" ]]; then
        echo "  -> Re-applying Merlin custom Dropbear patch onto Dropbear ${DROPBEAR_NEW_VER}..."
        patch -p1 --no-backup-if-mismatch --fuzz=2 -d "${TMP_DL}/db-new" < "${TMP_DL}/merlin-dropbear.patch"
    fi
    DB_ORIG_REJ="$(find "${TMP_DL}/db-new" \( -name '*.orig' -o -name '*.rej' \) | head -n 10 || true)"
    if [[ -n "${DB_ORIG_REJ}" ]]; then
        echo "FATAL: Leftover .orig/.rej files in Dropbear ${DROPBEAR_NEW_VER} tree:" >&2
        echo "${DB_ORIG_REJ}" >&2
        exit 1
    fi
    rm -rf "${MERLIN_DIR}/release/src/router/dropbear"
    mv "${TMP_DL}/db-new" "${MERLIN_DIR}/release/src/router/dropbear"
    grep -q '2026\.95' "${MERLIN_DIR}/release/src/router/dropbear/src/sysoptions.h" \
        || { echo "FATAL: Dropbear 2026.95 version marker missing!" >&2; exit 1; }
    # Re-stamp pre-generated Autotools outputs on freshly unpacked Dropbear 2026.95
    python3 - "${MERLIN_DIR}/release/src/router/dropbear" <<'PYEOF'
import os, sys, time
pkg_dir = sys.argv[1]
base = time.time() + 10.0
for names, offset in [({"aclocal.m4"}, 4.0), ({"configure"}, 5.0), ({"config.h.in", "stamp-h.in"}, 6.0)]:
    ts = base + offset
    for root, _dirs, files in os.walk(pkg_dir):
        for fn in files:
            if fn in names:
                os.utime(os.path.join(root, fn), (ts, ts))
PYEOF

    echo "==> [Step 3/4] Applying surgical C security fixes (BusyBox, libxml2, libovpn, OpenVPN, miniupnpd)..."
    python3 - "${MERLIN_DIR}" <<'PYEOF'
import os, re, sys

merlin = sys.argv[1]

def patch_exact(rel_path: str, old: str, new: str, label: str) -> None:
    full = os.path.join(merlin, rel_path)
    with open(full, "r", encoding="utf-8", errors="surrogateescape") as fh:
        data = fh.read()
    cnt = data.count(old)
    if cnt != 1:
        raise SystemExit(f"FATAL [{label}]: expected exact 1 match in {rel_path}, found {cnt}")
    data = data.replace(old, new, 1)
    with open(full, "w", encoding="utf-8", errors="surrogateescape") as fh:
        fh.write(data)
    print(f"  -> Patched {rel_path} ({label})")

# 1. BusyBox 1.25.1 udhcpc WAN DHCP integer underflow / OOB read (CVE-2026-88833)
patch_exact(
    "release/src/router/busybox/networking/udhcp/common.c",
    """\t\tlen = 2 + optionptr[OPT_LEN];
\t\trem -= len;
\t\tif (rem < 0)
\t\t\tgoto complain; /* complain and return NULL */""",
    """\t\tif (rem <= OPT_LEN)
\t\t\tgoto complain; /* CVE-2026-88833: prevent 1-byte OOB read on OPT_LEN */
\t\tlen = 2 + optionptr[OPT_LEN];
\t\trem -= len;
\t\tif (rem < 0)
\t\t\tgoto complain; /* complain and return NULL */""",
    "CVE-2026-88833 udhcp_get_option rem<=OPT_LEN"
)

patch_exact(
    "release/src/router/busybox/networking/udhcp/common.c",
    """\t\tif (optionptr[OPT_CODE] == DHCP_OPTION_OVERLOAD) {
\t\t\toverload |= optionptr[OPT_DATA];
\t\t\t/* fall through */
\t\t}""",
    """\t\tif (optionptr[OPT_CODE] == DHCP_OPTION_OVERLOAD) {
\t\t\tif (optionptr[OPT_LEN] >= 1)
\t\t\t\toverload |= optionptr[OPT_DATA];
\t\t\t/* fall through */
\t\t}""",
    "CVE-2026-88833 udhcp_get_option OVERLOAD len>=1"
)

# 2. BusyBox 1.25.1 tar symlink/hardlink traversal, NULL link_target & O_NOFOLLOW guard (CVE-2026-108119)
patch_exact(
    "release/src/router/busybox/archival/libarchive/data_extract_all.c",
    """\tif (archive_handle->ah_flags & ARCHIVE_CREATE_LEADING_DIRS) {
\t\tchar *slash = strrchr(dst_name, '/');
\t\tif (slash) {
\t\t\t*slash = '\\0';
\t\t\tbb_make_directory(dst_name, -1, FILEUTILS_RECUR);
\t\t\t*slash = '/';
\t\t}
\t}""",
    """\t/* CVE-2026-108119: refuse to traverse intermediate symlink components in dst_name */
\t{
\t\tchar *p = dst_name;
\t\twhile ((p = strchr(p, '/')) != NULL) {
\t\t\tif (p > dst_name) {
\t\t\t\tstruct stat check_st;
\t\t\t\t*p = '\\0';
\t\t\t\tif (lstat(dst_name, &check_st) == 0 && S_ISLNK(check_st.st_mode)) {
\t\t\t\t\t*p = '/';
\t\t\t\t\tbb_error_msg("refusing to extract through symlink %s", dst_name);
\t\t\t\t\tdata_skip(archive_handle);
\t\t\t\t\tgoto ret;
\t\t\t\t}
\t\t\t\t*p = '/';
\t\t\t}
\t\t\tp++;
\t\t}
\t}
\t/* CVE-2026-108119: validate hardlink & symlink targets BEFORE creating dirs or unlinking dst_name */
\tif (hard_link || S_ISLNK(file_header->mode)) {
\t\tconst char *lt = hard_link ? hard_link : file_header->link_target;
\t\tif (!lt
\t\t || lt[0] == '/'
\t\t || strcmp(lt, "..") == 0
\t\t || strncmp(lt, "../", 3) == 0
\t\t || strstr(lt, "/../") != NULL
\t\t || (strlen(lt) >= 3 && strcmp(lt + strlen(lt) - 3, "/..") == 0)
\t\t) {
\t\t\tbb_error_msg("skipping unsafe %slink %s", hard_link ? "hard" : "sym", dst_name);
\t\t\tdata_skip(archive_handle);
\t\t\tgoto ret;
\t\t}
\t}
\tif (archive_handle->ah_flags & ARCHIVE_CREATE_LEADING_DIRS) {
\t\tchar *slash = strrchr(dst_name, '/');
\t\tif (slash) {
\t\t\t*slash = '\\0';
\t\t\tbb_make_directory(dst_name, -1, FILEUTILS_RECUR);
\t\t\t*slash = '/';
\t\t}
\t}""",
    "CVE-2026-108119 tar intermediate symlink & pre-unlink link target guard"
)

patch_exact(
    "release/src/router/busybox/archival/libarchive/data_extract_all.c",
    """\t\tif (archive_handle->ah_flags & ARCHIVE_O_TRUNC)
\t\t\tflags = O_WRONLY | O_CREAT | O_TRUNC;
\t\tdst_nameN = dst_name;""",
    """\t\tif (archive_handle->ah_flags & ARCHIVE_O_TRUNC)
\t\t\tflags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
\t\tflags |= O_NOFOLLOW;
#endif
\t\tdst_nameN = dst_name;""",
    "CVE-2026-108119 tar S_IFREG O_NOFOLLOW leaf guard"
)

patch_exact(
    "release/src/router/busybox/archival/libarchive/data_extract_all.c",
    """\tcase S_IFLNK:
\t\t/* Symlink */
//TODO: what if file_header->link_target == NULL (say, corrupted tarball?)
\t\tres = symlink(file_header->link_target, dst_name);""",
    """\tcase S_IFLNK:
\t\t/* Symlink (target already validated pre-unlink; keep defensive NULL guard) */
\t\tif (!file_header->link_target)
\t\t\tbreak;
\t\tres = symlink(file_header->link_target, dst_name);""",
    "CVE-2026-108119 tar S_IFLNK NULL guard"
)

# 3. libxml2 2.10.4 xmlBuildQName 32-bit integer/stack overflow (CVE-2025-6021, keeps libxml2.so.2)
patch_exact(
    "release/src/router/libxml2/tree.c",
    """xmlBuildQName(const xmlChar *ncname, const xmlChar *prefix,
\t      xmlChar *memory, int len) {
    int lenn, lenp;
    xmlChar *ret;

    if (ncname == NULL) return(NULL);
    if (prefix == NULL) return((xmlChar *) ncname);

    lenn = strlen((char *) ncname);
    lenp = strlen((char *) prefix);

    if ((memory == NULL) || (len < lenn + lenp + 2)) {""",
    """xmlBuildQName(const xmlChar *ncname, const xmlChar *prefix,
\t      xmlChar *memory, int len) {
    size_t lenn, lenp;
    xmlChar *ret;

    if ((ncname == NULL) || (len < 0)) return(NULL);
    if (prefix == NULL) return((xmlChar *) ncname);

    lenn = strlen((char *) ncname);
    lenp = strlen((char *) prefix);
    if (lenn >= ((size_t)-1) - lenp - 2)
\treturn(NULL);

    if ((memory == NULL) || ((size_t) len < lenn + lenp + 2)) {""",
    "CVE-2025-6021 libxml2 xmlBuildQName size_t overflow fix"
)

# 4. libovpn >=2048-bit DH enforcement + fclose(NULL) fix
patch_exact(
    "release/src/router/libovpn/openvpn_setup.c",
    """\t\t\t\tif ((len != 0) && (len < 1024))
\t\t\t\t\tlogmessage("openvpn","WARNING: DH for server %d is too weak (%d bit, must be at least 1024 bit). Using a pre-generated 2048-bit PEM.", unit, len);
\t\t\t}
\t\t\tfclose(fp);
\t\t}
\t}

\tif (len < 1024) {\t// Provide a 2048-bit PEM, from RFC 3526.""",
    """\t\t\t\tif ((len != 0) && (len < 2048))
\t\t\t\t\tlogmessage("openvpn","WARNING: DH for server %d is too weak (%d bit, must be at least 2048 bit). Using a pre-generated 2048-bit PEM.", unit, len);
\t\t\t\tfclose(fp);
\t\t\t}
\t\t}
\t}

\tif (len < 2048) {\t// Enforce >= 2048-bit DH PEM for OpenVPN 2.6.23 / OpenSSL SECLEVEL""",
    "libovpn >=2048-bit DH & fclose(fp) NULL guard"
)

# 5. OpenSSL 1.1.1 backported test/recordlentest.c calls OpenSSL 3.x TEST_skip() missing from testutil.h
patch_exact(
    "release/src/router/openssl-1.1/test/recordlentest.c",
    """#ifdef OPENSSL_NO_AES
    if (test->cipher_type == SHORT_AEAD_RECORD_AES)
        return TEST_skip("AES is disabled");
#endif
#ifdef OPENSSL_NO_ARIA
    if (test->cipher_type == SHORT_AEAD_RECORD_ARIA)
        return TEST_skip("ARIA is disabled");
#endif
#if defined(OPENSSL_NO_CHACHA) || defined(OPENSSL_NO_POLY1305) \\
    || defined(OPENSSL_NO_EC)
    if (test->cipher_type == SHORT_AEAD_RECORD_CHACHA)
        return TEST_skip("ChaCha20-Poly1305 or EC is disabled");
#endif""",
    """#ifdef OPENSSL_NO_AES
    if (test->cipher_type == SHORT_AEAD_RECORD_AES)
        { TEST_info("AES is disabled"); return 1; }
#endif
#ifdef OPENSSL_NO_ARIA
    if (test->cipher_type == SHORT_AEAD_RECORD_ARIA)
        { TEST_info("ARIA is disabled"); return 1; }
#endif
#if defined(OPENSSL_NO_CHACHA) || defined(OPENSSL_NO_POLY1305) \\
    || defined(OPENSSL_NO_EC)
    if (test->cipher_type == SHORT_AEAD_RECORD_CHACHA)
        { TEST_info("ChaCha20-Poly1305 or EC is disabled"); return 1; }
#endif""",
    "openssl-1.1 recordlentest TEST_skip compat (TLS 1.2)"
)
patch_exact(
    "release/src/router/openssl-1.1/test/recordlentest.c",
    """#ifdef OPENSSL_NO_AES
    return TEST_skip("AES is disabled");
#endif""",
    """#ifdef OPENSSL_NO_AES
    { TEST_info("AES is disabled"); return 1; }
#endif""",
    "openssl-1.1 recordlentest TEST_skip compat (DTLS 1.2)"
)
recordlen_path = os.path.join(merlin, "release/src/router/openssl-1.1/test/recordlentest.c")
with open(recordlen_path, "r", encoding="utf-8", errors="surrogateescape") as fh:
    if "TEST_skip(" in fh.read():
        raise SystemExit("FATAL: remaining TEST_skip( call in openssl-1.1/test/recordlentest.c!")

# 6. Dropbear 2026.95: re-apply Merlin sysoptions.h #ifndef guards & strip 3004.388-only asus_openssl_crypt()
patch_exact(
    "release/src/router/dropbear/src/sysoptions.h",
    """/* IDENT_VERSION_PART is the optional part after "SSH-2.0-dropbear". Refer to RFC4253 for requirements. */
#ifndef IDENT_VERSION_PART
#define IDENT_VERSION_PART "_" DROPBEAR_VERSION
#endif
#define LOCAL_IDENT "SSH-2.0-dropbear" IDENT_VERSION_PART""",
    """#ifndef LOCAL_IDENT
/* IDENT_VERSION_PART is the optional part after "SSH-2.0-dropbear". Refer to RFC4253 for requirements. */
#ifndef IDENT_VERSION_PART
#define IDENT_VERSION_PART "_" DROPBEAR_VERSION
#endif
#define LOCAL_IDENT "SSH-2.0-dropbear" IDENT_VERSION_PART
#endif""",
    "dropbear 2026.95 sysoptions.h LOCAL_IDENT guard"
)
patch_exact(
    "release/src/router/dropbear/src/sysoptions.h",
    """#ifdef __linux__
#define DROPBEAR_SERVER_TCP_FAST_OPEN 0
#define DROPBEAR_CLIENT_TCP_FAST_OPEN 0""",
    """#ifdef __linux__
#ifndef DROPBEAR_SERVER_TCP_FAST_OPEN
#define DROPBEAR_SERVER_TCP_FAST_OPEN 0
#endif
#ifndef DROPBEAR_CLIENT_TCP_FAST_OPEN
#define DROPBEAR_CLIENT_TCP_FAST_OPEN 0
#endif""",
    "dropbear 2026.95 sysoptions.h TCP_FAST_OPEN guard"
)
patch_exact(
    "release/src/router/dropbear/src/svr-authpasswd.c",
    """\tchar * password = NULL;
\tchar crypt_buf[256] = {0};
\tunsigned int passwordlen;""",
    """\tchar * password = NULL;
\tunsigned int passwordlen;""",
    "dropbear svr-authpasswd remove unused crypt_buf"
)
patch_exact(
    "release/src/router/dropbear/src/svr-authpasswd.c",
    """\t\tpasswdcrypt = ses.authstate.pw_passwd;
\t\ttestcrypt = crypt(password, passwdcrypt);
\t\tif(testcrypt == NULL || *testcrypt == '\\0'){
\t\t\tasus_openssl_crypt(password, passwdcrypt, crypt_buf, sizeof(crypt_buf));
\t\t\ttestcrypt = crypt_buf;
\t\t}""",
    """\t\tpasswdcrypt = ses.authstate.pw_passwd;
\t\ttestcrypt = crypt(password, passwdcrypt);""",
    "dropbear svr-authpasswd remove 388-only asus_openssl_crypt"
)
db_passwd_path = os.path.join(merlin, "release/src/router/dropbear/src/svr-authpasswd.c")
with open(db_passwd_path, "r", encoding="utf-8", errors="surrogateescape") as fh:
    if "asus_openssl_crypt" in fh.read():
        raise SystemExit("FATAL: remaining asus_openssl_crypt call in dropbear/src/svr-authpasswd.c!")

# 7. OpenVPN 2.6.23: CVE-2026-142094 (drop UDP from unspecified source) & CVE-2026-84790 (reject NUL in cert subjects)
patch_exact(
    "release/src/router/openvpn/src/openvpn/forward.c",
    """    /* Remove socks header if applicable */
    socks_postprocess_incoming_link(c);

    perf_pop();""",
    """    /* Remove socks header if applicable */
    socks_postprocess_incoming_link(c);

    /* CVE-2026-142094: A datagram from an unspecified source address (0.0.0.0 or ::)
     * cannot be answered, and later processing assumes a defined peer */
    if (c->c2.buf.len > 0 && proto_is_udp(c->c2.link_socket->info.proto)
        && !link_socket_actual_defined(&c->c2.from))
    {
        msg(D_LINK_ERRORS, "UDP: dropping packet from unspecified source address");
        c->c2.buf.len = 0;
    }

    perf_pop();""",
    "CVE-2026-142094 OpenVPN drop UDP from unspecified source"
)
patch_exact(
    "release/src/router/openvpn/src/openvpn/ssl_verify_openssl.c",
    """    if (ASN1_STRING_to_UTF8(&buf, asn1) < 0)
    {
        return FAILURE;
    }

    strncpynt(out, (char *)buf, size);

    {
        const result_t ret = (strlen((char *)buf) < size) ? SUCCESS : FAILURE;
        OPENSSL_free(buf);
        return ret;
    }""",
    """    {
        int length = ASN1_STRING_to_UTF8(&buf, asn1);
        if (length < 0 || (size_t)length != strlen((char *)buf))
        {
            OPENSSL_free(buf);
            return FAILURE;
        }
    }

    strncpynt(out, (char *)buf, size);

    {
        const result_t ret = (strlen((char *)buf) < size) ? SUCCESS : FAILURE;
        OPENSSL_free(buf);
        return ret;
    }""",
    "CVE-2026-84790 OpenVPN extract_x509_field_ssl NUL-byte check"
)
patch_exact(
    "release/src/router/openvpn/src/openvpn/ssl_verify_openssl.c",
    """    X509_NAME_print_ex(subject_bio, X509_get_subject_name(cert),
                       0, XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN
                       |ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL);

    if (BIO_eof(subject_bio))
    {
        goto err;
    }

    BIO_get_mem_ptr(subject_bio, &subject_mem);""",
    """    /* CVE-2026-84790: inspect unescaped subject for embedded NUL bytes first */
    X509_NAME_print_ex(subject_bio, X509_get_subject_name(cert),
                       0, XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN
                       |ASN1_STRFLGS_UTF8_CONVERT);

    if (BIO_eof(subject_bio))
    {
        goto err;
    }

    BIO_get_mem_ptr(subject_bio, &subject_mem);
    if (memchr(subject_mem->data, 0, subject_mem->length) != NULL)
    {
        msg(M_WARN, "ERROR: Certificate subject contains a '\\\\0' byte.");
        goto err;
    }

    if (BIO_reset(subject_bio) != 1)
    {
        goto err;
    }
    X509_NAME_print_ex(subject_bio, X509_get_subject_name(cert),
                       0, XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN
                       |ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL);

    if (BIO_eof(subject_bio))
    {
        goto err;
    }

    BIO_get_mem_ptr(subject_bio, &subject_mem);""",
    "CVE-2026-84790 OpenVPN x509_get_subject NUL-byte check"
)

# 8. miniupnpd 2.3.11 -> 2.3.12 security backports (DeletePortMappingRange secure mode, malloc NULL, IPv6 PCP gate)
patch_exact(
    "release/src/router/miniupnpd/upnphttp.c",
    """\t\tif(!h->res_buf) {
\t\t\th->res_buf = malloc(256);
\t\t\th->res_buf_alloclen = 256;
\t\t}""",
    """\t\tif(!h->res_buf) {
\t\t\th->res_buf = malloc(256);
\t\t\tif(!h->res_buf) {
\t\t\t\tsyslog(LOG_ERR, "malloc error in ProcessHTTPPOST_upnphttp()");
\t\t\t\tCloseSocket_upnphttp(h);
\t\t\t\treturn;
\t\t\t}
\t\t\th->res_buf_alloclen = 256;
\t\t}""",
    "miniupnpd 2.3.12 ProcessHTTPPOST_upnphttp malloc NULL guard"
)
patch_exact(
    "release/src/router/miniupnpd/miniupnpd.c",
    """#if defined(ENABLE_IPV6) && defined(ENABLE_PCP)
\tif(!GETFLAG(IPV6DISABLEDMASK)) {
\t\tspcp_v6 = OpenAndConfPCPv6Socket();
\t}
#endif""",
    """#if defined(ENABLE_IPV6) && defined(ENABLE_PCP)
\tif(GETFLAG(ENABLENATPMPMASK) && !GETFLAG(IPV6DISABLEDMASK)) {
\t\tspcp_v6 = OpenAndConfPCPv6Socket();
\t}
#endif""",
    "miniupnpd 2.3.12 gate IPv6 PCP socket on ENABLENATPMPMASK"
)
patch_exact(
    "release/src/router/miniupnpd/commonrdr.h",
    """unsigned short *
get_portmappings_in_range(unsigned short startport, unsigned short endport,
                          int proto, unsigned int * number);""",
    """#include <netinet/in.h>
unsigned short *
get_portmappings_in_range(unsigned short startport, unsigned short endport,
                          int proto, in_addr_t iaddr, unsigned int * number);""",
    "miniupnpd 2.3.12 commonrdr.h iaddr filter param"
)
patch_exact(
    "release/src/router/miniupnpd/upnpredirect.h",
    """unsigned short *
upnp_get_portmappings_in_range(unsigned short startport,
                               unsigned short endport,
                               const char * protocol,
                               unsigned int * number);""",
    """#include <netinet/in.h>
unsigned short *
upnp_get_portmappings_in_range(unsigned short startport,
                               unsigned short endport,
                               const char * protocol,
                               in_addr_t iaddr,
                               unsigned int * number);""",
    "miniupnpd 2.3.12 upnpredirect.h iaddr filter param"
)
patch_exact(
    "release/src/router/miniupnpd/upnpredirect.c",
    """unsigned short *
upnp_get_portmappings_in_range(unsigned short startport,
                               unsigned short endport,
                               const char * protocol,
                               unsigned int * number)
{
\tint proto;
\tproto = proto_atoi(protocol);
\tif(!number)
\t\treturn NULL;
\treturn get_portmappings_in_range(startport, endport, proto, number);
}""",
    """unsigned short *
upnp_get_portmappings_in_range(unsigned short startport,
                               unsigned short endport,
                               const char * protocol,
                               in_addr_t iaddr,
                               unsigned int * number)
{
\tint proto;
\tproto = proto_atoi(protocol);
\tif(!number)
\t\treturn NULL;
\treturn get_portmappings_in_range(startport, endport, proto, iaddr, number);
}""",
    "miniupnpd 2.3.12 upnpredirect.c iaddr filter param"
)
patch_exact(
    "release/src/router/miniupnpd/netfilter/iptcrdr.c",
    """unsigned short *
get_portmappings_in_range(unsigned short startport, unsigned short endport,
                          int proto, unsigned int * number)
{
\tunsigned short * array;
\tunsigned int capacity;
\tunsigned short eport;
\tIPTC_HANDLE h;
\tconst struct ipt_entry * e;
\tconst struct ipt_entry_match *match;""",
    """unsigned short *
get_portmappings_in_range(unsigned short startport, unsigned short endport,
                          int proto, in_addr_t iaddr, unsigned int * number)
{
\tunsigned short * array;
\tunsigned int capacity;
\tunsigned short eport;
\tIPTC_HANDLE h;
\tconst struct ipt_entry * e;
\tconst struct ipt_entry_match *match;
\tconst struct ipt_entry_target *target;
\tconst struct ip_nat_multi_range *mr;""",
    "miniupnpd 2.3.12 iptcrdr.c iaddr filter signature"
)
patch_exact(
    "release/src/router/miniupnpd/netfilter/iptcrdr.c",
    """\t\t\t\tif(startport <= eport && eport <= endport)
\t\t\t\t{
\t\t\t\t\tif(*number >= capacity)""",
    """\t\t\t\ttarget = (const void *)e + e->target_offset;
\t\t\t\tmr = (const struct ip_nat_multi_range *)&target->data[0];
\t\t\t\tif(startport <= eport && eport <= endport
\t\t\t\t   && (iaddr == 0 || iaddr == mr->range[0].min_ip))
\t\t\t\t{
\t\t\t\t\tif(*number >= capacity)""",
    "miniupnpd 2.3.12 iptcrdr.c iaddr filter check"
)
patch_exact(
    "release/src/router/miniupnpd/upnpsoap.c",
    """\tport_list = upnp_get_portmappings_in_range(startport, endport,
\t                                           protocol, &number);""",
    """#ifdef ENABLE_IPV6
\tif(GETFLAG(SECUREMODEMASK) && h->ipv6)
\t{
\t\tSoapError(h, 606, "Action not authorized");
\t\tClearNameValueList(&data);
\t\treturn;
\t}
#endif
\tport_list = upnp_get_portmappings_in_range(startport, endport,
\t                                           protocol,
\t                                           GETFLAG(SECUREMODEMASK) ? h->clientaddr.s_addr : 0,
\t                                           &number);""",
    "miniupnpd 2.3.12 DeletePortMappingRange secure-mode iaddr/IPv6 filter"
)
patch_exact(
    "release/src/router/miniupnpd/upnpsoap.c",
    """\tport_list = upnp_get_portmappings_in_range(startport, endport,
\t                                           protocol, &list_size);""",
    """\tport_list = upnp_get_portmappings_in_range(startport, endport,
\t                                           protocol, 0, &list_size);""",
    "miniupnpd 2.3.12 GetListOfPortMappings wildcard iaddr"
)

# 9. Stamp firmware EXTENDNO so router WebUI & nvram display 386.14_2-<build_label> (default: sec2026.12)
build_label = os.environ.get("BUILD_LABEL", "sec2026.12").strip() or "sec2026.12"
if not re.fullmatch(r"[A-Za-z0-9._-]+", build_label):
    raise SystemExit(f"FATAL: Invalid BUILD_LABEL {build_label!r}")
patch_exact(
    "release/src-rt/version.conf",
    "EXTENDNO=2\n",
    f"EXTENDNO=2-{build_label}\n",
    f"version.conf EXTENDNO=2-{build_label}"
)
PYEOF
fi

echo "==> [Step 4/4] Applying modular RT-AC86U patches (001..005)..."
for patch_file in "${PATCH_DIR}"/00*.patch; do
    echo "  -> Applying $(basename "${patch_file}")..."
    git -C "${MERLIN_DIR}" apply --verbose "${patch_file}"
done

echo "==> [apply_backports] SUCCESS: Source tree is patched and ready for Stage 1/2 gates & build."
