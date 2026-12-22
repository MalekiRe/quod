#!/usr/bin/env bash
# ============================================================================
# Quod Reproducible Release Build & Staging Pipeline
#   - Pins deterministic build environment (LC_ALL=C, TZ=UTC, SOURCE_DATE_EPOCH, umask 022)
#   - Uses `glorious-build --frozen build --release` (locked + offline by default)
#   - Enforces `ldd` dynamic-link gate (ONLY libc.so.6 + libm.so.6 for quod-cpu)
#   - Enforces bit-exact `genesis verify` gate on mainnet.json and testnet.json
#   - Generates canonical sorted `SHA256SUMS` manifest & `BUILD_INFO.json`
#   - Optional `--verify-determinism` clean rebuild byte-for-byte comparison
#   - Optional `--tarball` deterministic gzipped release archive
# ============================================================================

set -euo pipefail
umask 022

export LC_ALL=C
export LANG=C
export TZ=UTC

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERIFY_SCRIPT="${SCRIPT_DIR}/verify-release.sh"

BUILD_CPU=1
BUILD_GPU=0
BUILD_DESKTOP=0
SKIP_BUILD=0
USE_FROZEN=1
VERIFY_DETERMINISM=0
MAKE_TARBALL=0
RUN_TESTS=0
TARGET_DIR="${REPO_ROOT}/target"
DIST_DIR=""

usage() {
    cat <<'EOF'
Usage: build-reproducible.sh [OPTIONS]

Options:
  --cpu-only              Build only `quod-cpu` (default; zero CUDA / SDL3 required)
  --with-gpu              Also build `quod` (CUDA sm_86 GPU+CPU binary)
  --with-desktop          Also build `quod-desktop` (SDL3 + D-Bus native desktop app)
  --all                   Build `quod-cpu`, `quod`, and `quod-desktop`
  --skip-build            Do not invoke glorious-build; package & verify existing binaries in --target-dir
  --no-frozen             Omit `--frozen` (`--locked --offline`) when invoking glorious-build
  --target-dir DIR        Custom glorious-build target directory (default: <repo>/target)
  --dist-dir DIR          Release output directory (default: <repo>/dist/quod-<version>-<gitsha>)
  --verify-determinism    Perform a second clean build of `quod-cpu` and verify identical SHA-256
  --tarball               Produce a deterministic `.tar.gz` archive (fixed mtime, owner 0:0, gzip -n)
  --run-tests             Run `quod-cpu cpu-verify-test` and `attack-test` during release verification
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --cpu-only)
            BUILD_CPU=1
            BUILD_GPU=0
            BUILD_DESKTOP=0
            shift
            ;;
        --with-gpu)
            BUILD_GPU=1
            shift
            ;;
        --with-desktop)
            BUILD_DESKTOP=1
            shift
            ;;
        --all)
            BUILD_CPU=1
            BUILD_GPU=1
            BUILD_DESKTOP=1
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --no-frozen)
            USE_FROZEN=0
            shift
            ;;
        --target-dir)
            [[ $# -ge 2 ]] || { echo "[FAIL] --target-dir requires a value" >&2; exit 2; }
            TARGET_DIR="$2"
            shift 2
            ;;
        --dist-dir)
            [[ $# -ge 2 ]] || { echo "[FAIL] --dist-dir requires a value" >&2; exit 2; }
            DIST_DIR="$2"
            shift 2
            ;;
        --verify-determinism)
            VERIFY_DETERMINISM=1
            shift
            ;;
        --tarball)
            MAKE_TARBALL=1
            shift
            ;;
        --run-tests)
            RUN_TESTS=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[FAIL] Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Derive deterministic SOURCE_DATE_EPOCH and version metadata
if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    GIT_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    GIT_SHORT="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD)"
    GIT_DIRTY="$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no | wc -l | tr -d ' ')"
    DEFAULT_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
else
    GIT_COMMIT="unknown"
    GIT_SHORT="nogit"
    GIT_DIRTY="0"
    DEFAULT_EPOCH="0"
fi
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$DEFAULT_EPOCH}"

PKG_VERSION="$(awk -F'"' '/^version[[:space:]]*=/ { print $2; exit }' "${REPO_ROOT}/pkg/quod-cpu/Glorious.toml")"
PKG_VERSION="${PKG_VERSION:-1.0.0}"
ARCH="$(uname -m)"

if [[ -z "$DIST_DIR" ]]; then
    DIST_DIR="${REPO_ROOT}/dist/quod-${PKG_VERSION}-${GIT_SHORT}-${ARCH}"
fi

GLORIOUS_BUILD_VER="unknown"
if command -v glorious-build >/dev/null 2>&1; then
    GLORIOUS_BUILD_VER="$(glorious-build --version 2>&1 | head -n 1 || echo "unknown")"
fi

echo "========================================================================"
echo "  QUOD REPRODUCIBLE RELEASE PIPELINE"
echo "========================================================================"
echo "  repo root          : ${REPO_ROOT}"
echo "  version            : ${PKG_VERSION}"
echo "  git commit         : ${GIT_COMMIT} (dirty_tracked=${GIT_DIRTY})"
echo "  SOURCE_DATE_EPOCH  : ${SOURCE_DATE_EPOCH}"
echo "  glorious-build     : ${GLORIOUS_BUILD_VER}"
echo "  target dir         : ${TARGET_DIR}"
echo "  dist dir           : ${DIST_DIR}"
echo "  packages           : cpu=${BUILD_CPU} gpu=${BUILD_GPU} desktop=${BUILD_DESKTOP}"
echo "  frozen             : ${USE_FROZEN}"
echo "========================================================================"

TMP_DETERMINISM_DIR=""
cleanup() {
    if [[ -n "$TMP_DETERMINISM_DIR" && -d "$TMP_DETERMINISM_DIR" ]]; then
        rm -rf "$TMP_DETERMINISM_DIR"
    fi
}
trap cleanup EXIT

run_glorious_build() {
    local pkg="$1"
    local out_target="$2"
    local -a cmd=(glorious-build --manifest-path "${REPO_ROOT}/Glorious.toml" --target-dir "$out_target")
    if [[ "$USE_FROZEN" -eq 1 ]]; then
        cmd+=(--frozen)
    fi
    cmd+=(build --release -p "$pkg")
    echo "[BUILD] ${cmd[*]}"
    "${cmd[@]}"
}

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    command -v glorious-build >/dev/null 2>&1 || { echo "[FAIL] glorious-build not found in PATH" >&2; exit 1; }
    if [[ "$BUILD_CPU" -eq 1 ]]; then
        run_glorious_build "quod_cpu" "$TARGET_DIR"
    fi
    if [[ "$BUILD_GPU" -eq 1 ]]; then
        run_glorious_build "quod" "$TARGET_DIR"
    fi
    if [[ "$BUILD_DESKTOP" -eq 1 ]]; then
        run_glorious_build "quod_desktop" "$TARGET_DIR"
    fi
else
    echo "[BUILD] --skip-build specified; using pre-built binaries in ${TARGET_DIR}/bin"
fi

# Optional clean rebuild determinism verification for quod-cpu
DETERMINISM_STATUS="not_checked"
if [[ "$VERIFY_DETERMINISM" -eq 1 ]]; then
    command -v glorious-build >/dev/null 2>&1 || { echo "[FAIL] glorious-build not found for --verify-determinism" >&2; exit 1; }
    TMP_DETERMINISM_DIR="$(mktemp -d)"
    echo "[DETERMINISM] Performing clean second build of quod_cpu in ${TMP_DETERMINISM_DIR}..."
    run_glorious_build "quod_cpu" "$TMP_DETERMINISM_DIR"
    sha_a="$(sha256sum "${TARGET_DIR}/bin/quod-cpu" | awk '{print $1}')"
    sha_b="$(sha256sum "${TMP_DETERMINISM_DIR}/bin/quod-cpu" | awk '{print $1}')"
    echo "      build 1 sha256: ${sha_a}"
    echo "      build 2 sha256: ${sha_b}"
    if [[ "$sha_a" != "$sha_b" ]]; then
        echo "[FAIL] Non-deterministic quod-cpu build detected!" >&2
        exit 1
    fi
    DETERMINISM_STATUS="verified_bit_identical"
    echo "[PASS] Clean second build of quod-cpu is bit-for-bit identical."
fi

# Stage release artifacts cleanly
rm -rf "$DIST_DIR"
mkdir -p "${DIST_DIR}/genesis"

declare -a STAGED_FILES=()

if [[ "$BUILD_CPU" -eq 1 ]]; then
    [[ -x "${TARGET_DIR}/bin/quod-cpu" ]] || { echo "[FAIL] Missing ${TARGET_DIR}/bin/quod-cpu" >&2; exit 1; }
    install -m 0755 "${TARGET_DIR}/bin/quod-cpu" "${DIST_DIR}/quod-cpu"
    STAGED_FILES+=("quod-cpu")
fi

if [[ "$BUILD_GPU" -eq 1 ]]; then
    [[ -x "${TARGET_DIR}/bin/quod" ]] || { echo "[FAIL] Missing ${TARGET_DIR}/bin/quod" >&2; exit 1; }
    install -m 0755 "${TARGET_DIR}/bin/quod" "${DIST_DIR}/quod"
    STAGED_FILES+=("quod")
fi

if [[ "$BUILD_DESKTOP" -eq 1 ]]; then
    [[ -x "${TARGET_DIR}/bin/quod-desktop" ]] || { echo "[FAIL] Missing ${TARGET_DIR}/bin/quod-desktop" >&2; exit 1; }
    install -m 0755 "${TARGET_DIR}/bin/quod-desktop" "${DIST_DIR}/quod-desktop"
    STAGED_FILES+=("quod-desktop")
fi

install -m 0644 "${REPO_ROOT}/genesis/mainnet.json" "${DIST_DIR}/genesis/mainnet.json"
install -m 0644 "${REPO_ROOT}/genesis/testnet.json" "${DIST_DIR}/genesis/testnet.json"
STAGED_FILES+=("genesis/mainnet.json" "genesis/testnet.json")

# Write reproducible BUILD_INFO.json
cat > "${DIST_DIR}/BUILD_INFO.json" <<EOF
{
  "version": "${PKG_VERSION}",
  "git_commit": "${GIT_COMMIT}",
  "git_dirty_tracked_files": ${GIT_DIRTY},
  "source_date_epoch": ${SOURCE_DATE_EPOCH},
  "arch": "${ARCH}",
  "glorious_build": "$(printf '%s' "$GLORIOUS_BUILD_VER" | sed 's/"/\\"/g')",
  "frozen": ${USE_FROZEN},
  "determinism_check": "${DETERMINISM_STATUS}",
  "mainnet_state_root": "3dddab44b7a5a9a84f7f87c74a806e514e2e7bd13eb4d18c87091bf5bf301234",
  "mainnet_genesis_hash": "3f01113b8ff6bbe3f3e2471fc5381ca267387ae9d4f974655e5e3426921d9b7e",
  "testnet_state_root": "0c117af473386621e00af799b3b80de54bcfd4d3513cd5c4da5d94208029866f",
  "testnet_genesis_hash": "78e8d177185827c56ae1de5e71efae9c4674da2db5deb6dbc6888c7e0700ae25"
}
EOF
STAGED_FILES+=("BUILD_INFO.json")

# Generate canonical sorted SHA256SUMS manifest
mapfile -t SORTED_FILES < <(printf '%s\n' "${STAGED_FILES[@]}" | LC_ALL=C sort)
(
    cd "$DIST_DIR"
    sha256sum "${SORTED_FILES[@]}" > SHA256SUMS
)
chmod 0644 "${DIST_DIR}/SHA256SUMS"

# Execute full verification gate on staged directory
VERIFY_ARGS=(--dist-dir "$DIST_DIR" --require-manifest)
if [[ "$RUN_TESTS" -eq 1 ]]; then
    VERIFY_ARGS+=(--run-tests)
fi
bash "$VERIFY_SCRIPT" "${VERIFY_ARGS[@]}"

# Optional deterministic tarball
if [[ "$MAKE_TARBALL" -eq 1 ]]; then
    TAR_OUT="${DIST_DIR}.tar.gz"
    DIST_PARENT="$(dirname "$DIST_DIR")"
    DIST_BASE="$(basename "$DIST_DIR")"
    echo "[TARBALL] Creating deterministic archive ${TAR_OUT}..."
    tar --sort=name \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        --owner=0 --group=0 --numeric-owner \
        -C "$DIST_PARENT" -cf - "$DIST_BASE" \
        | gzip -n -9 > "$TAR_OUT"
    (
        cd "$DIST_PARENT"
        sha256sum "$(basename "$TAR_OUT")" > "$(basename "$TAR_OUT").sha256"
    )
    echo "[PASS] Tarball created: ${TAR_OUT}"
    cat "${TAR_OUT}.sha256"
fi

echo ""
echo "[DONE] Release artifacts staged and verified in: ${DIST_DIR}"
echo "       Manifest: ${DIST_DIR}/SHA256SUMS"
cat "${DIST_DIR}/SHA256SUMS"
