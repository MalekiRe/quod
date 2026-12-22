#!/usr/bin/env bash
# ============================================================================
# Quod Release Artifact Verification Gate
#   Verifies:
#     1. `quod-cpu` ELF integrity & dynamic linking gate (ONLY libc.so.6 + libm.so.6)
#     2. Bit-exact `genesis/mainnet.json` & `genesis/testnet.json` verification
#        (`state_root` and `genesis_hash` checked via `quod-cpu genesis verify`)
#     3. `SHA256SUMS` manifest integrity (`sha256sum -c --strict`)
#     4. Optional GPG / minisign detached signature verification
#     5. Optional CPU-only cryptographic & attack regression suites (`--run-tests`)
# ============================================================================

set -euo pipefail
export LC_ALL=C
export LANG=C
export TZ=UTC

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Bit-exact canonical genesis hashes (MUST NEVER drift without an intentional hard-fork)
readonly EXPECTED_MAINNET_NETWORK_ID="1364149297"
readonly EXPECTED_MAINNET_STATE_ROOT="3dddab44b7a5a9a84f7f87c74a806e514e2e7bd13eb4d18c87091bf5bf301234"
readonly EXPECTED_MAINNET_GENESIS_HASH="3f01113b8ff6bbe3f3e2471fc5381ca267387ae9d4f974655e5e3426921d9b7e"

readonly EXPECTED_TESTNET_NETWORK_ID="1364149332"
readonly EXPECTED_TESTNET_STATE_ROOT="0c117af473386621e00af799b3b80de54bcfd4d3513cd5c4da5d94208029866f"
readonly EXPECTED_TESTNET_GENESIS_HASH="78e8d177185827c56ae1de5e71efae9c4674da2db5deb6dbc6888c7e0700ae25"

DIST_DIR=""
QUOD_CPU_BIN=""
GENESIS_DIR=""
MANIFEST_PATH=""
REQUIRE_MANIFEST=0
GPG_SIG=""
MINISIGN_SIG=""
MINISIGN_PUBKEY=""
RUN_TESTS=0

usage() {
    cat <<'EOF'
Usage: verify-release.sh [OPTIONS]

Options:
  --dist-dir DIR          Verify a staged release directory (expects quod-cpu, genesis/, SHA256SUMS)
  --quod-cpu PATH         Explicit path to `quod-cpu` binary (default: <repo>/target/bin/quod-cpu)
  --genesis-dir DIR       Explicit path to genesis directory (default: <repo>/genesis)
  --manifest PATH         Explicit path to SHA256SUMS manifest to verify
  --require-manifest      Fail if SHA256SUMS manifest is missing
  --gpg-sig PATH          Verify detached GPG signature against SHA256SUMS
  --minisign-sig PATH     Verify detached minisign signature against SHA256SUMS
  --minisign-pubkey KEY   Minisign public key string (required with --minisign-sig)
  --run-tests             Also execute `quod-cpu cpu-verify-test` and `quod-cpu attack-test`
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dist-dir)
            [[ $# -ge 2 ]] || { echo "[FAIL] --dist-dir requires a value" >&2; exit 2; }
            DIST_DIR="$2"
            shift 2
            ;;
        --quod-cpu)
            [[ $# -ge 2 ]] || { echo "[FAIL] --quod-cpu requires a value" >&2; exit 2; }
            QUOD_CPU_BIN="$2"
            shift 2
            ;;
        --genesis-dir)
            [[ $# -ge 2 ]] || { echo "[FAIL] --genesis-dir requires a value" >&2; exit 2; }
            GENESIS_DIR="$2"
            shift 2
            ;;
        --manifest)
            [[ $# -ge 2 ]] || { echo "[FAIL] --manifest requires a value" >&2; exit 2; }
            MANIFEST_PATH="$2"
            REQUIRE_MANIFEST=1
            shift 2
            ;;
        --require-manifest)
            REQUIRE_MANIFEST=1
            shift
            ;;
        --gpg-sig)
            [[ $# -ge 2 ]] || { echo "[FAIL] --gpg-sig requires a value" >&2; exit 2; }
            GPG_SIG="$2"
            REQUIRE_MANIFEST=1
            shift 2
            ;;
        --minisign-sig)
            [[ $# -ge 2 ]] || { echo "[FAIL] --minisign-sig requires a value" >&2; exit 2; }
            MINISIGN_SIG="$2"
            REQUIRE_MANIFEST=1
            shift 2
            ;;
        --minisign-pubkey)
            [[ $# -ge 2 ]] || { echo "[FAIL] --minisign-pubkey requires a value" >&2; exit 2; }
            MINISIGN_PUBKEY="$2"
            shift 2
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

if [[ -n "$DIST_DIR" ]]; then
    DIST_DIR="$(cd "$DIST_DIR" && pwd)"
    [[ -n "$QUOD_CPU_BIN" ]] || QUOD_CPU_BIN="${DIST_DIR}/quod-cpu"
    [[ -n "$GENESIS_DIR" ]] || GENESIS_DIR="${DIST_DIR}/genesis"
    if [[ -z "$MANIFEST_PATH" && -f "${DIST_DIR}/SHA256SUMS" ]]; then
        MANIFEST_PATH="${DIST_DIR}/SHA256SUMS"
    fi
else
    [[ -n "$QUOD_CPU_BIN" ]] || QUOD_CPU_BIN="${REPO_ROOT}/target/bin/quod-cpu"
    [[ -n "$GENESIS_DIR" ]] || GENESIS_DIR="${REPO_ROOT}/genesis"
fi

echo "========================================================================"
echo "  QUOD RELEASE VERIFICATION GATE"
echo "========================================================================"
echo "  quod-cpu    : ${QUOD_CPU_BIN}"
echo "  genesis dir : ${GENESIS_DIR}"
echo "  manifest    : ${MANIFEST_PATH:-<none>}"
echo "========================================================================"

# ----------------------------------------------------------------------------
# Gate 1: Detached signature (FIRST) -> Mandatory coverage -> SHA256SUMS check
# ----------------------------------------------------------------------------
if [[ -n "$MANIFEST_PATH" ]]; then
    if [[ ! -f "$MANIFEST_PATH" ]]; then
        echo "[FAIL] SHA256SUMS manifest not found: ${MANIFEST_PATH}" >&2
        exit 1
    fi
    manifest_dir="$(cd "$(dirname "$MANIFEST_PATH")" && pwd)"
    manifest_dir_real="$(realpath "$manifest_dir")"
    manifest_base="$(basename "$MANIFEST_PATH")"
    echo "[1/5] Authenticating & verifying SHA256SUMS manifest (${MANIFEST_PATH})..."

    # 1a. Verify detached signatures BEFORE trusting any checksum in SHA256SUMS
    if [[ -n "$GPG_SIG" ]]; then
        command -v gpg >/dev/null 2>&1 || { echo "[FAIL] gpg not installed" >&2; exit 1; }
        echo "      Verifying GPG signature (${GPG_SIG})..."
        gpg --verify "$GPG_SIG" "$MANIFEST_PATH"
    fi
    if [[ -n "$MINISIGN_SIG" ]]; then
        command -v minisign >/dev/null 2>&1 || { echo "[FAIL] minisign not installed" >&2; exit 1; }
        [[ -n "$MINISIGN_PUBKEY" ]] || { echo "[FAIL] --minisign-pubkey is required with --minisign-sig" >&2; exit 2; }
        echo "      Verifying minisign signature (${MINISIGN_SIG})..."
        minisign -Vm "$MANIFEST_PATH" -x "$MINISIGN_SIG" -P "$MINISIGN_PUBKEY"
    fi

    # 1b. Assert SHA256SUMS explicitly covers quod-cpu, genesis/mainnet.json, and genesis/testnet.json
    for req_file in "$QUOD_CPU_BIN" "${GENESIS_DIR}/mainnet.json" "${GENESIS_DIR}/testnet.json"; do
        if [[ ! -f "$req_file" ]]; then
            echo "[FAIL] Required release artifact missing: ${req_file}" >&2
            exit 1
        fi
        req_real="$(realpath "$req_file")"
        if [[ "$req_real" != "${manifest_dir_real}/"* ]]; then
            echo "[FAIL] Required artifact is outside SHA256SUMS directory (${manifest_dir_real}): ${req_real}" >&2
            exit 1
        fi
        req_rel="${req_real#"${manifest_dir_real}/"}"
        match_count="$(awk -v target="$req_rel" '
            /^[0-9a-fA-F]{64} [ *]/ {
                f = substr($0, 67)
                sub(/^\.\//, "", f)
                if (f == target) { c++ }
            }
            END { print c + 0 }
        ' "$MANIFEST_PATH")"
        if [[ "$match_count" -eq 0 ]]; then
            echo "[FAIL] SHA256SUMS omits required release artifact: ${req_rel}" >&2
            exit 1
        elif [[ "$match_count" -gt 1 ]]; then
            echo "[FAIL] SHA256SUMS contains duplicate entries (${match_count}) for required artifact: ${req_rel}" >&2
            exit 1
        fi
    done
    echo "      Mandatory SHA256SUMS coverage verified (quod-cpu, genesis/mainnet.json, genesis/testnet.json)."

    # 1c. Verify every checksum in SHA256SUMS strictly
    (cd "$manifest_dir" && sha256sum -c --strict "$manifest_base")
    echo "[PASS] SHA256SUMS authenticated, complete, and verified."
elif [[ "$REQUIRE_MANIFEST" -eq 1 ]]; then
    echo "[FAIL] --require-manifest set, but no SHA256SUMS manifest found" >&2
    exit 1
else
    echo "[1/5] Skipping SHA256SUMS check (no manifest provided)."
fi

# ----------------------------------------------------------------------------
# Gate 2: `quod-cpu` ELF & dynamic-link gate (ONLY libc.so.6 + libm.so.6)
# ----------------------------------------------------------------------------
echo "[2/5] Checking quod-cpu ELF & dynamic linkage (ONLY libc.so.6 + libm.so.6)..."
if [[ ! -x "$QUOD_CPU_BIN" ]]; then
    echo "[FAIL] quod-cpu binary missing or not executable: ${QUOD_CPU_BIN}" >&2
    exit 1
fi

# Verify ELF magic bytes (`7f 45 4c 46`)
elf_magic="$(od -An -tx1 -N4 "$QUOD_CPU_BIN" | tr -d ' \n')"
if [[ "$elf_magic" != "7f454c46" ]]; then
    echo "[FAIL] ${QUOD_CPU_BIN} is not an ELF binary (magic=${elf_magic})" >&2
    exit 1
fi

command -v ldd >/dev/null 2>&1 || { echo "[FAIL] ldd not installed" >&2; exit 1; }
ldd_raw="$(ldd "$QUOD_CPU_BIN")"
echo "$ldd_raw" | sed 's/^/      /'

# Extract shared library basenames, excluding kernel vDSO and ELF loader
ldd_libs="$(printf '%s\n' "$ldd_raw" \
    | awk '{
        lib = $1
        sub(/^.*\//, "", lib)
        if (lib != "" && lib != "linux-vdso.so.1" && lib !~ /^ld-linux-.*\.so\.[0-9]+$/) {
            print lib
        }
      }' \
    | sort -u)"

expected_libs="$(printf 'libc.so.6\nlibm.so.6')"
if [[ "$ldd_libs" != "$expected_libs" ]]; then
    echo "[FAIL] quod-cpu dynamic linkage gate violated!" >&2
    echo "       Expected ONLY: libc.so.6, libm.so.6" >&2
    echo "       Observed     : $(printf '%s' "$ldd_libs" | tr '\n' ' ')" >&2
    exit 1
fi

# Stronger check: inspect direct ELF DT_NEEDED entries when readelf is present
if command -v readelf >/dev/null 2>&1; then
    needed_libs="$(readelf -d "$QUOD_CPU_BIN" \
        | awk '/\(NEEDED\)/ {
            if (match($0, /\[[^\]]+\]/)) {
                lib = substr($0, RSTART + 1, RLENGTH - 2)
                if (lib !~ /^ld-linux-.*\.so\.[0-9]+$/) {
                    print lib
                }
            }
          }' \
        | sort -u)"
    if [[ "$needed_libs" != "$expected_libs" ]]; then
        echo "[FAIL] readelf DT_NEEDED gate violated!" >&2
        echo "       Expected ONLY: libc.so.6, libm.so.6" >&2
        echo "       Observed     : $(printf '%s' "$needed_libs" | tr '\n' ' ')" >&2
        exit 1
    fi
fi
echo "[PASS] quod-cpu dynamically linked ONLY to libc.so.6 + libm.so.6."

# ----------------------------------------------------------------------------
# Gate 3: Bit-exact mainnet genesis verification
# ----------------------------------------------------------------------------
MAINNET_JSON="${GENESIS_DIR}/mainnet.json"
echo "[3/5] Verifying bit-exact mainnet genesis (${MAINNET_JSON})..."
if [[ ! -f "$MAINNET_JSON" ]]; then
    echo "[FAIL] Missing mainnet genesis manifest: ${MAINNET_JSON}" >&2
    exit 1
fi

mainnet_out="$("$QUOD_CPU_BIN" genesis verify "$MAINNET_JSON")"
printf '%s\n' "$mainnet_out" | sed 's/^/      /'

if ! printf '%s\n' "$mainnet_out" | grep -Fq "network_id=${EXPECTED_MAINNET_NETWORK_ID}"; then
    echo "[FAIL] mainnet network_id mismatch (expected ${EXPECTED_MAINNET_NETWORK_ID})" >&2
    exit 1
fi
if ! printf '%s\n' "$mainnet_out" | grep -Fq "state_root   = ${EXPECTED_MAINNET_STATE_ROOT}"; then
    echo "[FAIL] mainnet state_root mismatch (expected ${EXPECTED_MAINNET_STATE_ROOT})" >&2
    exit 1
fi
if ! printf '%s\n' "$mainnet_out" | grep -Fq "genesis_hash = ${EXPECTED_MAINNET_GENESIS_HASH}"; then
    echo "[FAIL] mainnet genesis_hash mismatch (expected ${EXPECTED_MAINNET_GENESIS_HASH})" >&2
    exit 1
fi
echo "[PASS] Mainnet genesis verified bit-exact."

# ----------------------------------------------------------------------------
# Gate 4: Bit-exact testnet genesis verification
# ----------------------------------------------------------------------------
TESTNET_JSON="${GENESIS_DIR}/testnet.json"
echo "[4/5] Verifying bit-exact testnet genesis (${TESTNET_JSON})..."
if [[ ! -f "$TESTNET_JSON" ]]; then
    echo "[FAIL] Missing testnet genesis manifest: ${TESTNET_JSON}" >&2
    exit 1
fi

testnet_out="$("$QUOD_CPU_BIN" genesis verify "$TESTNET_JSON")"
printf '%s\n' "$testnet_out" | sed 's/^/      /'

if ! printf '%s\n' "$testnet_out" | grep -Fq "network_id=${EXPECTED_TESTNET_NETWORK_ID}"; then
    echo "[FAIL] testnet network_id mismatch (expected ${EXPECTED_TESTNET_NETWORK_ID})" >&2
    exit 1
fi
if ! printf '%s\n' "$testnet_out" | grep -Fq "state_root   = ${EXPECTED_TESTNET_STATE_ROOT}"; then
    echo "[FAIL] testnet state_root mismatch (expected ${EXPECTED_TESTNET_STATE_ROOT})" >&2
    exit 1
fi
if ! printf '%s\n' "$testnet_out" | grep -Fq "genesis_hash = ${EXPECTED_TESTNET_GENESIS_HASH}"; then
    echo "[FAIL] testnet genesis_hash mismatch (expected ${EXPECTED_TESTNET_GENESIS_HASH})" >&2
    exit 1
fi
echo "[PASS] Testnet genesis verified bit-exact."

# ----------------------------------------------------------------------------
# Gate 5: Optional CPU-only verification & adversarial regression tests
# ----------------------------------------------------------------------------
if [[ "$RUN_TESTS" -eq 1 ]]; then
    echo "[5/5] Running CPU-only verification & adversarial regression suites..."
    "$QUOD_CPU_BIN" cpu-verify-test
    "$QUOD_CPU_BIN" attack-test
    echo "[PASS] cpu-verify-test and attack-test passed."
else
    echo "[5/5] Skipping optional CPU test suites (pass --run-tests to execute)."
fi

echo "========================================================================"
echo "  [PASS] ALL QUOD RELEASE VERIFICATION GATES PASSED"
echo "========================================================================"
