#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
GLORIOUS_DIR="${GLORIOUS_DIR:-/home/malek/Projects/grandiose-lower}"
GLORIOUS="$GLORIOUS_DIR/build/bootstrap/glorious2"
LIB="$GLORIOUS_DIR/library"
RT="$GLORIOUS_DIR/compiler/runtime/libglorious_rt.a"

mkdir -p "$ROOT/target"

build_gpu() {
    echo "[quod] Compiling target/quod (GPU sm_86 PTX + CPU, -O3)..."
    local t0 t1
    t0=$(date +%s%3N)
    GLORIOUS_RT="$RT" "$GLORIOUS" native \
        --library "$LIB" \
        --sm sm_86 \
        --opt 3 \
        -l cuda -l m \
        "$ROOT/src/main.glorious" \
        -o "$ROOT/target/quod"
    t1=$(date +%s%3N)
    echo "[quod] Built $ROOT/target/quod in $((t1 - t0)) ms"
}

build_cpu() {
    echo "[quod] Compiling target/quod-cpu (CPU-only headless node/verifier, -O3)..."
    local t0 t1
    t0=$(date +%s%3N)
    GLORIOUS_RT="$RT" "$GLORIOUS" native \
        --library "$LIB" \
        --opt 3 \
        -l m \
        "$ROOT/src/main_cpu.glorious" \
        -o "$ROOT/target/quod-cpu"
    t1=$(date +%s%3N)
    echo "[quod] Built $ROOT/target/quod-cpu in $((t1 - t0)) ms"
}

case "${1:-}" in
    cpu)
        build_cpu
        ;;
    run)
        shift
        build_gpu
        exec "$ROOT/target/quod" "$@"
        ;;
    run-cpu)
        shift
        build_cpu
        exec "$ROOT/target/quod-cpu" "$@"
        ;;
    "")
        build_gpu
        build_cpu
        ;;
    *)
        echo "Usage: $0 [cpu | run <args...> | run-cpu <args...>]" >&2
        exit 1
        ;;
esac
