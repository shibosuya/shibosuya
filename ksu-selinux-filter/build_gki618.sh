#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"
mkdir -p module

clang --target=aarch64-linux-gnu \
  -O2 -Wall -Wextra \
  -ffreestanding -fno-builtin \
  -fno-stack-protector -fno-pic -fno-pie \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -ffixed-x18 -mgeneral-regs-only \
  -mbranch-protection=pac-ret+bti \
  -mcmodel=small \
  -c src/sf_core.c -o module/sf_core.ko

cp -f module/sf_core.ko sf_core.ko
echo "Built: $ROOT_DIR/module/sf_core.ko ($(stat -c%s module/sf_core.ko) bytes)"
