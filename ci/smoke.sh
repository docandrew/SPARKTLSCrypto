#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/tests/smoke"

export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

echo "== smoke tests (asm=${SPARKTLSCRYPTO_ASM:-enabled} u128=${SPARKTLSCRYPTO_U128:-native}) =="
rm -rf obj bin
alr -n --no-tty build
bin/smoke_tests
