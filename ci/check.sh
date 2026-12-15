#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

if [ "$(uname -m)" != "x86_64" ]; then
  export SPARKTLSCRYPTO_ASM="${SPARKTLSCRYPTO_ASM:-disabled}"
fi

ci/versions.sh
python3 tools/generate_gcm_kernels.py --check
ci/check-fiat-port.sh
python3 tools/gen_p384_fixed_base.py --check
ci/build.sh
if [ "$(uname -m)" = "x86_64" ]; then
  ci/isa_check.sh
  ci/mnemonics.sh
fi
ci/smoke.sh
ci/prepared.sh
if [ "$(uname -m)" = "x86_64" ]; then
  ci/ghash16.sh
  ci/gcm16_fused.sh
fi
ci/field25519.sh
ci/base25519.sh
ci/kat.sh
ci/residue.sh
SPARKTLSCRYPTO_ASM=disabled ci/smoke.sh
SPARKTLSCRYPTO_ASM=disabled SPARKTLSCRYPTO_U128=emulated ci/smoke.sh
