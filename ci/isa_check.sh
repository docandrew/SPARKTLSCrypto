#!/usr/bin/env bash
# Mechanical x86-64 ISA-isolation gate (CRY-R6-H1).
#
# Disassembles every compiled object file in obj/ and verifies that no unit
# emits instructions requiring an ISA extension beyond its declared runtime
# CPUID gate. Also verifies that every AVX-512 / AVX2 / AES-NI / SHA-NI / ADX
# unit's elaboration body (_elabb) uses only baseline x86-64-v2 instructions so
# CPUID detection cannot #UD before the gate runs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - <<'PY'
import glob
import os
import re
import subprocess
import sys

# ISA signature regexes over `objdump -d` lines (Intel/AT&T mnemonics + registers).
RE_ZMM        = re.compile(r'%zmm\d+')
RE_YMM        = re.compile(r'%ymm\d+')
RE_XMM_HI     = re.compile(r'%xmm(?:1[6-9]|2\d|3[01])\b')
RE_OPMASK     = re.compile(r'%k[0-7]\b')
RE_EVEX_62    = re.compile(r'^\s*[0-9a-f]+:\s+62\s')
RE_IFMA       = re.compile(r'\bvpmadd52[lh]uq\b')
RE_VAES       = re.compile(r'\bvaes(?:enc|enclast|dec|declast|imc|keygenassist)\b')
RE_VPCLMUL    = re.compile(r'\bvpclmulqdq\b')
RE_AESNI      = re.compile(r'\baes(?:enc|enclast|dec|declast|imc|keygenassist)\b')
RE_PCLMUL     = re.compile(r'\bpclmulqdq\b')
RE_SHANI      = re.compile(r'\bsha256(?:rnds2|msg1|msg2)\b')
RE_BMI2_ADX   = re.compile(r'\b(?:mulx|adcx|adox)\b')
RE_AVX_V      = re.compile(r'\s+v[a-z0-9]+\s')

# Per-unit allowed ISA extensions (must match both sparktlscrypto.gpr switches
# and the unit's runtime CPUID/XCR0 gate).
ALLOWED = {
    "sparktlscrypto-aes_ni.o":             {"AESNI", "PCLMUL"},
    "sparktlscrypto-ghash_ni.o":           {"AESNI", "PCLMUL"},
    "sparktlscrypto-bignat64_adx.o":       {"BMI2_ADX"},
    # Fiat_P256.Mul/Sqr inline BigNat64_ADX.Mont_Mul_P256 behind CPU.Has_BMI2_ADX
    "sparktlscrypto-fiat_p256.o":          {"BMI2_ADX"},
    "sparktlscrypto-p256.o":               {"BMI2_ADX"},
    "sparktlscrypto-p256-point.o":         {"BMI2_ADX"},
    "sparktlscrypto-hashing-sha256-ni.o":  {"SHANI"},
    "sparktlscrypto-p256_gather_avx2.o":   {"AVX2"},
    "sparktlscrypto-aes_gcm_avx2.o":       {"AVX2", "AESNI", "PCLMUL", "VAES", "VPCLMUL"},
    "sparktlscrypto-chacha20_avx512.o":    {"AVX2", "AVX512F", "AVX512DQ", "AVX512VL"},
    "sparktlscrypto-poly1305_avx512.o":    {"AVX2", "AVX512F", "AVX512DQ", "AVX512BW", "AVX512VL"},
    "sparktlscrypto-poly1305_avx512_ifma.o": {"AVX2", "AVX512F", "AVX512DQ", "AVX512BW", "AVX512VL", "AVX512IFMA"},
    "sparktlscrypto-aes_gcm_avx512.o":     {"AVX2", "AESNI", "PCLMUL", "AVX512F", "AVX512DQ", "AVX512BW", "AVX512VL", "VAES", "VPCLMUL"},
}

def classify_line(line: str) -> set[str]:
    feats: set[str] = set()
    if RE_IFMA.search(line):
        feats.update({"AVX512F", "AVX512IFMA"})
    if RE_VAES.search(line):
        feats.add("VAES")
    if RE_VPCLMUL.search(line):
        feats.add("VPCLMUL")
    if RE_AESNI.search(line):
        feats.add("AESNI")
    if RE_PCLMUL.search(line):
        feats.add("PCLMUL")
    if RE_SHANI.search(line):
        feats.add("SHANI")
    if RE_BMI2_ADX.search(line):
        feats.add("BMI2_ADX")
    if RE_ZMM.search(line) or RE_OPMASK.search(line):
        feats.add("AVX512F")
    if RE_XMM_HI.search(line):
        feats.update({"AVX512F", "AVX512VL"})
        if re.search(r'\bvxorp[sd]\b', line):
            feats.add("AVX512DQ")
    if RE_EVEX_62.search(line):
        feats.add("AVX512F")
        if re.search(r'\bvmovdqu8\b|\bvpshufb\b', line):
            feats.add("AVX512BW")
        if re.search(r'\bvbroadcasti64x2\b|\bvinserti64x2\b|\bvextracti64x2\b', line):
            feats.add("AVX512DQ")
        if (RE_YMM.search(line) or re.search(r'%xmm\d+', line)) and not RE_ZMM.search(line):
            feats.add("AVX512VL")
    elif RE_YMM.search(line) or RE_AVX_V.search(line):
        feats.add("AVX2")
    return feats

objs = sorted(glob.glob("obj/*.o"))
if not objs:
    print("FAIL: no obj/*.o files found (build first)", file=sys.stderr)
    sys.exit(1)

failures = 0
for obj in objs:
    base = os.path.basename(obj)
    allowed = ALLOWED.get(base, set())
    out = subprocess.check_output(["objdump", "-d", obj], text=True)
    cur_fn = ""
    bad: dict[str, str] = {}
    for line in out.splitlines():
        m = re.match(r'^[0-9a-f]+\s+<([^>]+)>:', line)
        if m:
            cur_fn = m.group(1)
            continue
        if not re.match(r'^\s+[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+\t', line):
            continue
        feats = classify_line(line)
        # Elaboration (_elabb) and Detect_* MUST be strictly baseline x86-64-v2!
        fn_allowed = set() if ("_elabb" in cur_fn or "detect_" in cur_fn) else allowed
        illegal = feats - fn_allowed
        if illegal:
            key = f"{cur_fn}: {sorted(illegal)}"
            if key not in bad:
                bad[key] = line.strip()
    if bad:
        failures += 1
        print(f"  FAIL  {base}: disallowed ISA instructions detected:")
        for k, sample in bad.items():
            print(f"          {k}  ->  {sample}")

if failures:
    print(f"=== ISA isolation gate: FAIL ({failures} object(s)) ===", file=sys.stderr)
    sys.exit(1)

print(f"=== ISA isolation gate: PASS ({len(objs)} objects checked) ===")
PY
