#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-x86_64-w64-mingw32-gcc}"
OUT_DIR="${OUT_DIR:-${SCRIPT_DIR}/bin}"
OUT="${OUT_DIR}/bcm-win-pipe-helper.exe"
mkdir -p "${OUT_DIR}"
"${CC}" -O2 -Wall -Wextra -Werror -fno-ident -D_WIN32_WINNT=0x0601 \
  -o "${OUT}" "${SCRIPT_DIR}/bcm_win_pipe_helper.c" \
  -Wl,--no-insert-timestamp -ladvapi32 -lkernel32 -lshell32
HASH="$(sha256sum "${OUT}" | awk '{print $1}')"
printf '%s  bcm-win-pipe-helper.exe\n' "${HASH}" > "${OUT_DIR}/bcm-win-pipe-helper.exe.sha256"
printf '{"filename":"bcm-win-pipe-helper.exe","arch":"x64","sha256":"%s"}\n' "${HASH}" > "${OUT_DIR}/helper-sha256.json"
echo "Built ${OUT} (sha256: ${HASH})"
