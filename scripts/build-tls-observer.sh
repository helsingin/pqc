#!/usr/bin/env bash
set -euo pipefail
# Optional native helper; Go binaries remain CGO-independent.
output=${1:-dist/pqc-tls-observer}
mkdir -p "$(dirname "$output")"
# pkg-config output is compiler flags, intentionally split into arguments.
read -r -a openssl_flags <<< "$(pkg-config --cflags --libs openssl)"
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror tools/tls-observer/main.c "${openssl_flags[@]}" -o "$output"
