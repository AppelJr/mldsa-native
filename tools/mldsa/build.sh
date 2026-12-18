#!/bin/sh
# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
# Build all three parameter-specific tools from one pinned local mldsa-native tree.
set -eu
SRC="${1:?usage: build.sh /path/to/mldsa-native [output-directory]}"
OUT="${2:-$PWD/build/mldsa-tools}"
CC="${CC:-cc}"
[ -f "$SRC/mldsa/mldsa_native.c" ] || {
  echo "not an mldsa-native source tree: $SRC" >&2
  exit 2
}
[ -f "$SRC/mldsa/mldsa_native.h" ] || {
  echo "missing mldsa_native.h in $SRC/mldsa" >&2
  exit 2
}
mkdir -p "$OUT"
SRC_COMMIT="$(git -C "$SRC" rev-parse HEAD 2>/dev/null || printf 'unversioned')"
for LEVEL in 87 65 44; do
  "$CC" -O2 -std=c99 -Wall -Wextra \
    -D_POSIX_C_SOURCE=200809L \
    -DMLD_CONFIG_PARAMETER_SET="$LEVEL" \
    -DSOV_EXPECTED_PARAMETER_SET="$LEVEL" \
    -DMLD_CONFIG_NAMESPACE_PREFIX=mldsa \
    -I"$SRC/mldsa" \
    "$(dirname "$0")/mldsa_tool.c" "$SRC/mldsa/mldsa_native.c" \
    -o "$OUT/mldsa${LEVEL}_tool"
  "$OUT/mldsa${LEVEL}_tool" --info
done
printf 'source_commit=%s\n' "$SRC_COMMIT"
printf 'tool_directory=%s\n' "$OUT"
