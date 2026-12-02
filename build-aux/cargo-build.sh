#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
# Meson custom_target commands are argv arrays, not shell command lists.
set -eu
binary=$1
output=$2
shift 2
"$@"
cp -- "$binary" "$output"
