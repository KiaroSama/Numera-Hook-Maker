#!/usr/bin/env sh
# Numera Hook Maker launcher for Linux.
# Invokes the compiled bin/Numera Hook Maker binary in the current terminal.

set -eu

SCRIPT_DIR=$(
    CDPATH= cd -- "$(dirname -- "$0")" && pwd
)

BINARY_PATH="$SCRIPT_DIR/bin/Numera Hook Maker"
if [ ! -x "$BINARY_PATH" ]; then
    printf 'The Numera Hook Maker binary was not found or is not executable. Expected at: %s\n' "$BINARY_PATH" >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    exec "$BINARY_PATH" "$@"
else
    exec "$BINARY_PATH" wizard --tool-root "$SCRIPT_DIR"
fi
