#!/bin/sh
# Run from the extracted release: bash install.sh
set -eu
cd -- "$(dirname -- "$0")"
if [ "$(id -u)" -ne 0 ]; then
    exec sudo -- python3 "$PWD/deploy/install.py" "$PWD" "$@"
fi
exec python3 "$PWD/deploy/install.py" "$PWD" "$@"
