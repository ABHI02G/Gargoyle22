#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
exec python3 -m ssh_brute_force_detector ui
