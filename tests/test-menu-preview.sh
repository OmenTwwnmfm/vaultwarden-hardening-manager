#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
python3 -B tests/test_menu_preview.py
python3 -B tools/generate-menu-preview.py --check
