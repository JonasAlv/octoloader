#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
cargo build --release --target i686-pc-windows-gnu
ls -lh target/i686-pc-windows-gnu/release/vanillaloader.exe
