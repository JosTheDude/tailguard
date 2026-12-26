#!/bin/sh
# Renders the popover in several states to the folder given as $1 (default build/snapshots).
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-build/snapshots}
mkdir -p "$OUT" build
swiftc -parse-as-library -swift-version 5 -D SNAPSHOT -target arm64-apple-macos14 app/*.swift scripts/snapshot.swift -o build/snapshot
build/snapshot "$OUT"
