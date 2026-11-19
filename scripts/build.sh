#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go_cmd="${CROCQUIC_GO:-go}"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
    target_os="${target%/*}"
    target_arch="${target#*/}"
    binary_name=crocquic
    if [ "$target_os" = windows ]; then binary_name=crocquic.exe; fi
    mkdir -p "bin/$target_os-$target_arch"
    CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" "$go_cmd" build \
        -buildvcs=false -trimpath -ldflags="-s -w" \
        -o "bin/$target_os-$target_arch/$binary_name" .
done
cp bin/windows-amd64/crocquic.exe crocquic.exe
cp bin/linux-amd64/crocquic crocquic
