#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$script_dir" in */scripts) project_dir=$(dirname "$script_dir");; *) project_dir=$script_dir;; esac
case "$(uname -s)" in Linux) target_os=linux;; Darwin) target_os=darwin;; *) echo 'Use the Windows MSI on Windows.' >&2; exit 1;; esac
case "$(uname -m)" in x86_64|amd64) target_arch=amd64;; aarch64|arm64) target_arch=arm64;; *) echo 'Supported architectures: x64 and arm64.' >&2; exit 1;; esac
binary="$project_dir/bin/$target_os-$target_arch/crocquic"
if [ ! -f "$binary" ]; then binary="$project_dir/crocquic"; fi
if [ ! -f "$binary" ]; then echo "Missing binary for $target_os/$target_arch" >&2; exit 1; fi
prefix=${CROCQUIC_PREFIX:-/usr/local}
if [ "${1:-}" = --dry-run ]; then printf 'Install %s to %s/bin/crocquic\n' "$binary" "$prefix"; exit 0; fi
if [ "$(id -u)" -ne 0 ] && [ -z "${CROCQUIC_PREFIX:-}" ]; then echo 'Run this installer with sudo to install into /usr/local/bin.' >&2; exit 1; fi
install -d -m 755 "$prefix/bin"
install -m 755 "$binary" "$prefix/bin/crocquic"
printf 'Installed %s/bin/crocquic\n' "$prefix"
case ":$PATH:" in *":$prefix/bin:"*) echo 'Ready: crocquic send file.txt';; *) printf 'Add %s/bin to your shell PATH.\n' "$prefix";; esac
