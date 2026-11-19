#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_dir=$(dirname "$script_dir")
if [ "$(uname -s)" != Linux ]; then echo 'The relay service installer requires Linux with systemd.' >&2; exit 1; fi
case "$(uname -m)" in x86_64|amd64) target_arch=amd64;; aarch64|arm64) target_arch=arm64;; *) echo 'Supported architectures: x64 and arm64.' >&2; exit 1;; esac
binary="$project_dir/bin/linux-$target_arch/crocquic"
if [ ! -f "$binary" ]; then binary="$project_dir/crocquic"; fi
if [ ! -f "$binary" ]; then echo "Missing Linux $target_arch binary." >&2; exit 1; fi
stage=${CROCQUIC_INSTALL_ROOT:-}
config="$stage/etc/crocquic/relay.env"
service="$stage/etc/systemd/system/crocquic-relay.service"
if [ "${1:-}" = --dry-run ]; then
    printf 'Binary: %s\nConfig: %s\nService: %s\nNetwork: UDP 9009; firewall rules must be configured separately.\n' "$binary" "$config" "$service"
    exit 0
fi
if [ -z "$stage" ] && [ "$(id -u)" -ne 0 ]; then echo 'Run with sudo to install the relay service.' >&2; exit 1; fi
if [ -z "$stage" ]; then command -v systemctl >/dev/null; fi
install -d -m 755 "$stage/usr/local/bin" "$stage/etc/systemd/system"
install -d -m 700 "$stage/etc/crocquic"
install -m 755 "$binary" "$stage/usr/local/bin/crocquic"
if [ ! -f "$config" ]; then
    admission_password=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#admission_password}" -eq 48 ] || { echo 'Failed to generate relay password.' >&2; exit 1; }
    (umask 077; printf 'CROC_PORT=9009\nCROC_PASS=%s\n' "$admission_password" > "$config")
fi
chmod 600 "$config"
install -m 644 "$project_dir/crocquic.service" "$service"
if [ -n "$stage" ]; then echo 'Staged install complete; no service or firewall was changed.'; exit 0; fi
systemctl daemon-reload
systemctl enable crocquic-relay.service
systemctl restart crocquic-relay.service
printf '\nQUIC relay installed on UDP 9009.\n'
printf 'Read the admission password: sudo cat /etc/crocquic/relay.env\n'
printf 'Open UDP 9009 in the host and cloud firewall, then test from another network:\n'
printf '  crocquic --relay YOUR_PUBLIC_IP:9009 probe\n'
