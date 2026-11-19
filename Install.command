#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sudo ./scripts/install.sh
printf '\nInstalled. You can now use crocquic in Terminal.\n'
