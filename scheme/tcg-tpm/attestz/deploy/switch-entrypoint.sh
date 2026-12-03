#!/bin/bash
# Run a dashboard-built device package the way an operator would on a switch:
# unpack it, run its install.sh, keep the service in the foreground.
#
#   PACKAGE   path of the tar.gz (default: the single *.tar.gz under /package)
#   SOFT=1    package was built with --soft: no swtpm needed
#
# State persists in /opt/fs-attestz (identity, certs) and /tpmstate (the swtpm);
# a restart re-runs install.sh, which sees the identity and only re-installs.
set -euo pipefail

PACKAGE="${PACKAGE:-}"
if [ -z "$PACKAGE" ]; then
  set -- /package/*.tar.gz
  [ $# -eq 1 ] && [ -f "$1" ] || { echo "mount exactly one package at /package/*.tar.gz or set PACKAGE" >&2; exit 1; }
  PACKAGE="$1"
fi

if [ "${SOFT:-0}" != "1" ]; then
  # shellcheck source=../sim/tpm-up.sh
  source /sim/tpm-up.sh
  tpm_up
fi

echo "==== unpacking $PACKAGE ===="
rm -rf /run/pkg && mkdir -p /run/pkg
tar -xzf "$PACKAGE" -C /run/pkg
cd /run/pkg/*/

echo "==== install.sh ===="
export INSTALL_DIR=/opt/fs-attestz RUN_FOREGROUND=1
exec ./install.sh
