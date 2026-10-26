// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package packaging

import (
	"fmt"
	"strings"
	"time"
)

// readme is the operator-facing walkthrough. One per mode; the steps the
// operator performs on the device and then on the bridge host.
func (in *Inputs) readme() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: enrollment package (%s)\n\n", in.NodeID, in.Mode.Transport())
	fmt.Fprintf(&b, "| | |\n|---|---|\n| node_id | `%s` |\n| control-card serial | `%s` |\n| attestz address | `%s` |\n| class (golden PCR key) | `%s` |\n| PCRs / bank | `%s` / `%s` |\n| built by | `%s` |\n\n",
		in.NodeID, in.Serial, in.Addr, in.Class, pcrList(in.PCRs), in.Hash, in.BuilderVersion)

	switch in.Mode {
	case ModeNative:
		b.WriteString(`This switch runs the OpenConfig attestz services natively (Arista EOS
4.36.0F or later). Nothing in this package executes on the switch: it is
configuration and the trust material the switch needs to let our bridge in.

## On the switch

1. Enable Measured Boot if it is not already on (newer "-S" SKUs, 7280R4 and
   7060X6 ship with it enabled). This is an Aboot (bootloader shell) step and
   needs a reload:

       securebootctl measuredboot enable

2. Install ` + "`owner-ca.crt`" + ` as a trusted CA in the SSL profile the gRPC
   management API uses, and apply ` + "`eos-config.txt`" + `. The profile is what
   authenticates the bridge (mutual TLS): only a client certificate chaining to
   owner-ca.crt may call enrollz/attestz.

3. Enable the enrollz/attestz services. The exact syntax is in the EOS 4.36.0F
   TOI "Support for Enrollment and Attestation (enrollz/attestz)" on
   arista.com (login required); eos-config.txt marks where it goes.

4. Confirm port 9339 is reachable from the bridge host at ` + "`" + in.Addr + "`" + `.

## On the bridge host

Run ` + "`./verify.sh`" + ` (or the two commands inside it): it enrolls the
switch -- verifies the Arista-issued IAK/IDevID, installs owner certificates
over the same TPM-resident keys, provisions the AK trust anchor in Veraison --
then takes a first attestation. A new EOS image needs a fresh baseline for its
class; see the attestz README.
`)
	case ModeDevice:
		fmt.Fprintf(&b, `This device does not run attestz itself, so it runs `+"`fs-attestz-device`"+`, which
serves the same gRPC API over %s. The package carries a static %s
Linux binary and a single-use token that lets the device obtain its IAK and
IDevID certificates from the bridge. The token expires %s and is
consumed on first use; after that only the certificates remain, and the
private keys never leave the device.

## On the device

1. Copy this directory to the device and, as root, run:

       ./install.sh

   It installs the binary under `+"`$INSTALL_DIR`"+` (default /opt/fs-attestz; on EOS
   use /mnt/flash/fs-attestz, which persists across reloads), initialises the
   device identity, obtains the certificates, removes the token, and starts the
   service (systemd where present; otherwise it prints the command and an EOS
   `+"`daemon`"+` stanza).

2. Confirm the service listens on :9339 and is reachable from the bridge host
   at `+"`%s`"+`.

## On the bridge host

    fs-attestz-bridge enroll %s
    fs-attestz-bridge attest %s

Enrollment verifies the certificates issued above (the bridge trusts its own
self-vendor CA for devices it issued to), installs owner certificates and
provisions the AK anchor; attest takes the first quote. Then `+"`baseline --force`"+`
once per class to set the golden PCRs.

## What this package does NOT contain

No CA private key. The issuance token only authorises one certificate
issuance for serial %s and is useless after that.
`, signerWord(in.Soft), in.Arch, in.IssueTokenExpiry.UTC().Format(time.RFC3339), in.Addr,
			in.NodeID, in.NodeID, in.Serial)
	}
	return b.String()
}

func signerWord(soft bool) string {
	if soft {
		return "a software signer (LAB: no TPM)"
	}
	return "the device's TPM"
}

// eosConfig is the native-mode EOS snippet. The attestz enable syntax is
// deliberately not invented here: it lives in a gated Arista TOI.
func (in *Inputs) eosConfig() string {
	profile := in.SSLProfileID
	if profile == "" {
		profile = "attestz"
	}
	return fmt.Sprintf(`! %s -- EOS configuration for attestz (serial %s)
!
! 1. Measured Boot (Aboot shell, then reload):
!      securebootctl measuredboot enable
!
! 2. Trust material: copy owner-ca.crt to the switch first, e.g.
!      copy scp://user@bridge-host/path/owner-ca.crt certificate:owner-ca.crt
!
management security
   ssl profile %s
      ! The switch's own TLS identity for gRPC. Its IDevID is used until
      ! enrollment installs the owner-issued oIDevID (ssl_profile_id below).
      trust certificate owner-ca.crt
      ! Only clients chaining to owner-ca.crt may call enrollz/attestz.
      certificate idevid.crt key idevid.key
!
management api gnmi
   transport grpc default
      ssl profile %s
      port 9339
!
! 3. attestz enable: see EOS 4.36.0F TOI "Support for Enrollment and Attestation
!    (enrollz/attestz)" (arista.com login) for the exact syntax. It enables the
!    TpmEnrollzService and TpmAttestzService on the gRPC transport above.
!    <attestz enable goes here>
!
! The bridge passes ssl_profile_id="%s" in RotateOIakCert so the oIDevID lands in
! this profile.
`, in.NodeID, in.Serial, profile, profile, profile)
}

// verifyScript is run on the bridge host after the switch is configured.
func (in *Inputs) verifyScript() string {
	return fmt.Sprintf(`#!/usr/bin/env bash
# %s: enroll then attest from the bridge host. Expects the bridge's usual
# flags in FS_ATTESTZ_BRIDGE_FLAGS (inventory, CAs, Veraison), e.g.
#   export FS_ATTESTZ_BRIDGE_FLAGS="--inventory switches.json --state-dir ./state \
#     --vendor-ca arista-device-ca.pem --owner-ca-cert owner.crt --owner-ca-key owner.key \
#     --client-cert bridge.crt --client-key bridge.key --veraison-url https://veraison:8443 \
#     --provision-url https://veraison:9443 --veraison-ca veraison-root.pem \
#     --veraison-client-cert v.crt --veraison-client-key v.key"
set -euo pipefail
NODE=%q
: "${FS_ATTESTZ_BRIDGE_FLAGS:?set FS_ATTESTZ_BRIDGE_FLAGS (see the comment at the top of this script)}"
# shellcheck disable=SC2086
fs-attestz-bridge enroll $FS_ATTESTZ_BRIDGE_FLAGS "$NODE"
# shellcheck disable=SC2086
fs-attestz-bridge attest $FS_ATTESTZ_BRIDGE_FLAGS "$NODE"
`, in.NodeID, in.NodeID)
}

// deviceConf is sourced by install.sh.
func (in *Inputs) deviceConf() string {
	signer := fmt.Sprintf("SIGNER_ARGS=(--tpm %q --ak-ctx %q)", in.TPMTCTI, in.AKHandle)
	if in.Soft {
		signer = "SIGNER_ARGS=(--soft)   # LAB: software signer, not a TPM"
	}
	return fmt.Sprintf(`# fs-attestz-device.conf -- %s (serial %s). Sourced by install.sh.
NODE_ID=%q
SERIAL=%q
SLOT="1"
CHASSIS_MANUFACTURER=%q
CHASSIS_PART=%q
LISTEN=":9339"
# Where the bridge issues this device's IAK/IDevID certificates (single use).
ISSUE_URL=%q
# The IAK: a restricted ECC P-384 signing key in the device TPM, or the soft signer.
%s
# The DNS name the bridge dials, if any (becomes the IDevID SAN).
IDEVID_DNS=%q
`, in.NodeID, in.Serial, in.NodeID, in.Serial, in.ChassisManufacturer, in.ChassisPartNumber,
		in.IssueURL, signer, in.ServerName)
}

// installScript brings the device up in one command.
func (in *Inputs) installScript() string {
	return `#!/usr/bin/env bash
# install.sh -- bring up fs-attestz-device on this device. Run as root from the
# package directory. Idempotent: a second run with an initialised state dir
# skips init and just (re)installs the service.
#
#   INSTALL_DIR=/mnt/flash/fs-attestz ./install.sh     # EOS: /opt does not persist
#   RUN_FOREGROUND=1 ./install.sh                       # container: exec the service
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$HERE"
# shellcheck source=/dev/null
source ./fs-attestz-device.conf

INSTALL_DIR="${INSTALL_DIR:-/opt/fs-attestz}"
STATE="$INSTALL_DIR/state"
BIN="$INSTALL_DIR/fs-attestz-device"

mkdir -p "$INSTALL_DIR"
install -m 0755 ./fs-attestz-device "$BIN"
install -m 0644 ./owner-ca.crt "$INSTALL_DIR/owner-ca.crt"
install -m 0644 ./bridge-services-ca.crt "$INSTALL_DIR/bridge-services-ca.crt"

if [ ! -f "$STATE/identity.json" ]; then
  [ -r ./issue-token ] || { echo "issue-token missing: this package was already used; request a new one" >&2; exit 1; }
  echo "== init: generating keys, requesting IAK/IDevID certificates from $ISSUE_URL"
  DNS=()
  [ -n "${IDEVID_DNS:-}" ] && DNS=(--idevid-dns "$IDEVID_DNS")
  "$BIN" init --dir "$STATE" --serial "$SERIAL" --slot "$SLOT" \
      --chassis-manufacturer "$CHASSIS_MANUFACTURER" --chassis-part "$CHASSIS_PART" \
      --issue-url "$ISSUE_URL" --issue-token-file ./issue-token \
      --issue-ca ./bridge-services-ca.crt ${DNS[@]+"${DNS[@]}"} "${SIGNER_ARGS[@]}"
  # The token is single use and now consumed; do not leave it lying around.
  (shred -u ./issue-token 2>/dev/null || rm -f ./issue-token)
else
  echo "== state exists in $STATE; keeping it"
fi

SERVE=("$BIN" serve --dir "$STATE" --listen "$LISTEN" --client-ca "$INSTALL_DIR/owner-ca.crt" "${SIGNER_ARGS[@]}")

if [ "${RUN_FOREGROUND:-0}" = "1" ]; then
  # A container or supervisor that owns the process: serve right here.
  echo "== RUN_FOREGROUND=1: serving in the foreground"
  exec "${SERVE[@]}"
elif command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  echo "== installing systemd unit fs-attestz-device.service"
  cat > /etc/systemd/system/fs-attestz-device.service <<UNIT
[Unit]
Description=OpenConfig attestz device service (${NODE_ID})
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$(printf '%q ' "${SERVE[@]}")
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now fs-attestz-device.service
  systemctl --no-pager status fs-attestz-device.service || true
else
  echo "== no systemd; start the service with:"
  printf '   '; printf '%q ' "${SERVE[@]}"; echo
  echo
  echo "   On Arista EOS, persist it as a daemon (config mode):"
  echo "     daemon fs-attestz"
  printf '        exec'; printf ' %q' "${SERVE[@]}"; echo
  echo "        no shutdown"
fi
echo "== done. From the bridge host: fs-attestz-bridge enroll ${NODE_ID}"
`
}
