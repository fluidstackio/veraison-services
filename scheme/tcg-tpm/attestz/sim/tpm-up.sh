#!/bin/bash
# Shared swtpm bring-up for the attestz sim and the package-runner "switch"
# container. Source it, then call tpm_up. Afterwards TPM2TOOLS_TCTI is set and
# an ECC P-384 restricted signing key (the IAK) is persisted at $AK_HANDLE.
#
#   TPMSTATE   swtpm state dir (default /tpmstate; mount a volume to persist)
#   AK_HANDLE  persistent handle (default 0x81010003)
#   TPM_TCTI   tpm2-tools TCTI (default swtpm:host=127.0.0.1,port=2321)

tpm_up() {
  local state="${TPMSTATE:-/tpmstate}"
  AK_HANDLE="${AK_HANDLE:-0x81010003}"
  TPM_TCTI="${TPM_TCTI:-swtpm:host=127.0.0.1,port=2321}"

  echo "==== swtpm_setup: TPM state in $state ===="
  mkdir -p "$state"
  if [ ! -f "$state/tpm2-00.permall" ]; then
    # EOS quotes the SHA-384 bank; swtpm_setup activates only sha256 by default.
    swtpm_setup --tpm2 --tpmstate "$state" --createek --overwrite \
        --pcr-banks "${PCR_BANKS:-sha256,sha384}" \
        --logfile /tmp/swtpm_setup.log || { cat /tmp/swtpm_setup.log; return 1; }
  fi

  _swtpm_start() {
    [ -f /tmp/swtpm.pid ] && { kill "$(cat /tmp/swtpm.pid)" 2>/dev/null || true; sleep 1; }
    swtpm socket --tpm2 --tpmstate "dir=$state" \
        --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
        --flags startup-clear --daemon --pid file=/tmp/swtpm.pid \
        --log file=/tmp/swtpm.log,level=1
    sleep 1
    tpm2 startup -c 2>/dev/null || true
  }
  echo "==== swtpm socket on :2321 (ctrl :2322) ===="
  export TPM2TOOLS_TCTI="$TPM_TCTI"
  _swtpm_start

  # State made before the bank list was set has no SHA-384 PCRs. Allocating
  # banks keeps the hierarchy seeds, so persisted keys survive; it takes
  # effect on the next TPM reset, hence the restart.
  if ! tpm2 pcrread sha384:0 2>/dev/null | grep -q '0x'; then
    echo "activating the sha384 PCR bank (sha256 stays)"
    tpm2 pcrallocate sha256:all+sha384:all
    _swtpm_start
  fi
  # A container restart is an unorderly shutdown to the TPM, which counts
  # against dictionary-attack lockout; clear it (lockoutAuth is empty in the
  # lab) and drop transient objects a previous run left loaded.
  tpm2 dictionarylockout --clear-lockout 2>/dev/null || true
  tpm2 flushcontext -t 2>/dev/null || true

  echo "==== ECC P-384 IAK at $AK_HANDLE ===="
  # tpm2-tools 5.x: a restricted signing key under the endorsement hierarchy, the
  # shape of a TPM-resident attestation key. `-G ecc384:ecdsa-sha384:null` is the
  # tpm2_create algorithm spec (curve:scheme:symmetric); tpm2_createak's -G does
  # not take a curve size, which is why tpm2_create is used instead.
  if ! tpm2 readpublic -c "$AK_HANDLE" >/dev/null 2>&1; then
    # swtpm has three transient object slots; flush between steps so the
    # saved contexts are the only thing carried over.
    tpm2 createprimary -C e -G ecc384 -g sha384 -c /tmp/ek.ctx -Q
    tpm2 flushcontext -t
    tpm2 create -C /tmp/ek.ctx -G ecc384:ecdsa-sha384:null -g sha384 \
        -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign|restricted" \
        -u /tmp/ak.pub -r /tmp/ak.priv -Q
    tpm2 flushcontext -t
    tpm2 load -C /tmp/ek.ctx -u /tmp/ak.pub -r /tmp/ak.priv -c /tmp/ak.ctx -Q
    tpm2 evictcontrol -C o -c /tmp/ak.ctx "$AK_HANDLE" -Q
    tpm2 flushcontext -t
    echo "IAK persisted at $AK_HANDLE"
  else
    echo "IAK already persisted at $AK_HANDLE"
  fi
  tpm2 readpublic -c "$AK_HANDLE" -f pem | openssl ec -pubin -noout -text 2>/dev/null | head -2 || true
}
