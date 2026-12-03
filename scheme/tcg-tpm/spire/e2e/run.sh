#!/usr/bin/env bash
# End-to-end proof of the veraison SPIRE node attestor, all in containers:
# SPIRE 1.16.0 server and agents, swtpm nodes enrolled through the TCG-TPM
# collector, and Veraison behind the collector.
#
# VERAISON=real (the default) appraises with the lab Veraison that runs the
# TCG-TPM scheme in the k3s namespace veraison-tpm, reached on its NodePorts.
# The collector provisions each node's AK anchor there and fs-tpm-baseline the
# class's golden PCRs, both as CoRIMs signed with the lab CoRIM signer, with
# basic auth. The SPIRE server pins the lab's EAR key. Nothing in the lab is
# deployed or removed; each run adds anchor and reference-value CoRIMs to it.
# VERAISON=fake puts fakeveraison/ in its place, with its own EAR key.
#
# It shows that
#   node-a, enrolled, gets an agent SVID and a workload SVID through a node
#          alias that selects on veraison:tier:affirming, and reattests;
#   node-b, presenting a certificate from the enrollment CA that is not the
#          one pinned for it (its credential before a renewal), is refused;
#   node-c, enrolled, with PCR 4 extended after the class was baselined, is
#          appraised below affirming and refused under min_tier affirming
#          (with the fake, by a -tier override);
#   node-a, enrolled again on the same TPM, is provisioned again and keeps
#          attesting with its new credential.
#
# Usage: ./run.sh                 build, run, check, tear down
#        VERAISON=fake ./run.sh   the same against the fake verifier
#        KEEP=1 ./run.sh          leave the containers up for inspection
#        ./run.sh teardown        remove what KEEP=1 left
# Containers, network and image are prefixed spire-e2e; state is under
# .build/ beside this script. Nothing is built or run on the host.
#
# Real mode settings (environment): LAB_DIR (default
# ~/git/local/spire-lab/veraison/veraison-tpm, holding material/ and
# well-known.json), LAB_HOST (192.168.5.1), LAB_VERIFY_PORT (30562),
# LAB_PROVISION_PORT (30089), LAB_VERIFY_PIN and LAB_PROVISION_PIN (hex SPKI
# sha-256 of the two services; their certificates name cluster DNS only, so
# they are pinned).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
BUILD="$HERE/.build"
BIN="$BUILD/bin"
STATE="$BUILD/state"
P=spire-e2e
NET=spire-e2e
IMG=fluidstack/spire-veraison-e2e:local
SERVER_IMG=ghcr.io/spiffe/spire-server:1.16.0
GO_IMG=golang:1.26-bookworm
NODES=(node-a node-b node-c)
SOCK=/tmp/spire-agent/public/api.sock
TPM=swtpm:host=127.0.0.1,port=2321
PCRS=sha256:0,1,4,7

VERAISON="${VERAISON:-real}"
LAB_DIR="${LAB_DIR:-$HOME/git/local/spire-lab/veraison/veraison-tpm}"
LAB_HOST="${LAB_HOST:-192.168.5.1}"
LAB_VERIFY_PORT="${LAB_VERIFY_PORT:-30562}"
LAB_PROVISION_PORT="${LAB_PROVISION_PORT:-30089}"
LAB_VERIFY_PIN="${LAB_VERIFY_PIN:-11126d78cd5276a2620a125b0703925ef85696ce32c20684ee348238a61f9491}"
LAB_PROVISION_PIN="${LAB_PROVISION_PIN:-ed5e8d65fe4bc9c9de6cff66ce8c8ad097d3d455d7ba8bc88dd445247ffe6a04}"

containers() { echo "$P-server $P-collector $P-baseline $P-veraison ${NODES[*]/#/$P-}"; }

teardown() {
    # shellcheck disable=SC2046
    docker rm -f $(containers) >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}

finish() {
    local rc=$?
    if [ "$rc" -eq 0 ] && { [ "${FAILS:-0}" -gt 0 ] || [ "${DONE:-0}" != 1 ]; }; then
        rc=1
    fi
    if [ "${KEEP:-}" = 1 ]; then
        echo "KEEP=1: containers left up ($(containers)); ./run.sh teardown removes them"
    else
        teardown
        echo "torn down"
    fi
    exit $rc
}

if [ "${1:-}" = teardown ]; then
    teardown
    exit 0
fi

case "$VERAISON" in
real)
    M="$LAB_DIR/material"
    for f in "$M/corim-signer.key" "$M/corim-signer.crt" "$M/provisioner.password" "$LAB_DIR/well-known.json"; do
        [ -r "$f" ] || { echo "VERAISON=real needs $f (or VERAISON=fake)" >&2; exit 2; }
    done
    ;;
fake) ;;
*)
    echo "VERAISON must be real or fake, not $VERAISON" >&2
    exit 2
    ;;
esac

FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
step() { echo; echo "==== $* ===="; }

# mounts gives every harness container the binaries, the harness files and
# the shared state.
mounts=(-v "$BIN":/e2e/bin:ro -v "$HERE":/e2e/conf:ro -v "$STATE":/e2e/state)

teardown
trap finish EXIT

step "build the binaries (in $GO_IMG)"
rm -rf "$STATE"
mkdir -p "$BIN" "$STATE/registry"
docker run --rm -v "$REPO":/src -w /src \
    -v fs-attestz-gomod:/go/pkg/mod -v fs-attestz-gocache:/root/.cache/go-build \
    -e CGO_ENABLED=0 "$GO_IMG" sh -ec '
        out=/src/scheme/tcg-tpm/spire/e2e/.build/bin
        go build -trimpath -o $out/fs-tpm-collector ./scheme/tcg-tpm/collector
        go build -trimpath -o $out/fs-tpm-baseline ./scheme/tcg-tpm/cmd/fs-tpm-baseline
        go build -trimpath -o $out/fs-tpm-attestor ./scheme/tcg-tpm/attestor
        go build -trimpath -o $out/fs-pki ./scheme/tcg-tpm/cmd/fs-pki
        go build -trimpath -o $out/fs-bootstrap-cert ./scheme/tcg-tpm/cmd/fs-bootstrap-cert
        cd scheme/tcg-tpm/spire
        go build -trimpath -o $out/veraison-server ./cmd/veraison-server
        go build -trimpath -o $out/veraison-agent ./cmd/veraison-agent
        go build -trimpath -o $out/fakeveraison ./e2e/fakeveraison'
ls "$BIN"

step "build the harness image $IMG"
docker build -q -t "$IMG" "$HERE" >/dev/null

step "lab PKI and SPIRE configs (Veraison: $VERAISON)"
docker run --rm "${mounts[@]}" "$IMG" bash /e2e/conf/gen-pki.sh "${NODES[@]}"
PIN="$(cat "$STATE/pki/collector.pin")"
if [ "$VERAISON" = real ]; then
    # The SPIRE server pins the EAR key the lab Veraison publishes at
    # /.well-known/veraison/verification (ear-verification-key).
    cp "$LAB_DIR/well-known.json" "$STATE/veraison-well-known.json"
    EAR_KEY=/e2e/state/veraison-well-known.json
else
    EAR_KEY=/e2e/state/pki/fake-ear.pub
fi
docker run --rm "${mounts[@]}" -e PIN="$PIN" -e EAR_KEY="$EAR_KEY" "$IMG" bash -ec '
    sed -e "s/@COLLECTOR_PIN@/$PIN/" -e "s|@EAR_KEY@|$EAR_KEY|" /e2e/conf/server.conf.tmpl > /e2e/state/server.conf
    sed "s/@CRED@/client/" /e2e/conf/agent.conf.tmpl > /e2e/state/agent-client.conf
    sed "s/@CRED@/client-stale/" /e2e/conf/agent.conf.tmpl > /e2e/state/agent-client-stale.conf'

collector_args=(
    --listen=:9443
    --server-cert=/e2e/state/pki/server.crt --server-key=/e2e/state/pki/server.key
    --enrollment-ca-cert=/e2e/state/pki/enrollment-ca.crt --enrollment-ca-key=/e2e/state/pki/enrollment-ca.key
    --bootstrap-ca-cert=/e2e/state/pki/bootstrap-ca.crt --st-ca-cert=/e2e/state/pki/st-ca.crt
    --pin-file=/e2e/state/registry/pins.json --events-file=/e2e/state/registry/events.jsonl
    --services-listen=:9445 --services-ca-cert=/e2e/state/pki/services-ca.crt
    --veraison-client-cert=/e2e/state/pki/veraison-client.crt
    --veraison-client-key=/e2e/state/pki/veraison-client.key
)
# Signed provisioning to the lab: CoRIM signer, basic auth, pinned service.
lab_mounts=()
provision_args=()
if [ "$VERAISON" = real ]; then
    lab_mounts=(
        -v "$M/corim-signer.key":/lab/corim-signer.key:ro
        -v "$M/corim-signer.crt":/lab/corim-signer.crt:ro
        -v "$M/provisioner.password":/lab/provisioner.password:ro
    )
    provision_args=(
        --provision-url="https://$LAB_HOST:$LAB_PROVISION_PORT"
        --provision-signing-key=/lab/corim-signer.key --provision-signing-cert=/lab/corim-signer.crt
        --provision-user=provisioner --provision-password-file=/lab/provisioner.password
    )
    collector_args+=(
        --veraison-url="https://$LAB_HOST:$LAB_VERIFY_PORT" --veraison-pin="$LAB_VERIFY_PIN"
        --provision-pin="$LAB_PROVISION_PIN" "${provision_args[@]}"
    )
else
    collector_args+=(--veraison-url=https://fake-veraison.e2e:8443 --veraison-ca=/e2e/state/pki/veraison-ca.crt)
fi

docker network create "$NET" >/dev/null
if [ "$VERAISON" = real ]; then
    step "lab Veraison at $LAB_HOST (verification :$LAB_VERIFY_PORT, provisioning :$LAB_PROVISION_PORT); collector, baseline"
    docker run -d --name "$P-baseline" --network "$NET" --network-alias baseline.e2e \
        "${mounts[@]}" "${lab_mounts[@]}" "$IMG" \
        /e2e/bin/fs-tpm-baseline --listen=:9444 \
        --server-cert=/e2e/state/pki/server.crt --server-key=/e2e/state/pki/server.key \
        --enrollment-ca-cert=/e2e/state/pki/enrollment-ca.crt --pin-file=/e2e/state/registry/pins.json \
        --tofu-file=/e2e/state/registry/tofu.json \
        --veraison-client-cert=/e2e/state/pki/veraison-client.crt \
        --veraison-client-key=/e2e/state/pki/veraison-client.key \
        --veraison-pin="$LAB_PROVISION_PIN" "${provision_args[@]}" >/dev/null
else
    step "fake Veraison, collector"
    docker run -d --name "$P-veraison" --network "$NET" --network-alias fake-veraison.e2e "${mounts[@]}" "$IMG" \
        /e2e/bin/fakeveraison -cert /e2e/state/pki/fake-veraison.crt -key /e2e/state/pki/fake-veraison.key \
        -ear-key /e2e/state/pki/fake-ear.key -tier node-c=warning >/dev/null
fi
docker run -d --name "$P-collector" --network "$NET" --network-alias collector.e2e \
    "${mounts[@]}" ${lab_mounts[@]+"${lab_mounts[@]}"} "$IMG" /e2e/bin/fs-tpm-collector "${collector_args[@]}" >/dev/null

step "nodes: swtpm, provision, enroll"
docker run -d --name "$P-node-a" --network "$NET" "${mounts[@]}" "$IMG" bash /e2e/conf/node.sh node-a >/dev/null
docker run -d --name "$P-node-b" --network "$NET" "${mounts[@]}" "$IMG" bash /e2e/conf/node.sh node-b stale >/dev/null
docker run -d --name "$P-node-c" --network "$NET" "${mounts[@]}" "$IMG" bash /e2e/conf/node.sh node-c drift >/dev/null
for n in "${NODES[@]}"; do
    for _ in $(seq 90); do
        docker exec "$P-$n" test -f /node/ready 2>/dev/null && break
        if [ "$(docker inspect -f '{{.State.Running}}' "$P-$n")" != true ]; then break; fi
        sleep 1
    done
    if docker exec "$P-$n" test -f /node/ready 2>/dev/null; then
        pass "$n enrolled with the collector"
    else
        docker logs "$P-$n" 2>&1 | tail -20
        docker logs "$P-collector" 2>&1 | tail -20
        fail "$n did not enroll"
        exit 1
    fi
done
echo "pin registry:"
sed -n 's/.*"\(node-[a-c]\)": {/  \1/p' "$STATE/registry/pins.json"
anchors() { docker logs "$P-collector" 2>&1 | grep -c "provisioned AK anchor for $1 " || true; }
if [ "$VERAISON" = real ]; then
    for n in "${NODES[@]}"; do
        [ "$(anchors "$n")" -ge 1 ] && pass "$n AK anchor provisioned to the lab Veraison as a signed CoRIM" \
            || fail "$n AK anchor not provisioned"
    done

    step "golden PCRs: node-a baselines class lab/swtpm-e2e"
    if docker exec "$P-node-a" /e2e/bin/fs-tpm-attestor baseline --collector https://baseline.e2e:9444 \
        --server-pin "$PIN" --node-id node-a --client-cert /node/client.crt --client-key /node/client.key \
        --tpm "$TPM" --ak-ctx 0x81010002 --pcrs "$PCRS"; then
        pass "golden PCRs ($PCRS) provisioned to the lab Veraison as a signed CoRIM"
    else
        docker logs "$P-baseline" 2>&1 | tail -10
        fail "baseline failed"
        exit 1
    fi
fi

step "SPIRE server 1.16.0 with the veraison NodeAttestor"
docker run -d --name "$P-server" --network "$NET" --network-alias spire-server.e2e --user 0:0 \
    "${mounts[@]}" "$SERVER_IMG" -config /e2e/state/server.conf >/dev/null
srv() { docker exec "$P-server" /opt/spire/bin/spire-server "$@"; }
for _ in $(seq 30); do srv healthcheck >/dev/null 2>&1 && break; sleep 1; done
srv healthcheck
srv bundle show > "$STATE/bundle.pem"
# A node alias for every agent appraised affirming, and a workload under it.
srv entry create -node -spiffeID spiffe://fluidsec/node/tpm-affirming -selector veraison:tier:affirming >/dev/null
srv entry create -parentID spiffe://fluidsec/node/tpm-affirming -spiffeID spiffe://fluidsec/workload/e2e \
    -selector unix:uid:0 >/dev/null

step "node-a: enrolled node attests"
docker exec -d "$P-node-a" sh -c "spire-agent run -config /e2e/state/agent-client.conf > /node/agent.log 2>&1"
svid=""
for _ in $(seq 60); do
    svid="$(docker exec "$P-node-a" spire-agent api fetch x509 -socketPath "$SOCK" 2>/dev/null || true)"
    [ -n "$svid" ] && echo "$svid" | grep -q 'spiffe://fluidsec/workload/e2e' && break
    sleep 1
done
agent_id=spiffe://fluidsec/spire/agent/veraison/node-a
if srv agent show -spiffeID "$agent_id" > "$STATE/node-a.show" 2>&1; then
    cat "$STATE/node-a.show"
    pass "node-a has agent SVID $agent_id"
else
    cat "$STATE/node-a.show"; docker exec "$P-node-a" tail -30 /node/agent.log
    docker logs "$P-server" 2>&1 | grep -i veraison | tail -5
    fail "node-a has no agent SVID"
fi
for sel in veraison:node_id:node-a veraison:tier:affirming veraison:platform:lab/swtpm-e2e veraison:ek_sha256: \
    'veraison:submod:[^ ]*:affirming'; do
    grep -q "$sel" "$STATE/node-a.show" && pass "node-a selector $sel" || fail "node-a lacks selector $sel"
done
if echo "$svid" | grep -q 'spiffe://fluidsec/workload/e2e'; then
    echo "$svid" | grep -E 'SPIFFE ID|SVID Valid' | head -3
    pass "node-a workload SVID issued through the veraison:tier:affirming node alias"
else
    fail "node-a workload SVID not issued"
fi

# run_refused <node> <conf> <expected text>: the agent must exit without an SVID.
run_refused() {
    local n=$1 conf=$2 want=$3 rc=0
    docker exec "$P-$n" timeout 60 spire-agent run -config "/e2e/state/$conf" > "$STATE/$n-agent.log" 2>&1 || rc=$?
    grep -iE 'attest|refused|denied' "$STATE/$n-agent.log" | grep -iE 'error|fail' | tail -2 | cut -c1-400
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ]; then
        fail "$n agent did not fail attestation (exit $rc)"
    elif ! grep -q "$want" "$STATE/$n-agent.log"; then
        fail "$n refused, but not for \"$want\""
    elif srv agent show -spiffeID "spiffe://fluidsec/spire/agent/veraison/$n" >/dev/null 2>&1; then
        fail "$n has an agent entry"
    else
        pass "$n refused ($want)"
    fi
}

step "node-b: certificate not the one pinned"
run_refused node-b agent-client-stale.conf credential-mismatch

step "node-c: PCR 4 extended after the baseline; verdict below min_tier"
run_refused node-c agent-client.conf 'below min_tier'

count() { grep -c "\"node_id\":\"node-a\".*\"action\":\"spire.evidence\".*\"result\":\"ok\"" "$STATE/registry/events.jsonl" || true; }
# wait_reattest <label>: node-a must complete another appraisal within 75s.
wait_reattest() {
    local first
    first=$(count)
    for _ in $(seq 75); do [ "$(count)" -gt "$first" ] && break; sleep 1; done
    if [ "$(count)" -gt "$first" ]; then
        pass "node-a $1 ($(count) appraisals; agent_ttl 1m)"
    else
        fail "node-a did not $1 within 75s"
    fi
}

step "node-a: reattestation"
wait_reattest reattested

step "node-a: enrolled again on the same TPM"
before=$(anchors node-a)
cert_sha() { docker exec "$P-node-a" sh -c 'openssl x509 -in /node/client.crt -outform der | sha256sum | cut -d" " -f1'; }
old_pin=$(cert_sha)
if docker exec "$P-node-a" bash /e2e/conf/node.sh node-a reenroll > "$STATE/node-a-reenroll.log" 2>&1; then
    pass "node-a re-enrolled"
else
    tail -5 "$STATE/node-a-reenroll.log"
    docker logs "$P-collector" 2>&1 | grep -i "node-a" | tail -5
    fail "node-a re-enrollment failed"
fi
if [ "$VERAISON" = real ]; then
    [ "$(anchors node-a)" -gt "$before" ] && pass "node-a AK anchor provisioned again; the lab store took it" \
        || fail "node-a AK anchor not provisioned on re-enrollment"
fi
new_pin=$(cert_sha)
if [ "$new_pin" != "$old_pin" ] && grep -q "$new_pin" "$STATE/registry/pins.json" && ! grep -q "$old_pin" "$STATE/registry/pins.json"; then
    pass "node-a pin moved to the new credential"
else
    fail "node-a pin did not move to the new credential"
fi
wait_reattest "reattested with its new credential"

step "collector record"
grep -o '"node_id":"node-[a-c]","phase":"[a-z]*","action":"[a-z.]*","result":"[a-z]*"\(,"tier":"[a-z]*"\)\?\(,"detail":"[a-z-]*"\)\?' \
    "$STATE/registry/events.jsonl" | sort | uniq -c
if [ "$VERAISON" = fake ]; then
    echo "fake Veraison:"
    docker logs "$P-veraison" 2>&1 | sed -n 's/.* appraised /appraised /p' | sort | uniq -c
else
    echo "provisioning (collector, baseline):"
    docker logs "$P-collector" 2>&1 | sed -n 's/.*\(provisioned AK anchor for [^ ]*\).*/\1/p' | sort | uniq -c
    docker logs "$P-baseline" 2>&1 | sed -n 's/.*\(baselined class .*\)/\1/p'
fi

echo
DONE=1
if [ "$FAILS" -eq 0 ]; then
    echo "ALL PASS (Veraison: $VERAISON)"
else
    echo "$FAILS FAILED (Veraison: $VERAISON)"
    exit 1
fi
