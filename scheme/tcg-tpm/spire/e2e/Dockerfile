# Runtime for the SPIRE end-to-end harness: swtpm and tpm2-tools for the
# nodes, openssl for the lab PKI, and the SPIRE agent. The Go binaries under
# test (collector, attestor, plugins, fake verifier) are built by run.sh and
# mounted at /e2e/bin, so a code change needs no image rebuild.
FROM ghcr.io/spiffe/spire-agent:1.16.0 AS spire
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       swtpm swtpm-tools tpm2-tools openssl ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=spire /opt/spire/bin/spire-agent /usr/local/bin/spire-agent
