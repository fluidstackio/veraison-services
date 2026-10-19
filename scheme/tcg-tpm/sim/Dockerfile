# Device-side sim: a software TPM (swtpm) standing in for an Opengear CM8100, with
# the attestor built from source. The lab PKI is NOT baked in -- it is mounted at
# /pki (st-ca to sign the EK cert, and a bootstrap credential), so no key material
# lives in the image. See docker-compose.yml (profile: sim) and gen-sim-pki.sh.
#
# Build context is the repository root (see docker-compose.yml).
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/fs-tpm-attestor ./scheme/tcg-tpm/attestor

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       swtpm swtpm-tools tpm2-tools openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/fs-tpm-attestor /usr/local/bin/fs-tpm-attestor
COPY scheme/tcg-tpm/sim/run-sim.sh \
     scheme/tcg-tpm/sim/swtpm_setup.conf \
     scheme/tcg-tpm/sim/swtpm-localca.conf \
     scheme/tcg-tpm/sim/swtpm-localca.options \
     /sim/
RUN chmod +x /sim/run-sim.sh
ENV KEEP_ALIVE=1
ENTRYPOINT ["/sim/run-sim.sh"]
