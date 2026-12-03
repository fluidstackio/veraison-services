# Switch-side attestz sim: a software TPM (swtpm) with an ECC P-384 IAK, served
# through fs-attestz-device as an Arista EOS 4.36+ supervisor would serve
# enrollz/attestz. The lab vendor CA is NOT baked in -- it is mounted at /pki
# (vendor-ca.crt + vendor-ca.key), so no key material lives in the image.
#
# Build context is the repository root; `make build` in ../ builds it, and
# ../deploy/docker-compose.yml runs it (profile `sim`).
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/fs-attestz-device \
      ./scheme/tcg-tpm/attestz/cmd/fs-attestz-device

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       swtpm swtpm-tools tpm2-tools openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/fs-attestz-device /usr/local/bin/fs-attestz-device
COPY scheme/tcg-tpm/attestz/sim/run-sim.sh scheme/tcg-tpm/attestz/sim/tpm-up.sh /sim/
RUN chmod +x /sim/run-sim.sh
VOLUME ["/state"]
EXPOSE 9339
ENTRYPOINT ["/sim/run-sim.sh"]
