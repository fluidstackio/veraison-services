# fs-pki

Lab PKI bootstrap for the TCG-TPM connect-back collector. Generates, as PEM
files in an output directory, the trust roots and server credential the collector
needs to come up, and prints the server SPKI pin devices use.

**Lab tooling only.** In production the bootstrap, enrollment and server CAs are
generated offline with keys on an HSM, and the ST TPM CA is STMicro's real CA —
not a key minted here. fs-pki exists so a developer can stand up the whole trust
fabric on a laptop with one command.

## What it writes

| File | Role |
|---|---|
| `bootstrap-ca.crt` / `.key` | signs per-device bootstrap certs; accepted on `/v1/enroll` |
| `enrollment-ca.crt` / `.key` | signs per-device EK-bound certs; accepted on `/v1/attest` |
| `st-ca.crt` / `.key` | lab stand-in for the STMicro TPM CA, used to chain EK certs |
| `server-ca.crt` / `.key` | signs the collector's server cert |
| `server.crt` / `.key` | collector TLS server cert (IP/DNS SANs) |

CA certs are `IsCA` with CertSign/CRLSign key usage; all keys are ECDSA P-256.
The tool prints the server cert's **SPKI sha-256 pin** (hex) — the value a device
bakes into its ZTP overlay and pins on every connection.

## Usage

```sh
go run ./scheme/tcg-tpm/cmd/fs-pki --out-dir ./pki
# with extra SANs:
go run ./scheme/tcg-tpm/cmd/fs-pki \
    --out-dir ./pki \
    --server-ip 127.0.0.1,10.0.0.5 \
    --server-dns collector.lab
```

Flags: `--out-dir` (default `pki`), `--ca-days` (default 3650),
`--server-days` (default 365), `--server-cn` (default `fs-collector`),
`--server-ip` (comma-separated, default `127.0.0.1`), `--server-dns`
(comma-separated, optional).

The output maps onto the collector flags:

```sh
collector \
    --server-cert pki/server.crt --server-key pki/server.key \
    --bootstrap-ca-cert pki/bootstrap-ca.crt \
    --enrollment-ca-cert pki/enrollment-ca.crt --enrollment-ca-key pki/enrollment-ca.key \
    --st-ca-cert pki/st-ca.crt
```
