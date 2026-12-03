# verifier

The one Veraison client the TCG-TPM verifier-side services share. It opens a
challenge-response session and returns the nonce, submits a CBOR evidence
bundle and hands back the EAR, and provisions CoRIMs under the
`tag:fluidstack.io,2026:veraison/tcg-tpm` profile: a device's AK trust anchor
(`BuildAKAnchorCoRIM`) and a firmware class's golden PCRs (`BuildRefValCoRIM`).

`MTLSHTTPClient` builds the mTLS transport, verifying Veraison by CA bundle or
by SPKI pin, the same two options the collector takes.

## Who uses it

- [`../attestz`](../attestz): the switch-attestation bridge, which pulls TPM
  quotes from network devices over the OpenConfig attestz API and relays them
  here.

The [collector](../collector) and [fs-tpm-baseline](../cmd/fs-tpm-baseline)
still carry their own copies of this logic (`collector/veraison.go`,
`collector/provision.go`, `cmd/fs-tpm-baseline/corim.go`). They predate this
package and should migrate to it in a follow-up; until then, keep the two in
step. In particular the AK-anchor UUID namespaces are shared on purpose, so a
`replace=true` anchor from either path overwrites the other's for the same
node.

## Notes

- `BuildRefValCoRIM` infers the digest algorithm label from the register
  width (20/32/48/64 bytes), so every golden PCR must come from one bank.
- `SubmitCoRIM` refuses when no provisioning URL was given, rather than
  posting to the verification service by mistake.
