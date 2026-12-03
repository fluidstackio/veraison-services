# Device identity and enrollment (base)

Status: **draft — base doc.** Establishes the trust model the TCG-TPM enrollment
rests on. The wire protocol is specified in [`connect-back-protocol.md`](connect-back-protocol.md);
quote appraisal is the TCG-TPM scheme; golden PCRs + AK anchor are the
[`provisioning/`](../provisioning) CoRIM. This doc is about *who a device is and how
it earns an operational credential*, not the bytes on the wire.

## 1. Principle

**The hardware root of trust is permanent; the credential we issue is disposable.**

A device's identity lives in its TPM and the manufacturer attestations over it — an
ST-certified EK, and an Opengear endorsement that the EK belongs to a genuine unit
shipped to us. That identity cannot be forged, copied, or revoked; it is a property
of the silicon.

Everything *we* issue on top of it — the per-device credential a device uses to
attest day to day — is an **ephemeral operational credential**. It has no intrinsic
value to protect, because the device can re-prove its hardware identity at any time
and be re-issued a fresh one, **with no human in the loop and no secret to escrow.**

The consequences are the point:

- **Revoke freely.** A suspect or stale credential is thrown away; the device
  re-enrolls and continues. No outage, no manual re-provisioning.
- **Rotate aggressively.** Short lifetimes are cheap when reissue is unattended.
- **No long-lived device secret.** Compromise of an operational credential is
  self-healing: revoke it and it is worth nothing, because re-enrollment requires
  the physical TPM, not the credential.

The rest of this doc is just the machinery that makes "re-prove and reissue" safe
and automatic.

## 2. What we verify (the permanent anchor)

Enrollment — first time or any time after — establishes four things before any
credential is issued. All are fail-closed.

| Check | Proves | Rooted in |
|---|---|---|
| **EK cert chains to the ST TPM CA** | a genuine ST TPM, with this EK | STMicro |
| **Device is Opengear-authentic** | a genuine Opengear unit, not a clone | Opengear (see §4) |
| **Device was shipped to us** | *our* unit, not grey-market or stolen | Opengear ownership assertion, or our receiving allowlist (see §4) |
| **Liveness — credential activation** | the EK/AK is on the TPM *in front of us right now* | TPM `makecredential`/`activatecredential` |

The last check is what makes disposable credentials safe. Credential activation
binds the attestation key (AK) to the EK and proves the holder possesses the live
TPM — so a copied or stolen operational credential, presented from anything but the
genuine device, fails re-enrollment. We never have to trust that a credential is
still in the right hands; the device re-proves the hardware every time.

"Authentic" and "shipped to us" are deliberately separate. A genuine Opengear box
that was never sold to us must not enroll; ownership is the check that rejects it.

## 3. What we issue (the disposable credential)

A per-device operational credential — an **LDevID** in 802.1AR terms — that the
device uses for routine attestation:

- **Bound to the hardware identity** (EK-bound SANs), so the channel it
  authenticates is tied to a specific device.
- **Issued by us** (the enrollment CA), never by the manufacturer. We are the
  issuing authority for operational identity; the manufacturer only vouches for the
  hardware.
- **Short-lived**, refreshed over the live channel without re-running credential
  activation (`/v1/attest/renew`), and **revocable at will** with re-enrollment as
  the recovery path.
- **Carries no authority of its own** beyond "this channel is device N." All trust
  decisions trace back to the quote the TPM signs and the anchors in §2.

Lifetimes and the renew/revoke mechanics are in
[`connect-back-protocol.md`](connect-back-protocol.md) §6, §9.

## 4. The manufacturer dependency (design for both)

How much of §2 Opengear can supply directly decides the mechanics. We design for the
strong case and keep the fallback documented; the disposable-credential half (§3) is
identical either way.

**Axis A — authenticity: a per-device cert, or a signed list?**

- *Preferred — per-device IDevID/IAK on the TPM.* Opengear provisions, at manufacture,
  a device-identity cert (and an OEM-certified AK) chained to an Opengear CA. The
  device **presents it to open the enrollment channel**, so the channel credential is
  itself hardware-rooted and **no Fluidstack bootstrap PKI is needed.** This is the
  cleanest realisation of "prove identity via the hardware root of trust."
- *Fallback — a signed EK↔serial endorsement list.* The device holds no cert, so the
  enrollment channel uses a Fluidstack-issued bootstrap credential (or one-way TLS),
  and the collector checks the presented EK against Opengear's signed list.

**Axis B — ownership: an assertion, or our allowlist?**

- *Preferred — a signed ownership assertion* (per order/shipment) binding serials/EKs
  to Fluidstack as owner. This is what rejects a genuine-but-not-ours unit. (Concept:
  an ownership voucher, RFC 8366 / BRSKI.)
- *Fallback — a receiving-time allowlist* we build ourselves as units arrive. Weaker
  (it trusts our receiving process, not a cryptographic transfer) but always
  available.

Whatever Opengear can sign, **foundry is where it lands**: foundry verifies the
manufacturer signatures against pinned Opengear keys and holds the resulting expected
inventory + ownership state. The collector consults that inventory at enrollment.

## 5. Revocation and reissue

A first-class, cheap operation — this is the payoff of §1.

- **Revoke** an operational credential (one device, or a batch) by removing or
  marking its entry; the next attestation fails admission and the device is told to
  re-enroll.
- **Re-enroll** re-runs §2 (the device re-proves the hardware) and mints a fresh
  credential. Unattended for any endorsed, owned device.
- **Mass rotation** (e.g. rolling the enrollment CA) is a fleet-wide revoke +
  re-enroll; no device is bricked because none depends on a credential surviving.
- **Exception path**: a human approval exists *only* for units that fail the
  ownership check but are legitimately ours (lab stock, RMA replacements before the
  inventory is updated). It is the exception, not the enrollment default.

## 6. Boundaries

- **Foundry** owns the manufacturer trust roots (pinned Opengear keys), the expected
  inventory, the ownership state, and the serial allowlist/exception list. It is the
  source of truth the collector reads.
- **Collector** performs the §2 checks at enrollment and issues the §3 credential;
  it is otherwise a pure relay/PDP (it returns Veraison's EAR, it does not enforce).
- **PEP** (separate) acts on the EAR — flips foundry/tailnet state. Out of scope here.
- **Veraison** appraises the quote against golden PCRs; unchanged by this doc.

## 7. Open items

1. **Opengear capability** (§4, both axes) — the one external input. Determines
   whether we ship the bootstrap PKI at all and whether ownership is cryptographic or
   procedural. Needs a direct question to Opengear.
2. **Opengear trust-root bootstrap** — how foundry obtains and pins the Opengear
   CA / signing key (one-time out-of-band ceremony).
3. **Revocation transport** — how a revoke reaches the fleet and how a device learns
   to re-enroll (poll, admission rejection with a re-enroll hint, CRL/OCSP on the
   operational cert, or a foundry-driven signal).
4. **AK provenance when there is no IAK** — if Opengear does not certify an AK at
   manufacture, the AK is created on-device and bound to the EK by credential
   activation at enrollment (already the §2 liveness step); confirm that is
   sufficient and we need no OEM AK.
