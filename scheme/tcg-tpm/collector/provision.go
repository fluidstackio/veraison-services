// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"

	"github.com/veraison/services/scheme/tcg-tpm/corimsign"
)

// Provisioning constants. The profile mirrors the scheme's ProfileString
// (scheme/tcg-tpm/corim.go); it is duplicated here so the collector need not pull
// the verifier stack in just to name it.
const (
	provProfile = "tag:fluidstack.io,2026:veraison/tcg-tpm"
	// Unsigned-CoRIM media type Veraison registers per profile
	// (handler/schemeimplementationwrapper.go: `application/rim+cbor; profile="…"`).
	// The profile parameter selects the scheme's endorsement handler, so it must be
	// present on the Content-Type.
	provMediaType  = "application/rim+cbor"
	provSubmitPath = "/endorsement-provisioning/v1/submit"
)

// Fixed namespaces for the deterministic (UUIDv5) AK-anchor identifiers, so that
// re-enrolling a node resubmits under the same CoRIM and CoMID tag IDs. The two
// namespaces are distinct so the CoRIM ID and the CoMID tag ID never coincide.
var (
	anchorCorimNS = uuid.MustParse("6f2d9c1e-3b4a-5d6e-8f90-a1b2c3d4e5f6")
	anchorTagNS   = uuid.MustParse("7a3e0d2f-4c5b-6e7f-9001-b2c3d4e5f607")
)

// anchorCorimID is the CoRIM (manifest) ID for a node's AK anchor: stable in the
// node-id, so a re-submit targets the same manifest.
func anchorCorimID(nodeID string) string {
	return uuid.NewSHA1(anchorCorimNS, []byte(nodeID)).String()
}

// anchorTagID is the CoMID tag identity for a node's AK anchor, likewise stable.
func anchorTagID(nodeID string) string {
	return uuid.NewSHA1(anchorTagNS, []byte(nodeID)).String()
}

// buildAKAnchorCoRIM builds an unsigned CoRIM carrying one AK trust-anchor CoMID,
// keyed by the device instance (node-id) and the platform class and carrying the
// device's AK public key. This is the enrollment half of provisioning; golden PCR
// reference values are provisioned separately, per firmware release.
//
// When replace is true the CoRIM and CoMID tag IDs are derived deterministically from
// the node-id, so a re-enrollment resubmits under the same IDs and -- against a store
// configured to replace duplicates (force) -- supersedes the device's prior anchor
// instead of adding another. When false the IDs are random, the upstream-safe default
// that works against any store (a re-enroll simply adds an anchor; the scheme tolerates
// several). The caller must only set replace against a force-enabled store, or a
// re-submit is rejected as a duplicate.
func buildAKAnchorCoRIM(nodeID, class string, akPub crypto.PublicKey, replace bool) ([]byte, error) {
	if nodeID == "" || class == "" {
		return nil, fmt.Errorf("node-id and class are required to provision an AK anchor")
	}
	der, err := x509.MarshalPKIXPublicKey(akPub)
	if err != nil {
		return nil, fmt.Errorf("marshalling AK public key: %w", err)
	}
	akPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	akKey, err := comid.NewCryptoKey(string(akPEM), comid.PKIXBase64KeyType)
	if err != nil {
		return nil, fmt.Errorf("building AK crypto key: %w", err)
	}
	instance, err := comid.NewInstance([]byte(nodeID), comid.BytesType)
	if err != nil {
		return nil, fmt.Errorf("building instance from node-id: %w", err)
	}

	corimID, tagID := uuid.NewString(), uuid.NewString()
	if replace {
		corimID, tagID = anchorCorimID(nodeID), anchorTagID(nodeID)
	}

	regID := "https://fluidstack.io"
	c := comid.NewComid().
		SetTagIdentity(tagID, 0).
		AddEntity("Fluidstack", &regID, comid.RoleTagCreator, comid.RoleCreator, comid.RoleMaintainer)
	c.AddAttestVerifKey(&comid.KeyTriple{
		Environment: comid.Environment{
			Class:    comid.NewClassBytes([]byte(class)),
			Instance: instance,
		},
		VerifKeys: comid.CryptoKeys{akKey},
	})
	if err := c.Valid(); err != nil {
		return nil, fmt.Errorf("AK CoMID is invalid: %w", err)
	}

	// The CoRIM (tag) ID is deterministic in the node-id, so re-enrollment resubmits
	// under the same ID. With the store's replace-on-duplicate enabled, that replaces
	// the device's prior AK anchor instead of adding a second one -- one live anchor
	// per node. (If the store does not replace, a re-submit is rejected rather than
	// silently accumulating; the scheme also tolerates multiple anchors as a backstop.)
	uc := corim.NewUnsignedCorim().
		SetID(corimID).
		SetProfile(provProfile).
		AddComid(c)
	if uc == nil {
		return nil, fmt.Errorf("assembling CoRIM failed")
	}
	return uc.ToCBOR()
}

// provClient submits endorsement CoRIMs to Veraison's provisioning service over the
// collector's mTLS identity, and with HTTP basic auth when the service asks for it.
type provClient struct {
	http *http.Client
	url  string
	// signer wraps each CoRIM in COSE_Sign1 (application/rim+cose).
	signer *corimsign.Signer
	// unsigned posts bare CoRIMs (application/rim+cbor) when there is no
	// signer; a store with require-signed-corim refuses them.
	unsigned bool
	// user and password are HTTP basic-auth credentials; empty user sends none.
	user, password string
}

func newProvClient(httpc *http.Client, base string) *provClient {
	return &provClient{http: httpc, url: strings.TrimRight(base, "/")}
}

// newProvClientFromFlags builds the provisioning client: the Veraison mTLS
// identity, the provisioning service's own CA or pin when given (else
// Veraison's), the CoRIM signer, and basic auth.
func newProvClientFromFlags(f *flags) (*provClient, error) {
	ca, pin := f.provisionCA, f.provisionPin
	if ca == "" && pin == "" {
		ca, pin = f.veraisonCA, f.veraisonPin
	}
	httpc, err := mtlsHTTPClient(f.veraisonClientCert, f.veraisonClientKey, ca, pin)
	if err != nil {
		return nil, err
	}
	p := newProvClient(httpc, f.provisionURL)
	p.unsigned = f.provisionUnsigned
	if f.provisionSigningKey != "" {
		if p.signer, err = corimsign.LoadFiles(f.provisionSigningKey, f.provisionSigningCert); err != nil {
			return nil, err
		}
	}
	if f.provisionUser != "" {
		pw, err := os.ReadFile(f.provisionPasswordFile)
		if err != nil {
			return nil, fmt.Errorf("--provision-password-file: %w", err)
		}
		p.user, p.password = f.provisionUser, strings.TrimRight(string(pw), "\r\n")
		if p.password == "" {
			return nil, errors.New("--provision-password-file is empty")
		}
	}
	return p, nil
}

// submit signs a CoRIM (or, with unsigned set, posts it bare) and reports
// whether provisioning succeeded. Only a 2xx whose JSON body says status success
// (or complete) counts, so enrollment fails closed when the anchor did not land
// or the answer is unclear.
func (p *provClient) submit(corimCBOR []byte) error {
	body, contentType := corimCBOR, corimsign.ContentType(false, provProfile)
	switch {
	case p.signer != nil:
		signed, err := p.signer.Sign(corimCBOR)
		if err != nil {
			return fmt.Errorf("signing CoRIM: %w", err)
		}
		body, contentType = signed, corimsign.ContentType(true, provProfile)
	case !p.unsigned:
		return errors.New("no CoRIM signing key configured (--provision-signing-key/--provision-signing-cert), and unsigned submission is not enabled")
	}
	req, err := http.NewRequest(http.MethodPost, p.url+provSubmitPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if p.user != "" {
		req.SetBasicAuth(p.user, p.password)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("submitting CoRIM: %w", err)
	}
	defer resp.Body.Close()
	body, err = readResponse(resp)
	if err != nil {
		return fmt.Errorf("provisioning: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("provisioning rejected: %s: %s", resp.Status, excerpt(body))
	}
	var r struct {
		Status        string `json:"status"`
		FailureReason string `json:"failure-reason"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("provisioning answered %s without a readable status: %s", resp.Status, excerpt(body))
	}
	if !strings.EqualFold(r.Status, "success") && !strings.EqualFold(r.Status, "complete") {
		return fmt.Errorf("provisioning status %q: %q%s", r.Status, r.FailureReason, duplicateHint(r.FailureReason))
	}
	return nil
}

// duplicateHint explains a refusal of a second CoRIM under one manifest ID.
// Veraison's store refuses it, identical or not, unless its force option is
// on, and the provisioning API has no way to withdraw the first.
func duplicateHint(reason string) string {
	if !strings.Contains(reason, "already in store") {
		return ""
	}
	return " (the Veraison store keeps the first CoRIM under a manifest ID and has no withdraw API: " +
		"use per-enrollment anchor IDs, the default, or enable the store's force option before --replace-anchor-on-reenroll)"
}
