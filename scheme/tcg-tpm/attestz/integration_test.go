// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz_test

// End to end, in process: the switch-side reference server (soft signer) is
// enrolled and quoted by the verifier-side client, the AttestResponse is
// converted into the TCG-TPM evidence bundle, and that bundle is pushed
// through the scheme's real integrity gates and appraisal with trust anchors
// and reference values decoded from the very CoRIMs the bridge provisions.
// What this proves: a switch that speaks attestz appraises in Veraison with
// no scheme change. What it cannot prove: how Arista's EOS populates the
// quote (nonce placement, PCR set); see README "Known gaps".

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	tcg_tpm "github.com/veraison/services/scheme/tcg-tpm"
	"github.com/veraison/services/scheme/tcg-tpm/attestz"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/device"
	"github.com/veraison/services/scheme/tcg-tpm/verifier"
	"github.com/veraison/services/vts/appraisal"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

const (
	itNode   = "wdl2-leaf1a"
	itSerial = "JPE22340123"
	itClass  = "arista-eos/DCS-7280CR3-32P4/4.36.2F"
)

var itPCRs = []int{0, 1, 2, 3, 4, 5, 6, 7}

type rig struct {
	client *attestz.Client
	signer *device.SoftSigner
	owner  *attestz.OwnerCA
	vendor *x509.CertPool
}

// newRig stands up a soft switch on bufconn with vendor-issued IAK/IDevID.
func newRig(t *testing.T) *rig {
	t.Helper()

	vendorCA, vendorKey, err := certutil.NewCA("lab switch vendor device CA", time.Hour)
	require.NoError(t, err)
	vendorPool := x509.NewCertPool()
	vendorPool.AddCert(vendorCA)

	ownerCert, ownerKey, err := certutil.NewCA("fluidstack switch owner CA", time.Hour)
	require.NoError(t, err)
	owner, err := attestz.NewOwnerCA(ownerCert, ownerKey)
	require.NoError(t, err)

	signer, err := device.NewSoftSigner([]byte("integration-seed"))
	require.NoError(t, err)
	iakCert, err := certutil.IssueLeaf(vendorCA, vendorKey, signer.IAKPublic(), certutil.Template{
		Subject: certutil.SubjectWithSerial("IAK", itSerial), Role: certutil.RoleAttestation, Validity: time.Hour,
	})
	require.NoError(t, err)
	idevKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	idevCert, err := certutil.IssueLeaf(vendorCA, vendorKey, &idevKey.PublicKey, certutil.Template{
		Subject: certutil.SubjectWithSerial("IDevID", itSerial), Role: certutil.RoleDevID, Validity: time.Hour,
	})
	require.NoError(t, err)

	store := device.NewMemStore(device.Certs{
		IAKCertPEM: certutil.CertPEM(iakCert), IDevIDCertPEM: certutil.CertPEM(idevCert),
	})
	srv := device.NewServer(device.Identity{
		Serial: itSerial, Slot: "Supervisor1", ChassisManufacturer: "Arista Networks",
		ChassisPartNumber: "DCS-7280CR3-32P4", ChassisSerial: itSerial,
	}, signer, store, nil)

	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	srv.Register(g)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)

	client, err := attestz.Dial(context.Background(), attestz.Config{
		Addr:     "passthrough:///bufconn",
		Insecure: true,
		DialOptions: []grpc.DialOption{
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	return &rig{client: client, signer: signer, owner: owner, vendor: vendorPool}
}

// anchorsFromCoRIM decodes the AK-anchor CoRIM the bridge provisions into the
// KeyTriples the scheme receives from the Veraison store.
func anchorsFromCoRIM(t *testing.T, cbor []byte) []*comid.KeyTriple {
	t.Helper()
	var uc corim.UnsignedCorim
	require.NoError(t, uc.FromCBOR(cbor))
	require.Len(t, uc.Tags, 1)
	var c comid.Comid
	require.NoError(t, c.FromCBOR(uc.Tags[0].Content))
	require.NotNil(t, c.Triples.AttestVerifKeys)
	var out []*comid.KeyTriple
	for i := range *c.Triples.AttestVerifKeys {
		out = append(out, &(*c.Triples.AttestVerifKeys)[i])
	}
	return out
}

func refvalsFromCoRIM(t *testing.T, cbor []byte) []*comid.ValueTriple {
	t.Helper()
	var uc corim.UnsignedCorim
	require.NoError(t, uc.FromCBOR(cbor))
	var c comid.Comid
	require.NoError(t, c.FromCBOR(uc.Tags[0].Content))
	require.NotNil(t, c.Triples.ReferenceValues)
	var out []*comid.ValueTriple
	for i := range c.Triples.ReferenceValues.Values {
		out = append(out, &c.Triples.ReferenceValues.Values[i])
	}
	return out
}

func TestEndToEnd_EnrollAttestAppraise(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	// --- enroll: vendor chain → owner certs → anchor CoRIM ----------------
	res, err := r.client.Enroll(ctx, r.owner, r.vendor, attestz.EnrollOptions{
		ExpectedSerial: itSerial, Validity: time.Hour, SSLProfileID: "attestz",
	})
	require.NoError(t, err)
	require.Equal(t, itSerial, res.Serial)
	require.True(t, certutil.SamePublicKey(res.AKPub, r.signer.IAKPublic()), "anchor must be the switch's IAK")

	anchorCoRIM, err := verifier.BuildAKAnchorCoRIM(itNode, itClass, res.AKPub, true)
	require.NoError(t, err)
	anchors := anchorsFromCoRIM(t, anchorCoRIM)

	// --- baseline: TOFU the current boot as golden for the class --------
	nonce0 := make([]byte, 32)
	_, _ = rand.Read(nonce0)
	resp0, err := r.client.Attest(ctx, nil, nonce0, crypto.SHA384, itPCRs)
	require.NoError(t, err)
	b0, err := attestz.BundleFromAttestResponse(resp0, itNode)
	require.NoError(t, err)
	require.NoError(t, attestz.Preverify(b0, res.AKPub, nonce0, itPCRs, crypto.SHA384))
	refCoRIM, err := verifier.BuildRefValCoRIM(itClass, b0.PCRs)
	require.NoError(t, err)
	refvals := refvalsFromCoRIM(t, refCoRIM)

	// --- attest: a fresh verifier nonce, through the real scheme ---------
	impl := tcg_tpm.NewImplementation()
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	resp, err := r.client.Attest(ctx, nil, nonce, crypto.SHA384, itPCRs)
	require.NoError(t, err)
	bdl, err := attestz.BundleFromAttestResponse(resp, itNode)
	require.NoError(t, err)
	require.NoError(t, attestz.Preverify(bdl, res.AKPub, nonce, itPCRs, crypto.SHA384))
	wire, err := bdl.Encode()
	require.NoError(t, err)
	ev := &appraisal.Evidence{Data: wire, Nonce: nonce}

	ids, err := impl.GetTrustAnchorIDs(ev)
	require.NoError(t, err)
	require.Len(t, ids, 1)

	require.NoError(t, impl.ValidateEvidenceIntegrity(ev, anchors, refvals))
	claims, err := impl.ExtractClaims(ev, anchors)
	require.NoError(t, err)
	require.Equal(t, itNode, claims["node-id"])

	result, err := impl.AppraiseClaims(claims, refvals)
	require.NoError(t, err)
	appr := result.Submods[tcg_tpm.Descriptor.Name]
	require.Equal(t, ear.ApprovedRuntimeClaim, appr.TrustVector.Executables, "golden PCRs must match on an unchanged boot")

	// --- drift: a different image in PCR 4 → fresh, authentic, not golden -
	require.NoError(t, r.signer.Extend(4, crypto.SHA384, []byte("EOS-4.37.0F-not-yet-baselined")))
	nonce2 := make([]byte, 32)
	_, _ = rand.Read(nonce2)
	resp2, err := r.client.Attest(ctx, nil, nonce2, crypto.SHA384, itPCRs)
	require.NoError(t, err)
	bdl2, err := attestz.BundleFromAttestResponse(resp2, itNode)
	require.NoError(t, err)
	wire2, _ := bdl2.Encode()
	ev2 := &appraisal.Evidence{Data: wire2, Nonce: nonce2}
	require.NoError(t, impl.ValidateEvidenceIntegrity(ev2, anchors, refvals), "drift is still an authentic quote")
	claims2, _ := impl.ExtractClaims(ev2, anchors)
	result2, err := impl.AppraiseClaims(claims2, refvals)
	require.NoError(t, err)
	require.Equal(t, ear.UnsafeRuntimeClaim, result2.Submods[tcg_tpm.Descriptor.Name].TrustVector.Executables)

	// --- replay: yesterday's quote against today's nonce is rejected -----
	ev3 := &appraisal.Evidence{Data: wire, Nonce: nonce2}
	err = impl.ValidateEvidenceIntegrity(ev3, anchors, refvals)
	require.Error(t, err)
	var bad handler.BadEvidenceError
	require.ErrorAs(t, err, &bad, "stale nonce must be BadEvidence, not an internal error")
}

func TestEndToEnd_SwitchWithForeignIAKDoesNotEnroll(t *testing.T) {
	r := newRig(t)
	otherVendor, _, err := certutil.NewCA("not the vendor", time.Hour)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(otherVendor)
	_, err = r.client.Enroll(context.Background(), r.owner, pool, attestz.EnrollOptions{ExpectedSerial: itSerial})
	require.Error(t, err)
}

func TestEndToEnd_QuoteBeforeEnrollIsRefused(t *testing.T) {
	r := newRig(t)
	_, err := r.client.Attest(context.Background(), nil, []byte("nonce-nonce-nonce-nonce-nonce-32"), crypto.SHA384, itPCRs)
	require.Error(t, err, "attestz requires an oIAK; the device must refuse to quote before enrollment")
}
