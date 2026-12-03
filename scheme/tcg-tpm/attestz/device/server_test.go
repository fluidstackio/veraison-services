// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

const testSerial = "JPE26000001"

type fixture struct {
	signer *SoftSigner
	store  *MemStore
	idevid *ecdsa.PrivateKey
	enroll pb.TpmEnrollzServiceClient
	attest pb.TpmAttestzServiceClient
	// ownerSign issues an owner cert over pub, as the bridge's owner CA would.
	ownerSign func(pub crypto.PublicKey, role certutil.Role, cn string) string
}

func (m *MemStore) mustLoad() Certs { c, _ := m.Load(); return c }

func writeFile(dir, name, content string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o640)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	vendorCert, vendorKey, err := certutil.NewCA("lab vendor device CA", time.Hour)
	require.NoError(t, err)
	ownerCert, ownerKey, err := certutil.NewCA("lab owner CA", time.Hour)
	require.NoError(t, err)

	signer, err := NewSoftSigner([]byte("fixture"))
	require.NoError(t, err)
	idevidKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	iak, err := certutil.IssueLeaf(vendorCert, vendorKey, signer.IAKPublic(), certutil.Template{
		Subject: certutil.SubjectWithSerial("IAK", testSerial), Role: certutil.RoleAttestation, Validity: time.Hour})
	require.NoError(t, err)
	idevid, err := certutil.IssueLeaf(vendorCert, vendorKey, &idevidKey.PublicKey, certutil.Template{
		Subject: certutil.SubjectWithSerial("IDevID", testSerial), Role: certutil.RoleDevID, Validity: time.Hour})
	require.NoError(t, err)

	store := NewMemStore(Certs{IAKCertPEM: certutil.CertPEM(iak), IDevIDCertPEM: certutil.CertPEM(idevid)})
	srv := NewServer(Identity{Serial: testSerial, Slot: "1", ChassisManufacturer: "Lab"}, signer, store, nil)

	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	srv.Register(g)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	f := &fixture{signer: signer, store: store, idevid: idevidKey,
		enroll: pb.NewTpmEnrollzServiceClient(conn), attest: pb.NewTpmAttestzServiceClient(conn)}
	f.ownerSign = func(pub crypto.PublicKey, role certutil.Role, cn string) string {
		c, err := certutil.IssueLeaf(ownerCert, ownerKey, pub, certutil.Template{
			Subject: certutil.SubjectWithSerial(cn, testSerial), Role: role, Validity: time.Hour})
		require.NoError(t, err)
		return certutil.CertPEM(c)
	}
	return f
}

func TestGetIakCert_ReturnsVendorCertsAndSerial(t *testing.T) {
	f := newFixture(t)
	resp, err := f.enroll.GetIakCert(context.Background(), &pb.GetIakCertRequest{})
	require.NoError(t, err)
	require.Equal(t, testSerial, resp.GetControlCardId().GetControlCardSerial())
	require.Equal(t, pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE, resp.GetControlCardId().GetControlCardRole())
	require.True(t, resp.GetAtomicCertRotationSupported())

	iak, err := certutil.ParseCertPEM(resp.GetIakCert())
	require.NoError(t, err)
	require.True(t, certutil.SamePublicKey(iak.PublicKey, f.signer.IAKPublic()))
	idevid, err := certutil.ParseCertPEM(resp.GetIdevidCert())
	require.NoError(t, err)
	require.True(t, certutil.SamePublicKey(idevid.PublicKey, &f.idevid.PublicKey))
}

func TestSelection_WrongSerialIsNotFound(t *testing.T) {
	f := newFixture(t)
	_, err := f.enroll.GetIakCert(context.Background(), &pb.GetIakCertRequest{
		ControlCardSelection: &pb.ControlCardSelection{ControlCardId: &pb.ControlCardSelection_Serial{Serial: "OTHER"}}})
	require.Equal(t, codes.NotFound, status.Code(err))
	// Standby role is also not this card.
	_, err = f.enroll.GetIakCert(context.Background(), &pb.GetIakCertRequest{
		ControlCardSelection: &pb.ControlCardSelection{ControlCardId: &pb.ControlCardSelection_Role{Role: pb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY}}})
	require.Equal(t, codes.NotFound, status.Code(err))
}

func TestAttest_BeforeEnrollmentIsFailedPrecondition(t *testing.T) {
	f := newFixture(t)
	_, err := f.attest.Attest(context.Background(), &pb.AttestRequest{Nonce: nonce(), PcrIndices: []int32{0}})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), err)
}

func TestRotateOIakCert_RejectsForeignKey(t *testing.T) {
	f := newFixture(t)
	foreign, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, err := f.enroll.RotateOIakCert(context.Background(), &pb.RotateOIakCertRequest{
		Updates: []*pb.ControlCardCertUpdate{{OiakCert: f.ownerSign(&foreign.PublicKey, certutil.RoleAttestation, "oIAK")}}})
	require.Equal(t, codes.InvalidArgument, status.Code(err), err)
	require.False(t, f.store.mustLoad().OIAKCertPEM != "", "nothing persisted")

	// Right IAK, wrong IDevID.
	_, err = f.enroll.RotateOIakCert(context.Background(), &pb.RotateOIakCertRequest{
		Updates: []*pb.ControlCardCertUpdate{{
			OiakCert:    f.ownerSign(f.signer.IAKPublic(), certutil.RoleAttestation, "oIAK"),
			OidevidCert: f.ownerSign(&foreign.PublicKey, certutil.RoleDevID, "oIDevID")}}})
	require.Equal(t, codes.InvalidArgument, status.Code(err), err)
}

func TestEnrollThenAttest_EndToEnd(t *testing.T) {
	f := newFixture(t)
	oiakPEM := f.ownerSign(f.signer.IAKPublic(), certutil.RoleAttestation, "oIAK")
	_, err := f.enroll.RotateOIakCert(context.Background(), &pb.RotateOIakCertRequest{
		SslProfileId: "attestz",
		Updates: []*pb.ControlCardCertUpdate{{
			OiakCert:    oiakPEM,
			OidevidCert: f.ownerSign(&f.idevid.PublicKey, certutil.RoleDevID, "oIDevID")}}})
	require.NoError(t, err)

	n := nonce()
	order := []int32{0, 1, 7, 4}
	resp, err := f.attest.Attest(context.Background(), &pb.AttestRequest{
		Nonce: n, HashAlgo: pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384, PcrIndices: order})
	require.NoError(t, err)
	require.Equal(t, pb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW, resp.GetFormat())
	require.Equal(t, oiakPEM, resp.GetAttestationCert().GetOiakCert())
	require.Empty(t, resp.GetOidevidCert(), "active card does not return oIDevID")
	require.Equal(t, testSerial, resp.GetControlCardId().GetControlCardSerial())

	// TPM2B_ATTEST: size prefix then TPMS_ATTEST.
	quoted := resp.GetQuoted()
	require.Equal(t, len(quoted)-2, int(binary.BigEndian.Uint16(quoted)))
	attestBytes := quoted[2:]
	att, err := tpm2.DecodeAttestationData(attestBytes)
	require.NoError(t, err)
	require.Equal(t, tpm2.TagAttestQuote, att.Type)
	require.Equal(t, n, []byte(att.ExtraData))
	require.Equal(t, tpm2.AlgSHA384, att.AttestedQuoteInfo.PCRSelection.Hash)

	// The composite is over the selection in ascending PCR order (bitmap
	// semantics), which is what the decoded selection reports.
	require.Equal(t, []int{0, 1, 4, 7}, att.AttestedQuoteInfo.PCRSelection.PCRs)
	h := sha512.New384()
	for _, i := range att.AttestedQuoteInfo.PCRSelection.PCRs {
		h.Write(resp.GetPcrValues()[int32(i)])
	}
	require.Equal(t, h.Sum(nil), []byte(att.AttestedQuoteInfo.PCRDigest))

	oiak, err := certutil.ParseCertPEM(resp.GetAttestationCert().GetOiakCert())
	require.NoError(t, err)
	pub, err := certutil.ECDSAPublicKey(oiak)
	require.NoError(t, err)
	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(resp.GetQuoteSignature()))
	require.NoError(t, err)
	d := sha512.Sum384(attestBytes)
	require.True(t, ecdsa.Verify(pub, d[:], sig.ECC.R, sig.ECC.S), "quote signature verifies with the oIAK")

	// Drift: extend PCR 7 and the digest moves.
	require.NoError(t, f.signer.Extend(7, crypto.SHA384, []byte("new bootloader")))
	resp2, err := f.attest.Attest(context.Background(), &pb.AttestRequest{Nonce: n, PcrIndices: order})
	require.NoError(t, err)
	require.NotEqual(t, resp.GetPcrValues()[7], resp2.GetPcrValues()[7])
	att2, _ := tpm2.DecodeAttestationData(resp2.GetQuoted()[2:])
	require.NotEqual(t, att.AttestedQuoteInfo.PCRDigest, att2.AttestedQuoteInfo.PCRDigest)

	f.signer.Reset()
	resp3, err := f.attest.Attest(context.Background(), &pb.AttestRequest{Nonce: n, PcrIndices: order})
	require.NoError(t, err)
	require.Equal(t, resp.GetPcrValues()[7], resp3.GetPcrValues()[7])
}

func TestAttest_InputValidation(t *testing.T) {
	f := newFixture(t)
	_, _ = f.enroll.RotateOIakCert(context.Background(), &pb.RotateOIakCertRequest{
		Updates: []*pb.ControlCardCertUpdate{{OiakCert: f.ownerSign(f.signer.IAKPublic(), certutil.RoleAttestation, "oIAK")}}})

	cases := map[string]*pb.AttestRequest{
		"sha1 refused":  {Nonce: nonce(), HashAlgo: pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA1, PcrIndices: []int32{0}},
		"empty nonce":   {PcrIndices: []int32{0}},
		"long nonce":    {Nonce: make([]byte, 65), PcrIndices: []int32{0}},
		"no pcrs":       {Nonce: nonce()},
		"pcr range":     {Nonce: nonce(), PcrIndices: []int32{24}},
		"duplicate pcr": {Nonce: nonce(), PcrIndices: []int32{3, 3}},
	}
	for name, req := range cases {
		_, err := f.attest.Attest(context.Background(), req)
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
	// Unimplemented flows say so.
	_, err := f.enroll.Challenge(context.Background(), &pb.ChallengeRequest{})
	require.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestFileStore_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(dir)
	_, err := fs.Load()
	require.Error(t, err, "vendor certs are required")

	require.NoError(t, writeFile(dir, FileIAKCert, "IAK"))
	require.NoError(t, writeFile(dir, FileIDevIDCert, "IDEVID"))
	c, err := fs.Load()
	require.NoError(t, err)
	require.Empty(t, c.OIAKCertPEM)
	require.NoError(t, fs.SaveOwner("OIAK", "OIDEVID"))
	c, err = fs.Load()
	require.NoError(t, err)
	require.Equal(t, "OIAK", c.OIAKCertPEM)
	require.Equal(t, "OIDEVID", c.OIDevIDCertPEM)
}

func nonce() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}
