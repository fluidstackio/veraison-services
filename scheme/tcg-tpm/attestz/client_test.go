// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"context"
	"crypto"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// fakeSwitch is a minimal in-test attestz device: canned IAK/IDevID, a
// recorded RotateOIakCert, a canned Attest. It is NOT the device package.
type fakeSwitch struct {
	pb.UnimplementedTpmEnrollzServiceServer
	pb.UnimplementedTpmAttestzServiceServer

	mu          sync.Mutex
	iakPEM      string
	idevidPEM   string
	serial      string // reported control_card_serial
	rotated     *pb.RotateOIakCertRequest
	attestReq   *pb.AttestRequest
	attestResp  *pb.AttestResponse
	attestError error
}

func (f *fakeSwitch) GetIakCert(_ context.Context, _ *pb.GetIakCertRequest) (*pb.GetIakCertResponse, error) {
	return &pb.GetIakCertResponse{
		ControlCardId: &pb.ControlCardVendorId{
			ControlCardRole:     pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE,
			ControlCardSerial:   f.serial,
			ChassisManufacturer: "Lab Networks",
		},
		IakCert:    f.iakPEM,
		IdevidCert: f.idevidPEM,
	}, nil
}

func (f *fakeSwitch) RotateOIakCert(_ context.Context, req *pb.RotateOIakCertRequest) (*pb.RotateOIakCertResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotated = req
	return &pb.RotateOIakCertResponse{}, nil
}

func (f *fakeSwitch) GetControlCardVendorID(context.Context, *pb.GetControlCardVendorIDRequest) (*pb.GetControlCardVendorIDResponse, error) {
	return &pb.GetControlCardVendorIDResponse{ControlCardId: &pb.ControlCardVendorId{ControlCardSerial: f.serial}}, nil
}

func (f *fakeSwitch) Attest(_ context.Context, req *pb.AttestRequest) (*pb.AttestResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attestReq = req
	if f.attestError != nil {
		return nil, f.attestError
	}
	return f.attestResp, nil
}

// serve runs the fake over bufconn and returns a dialed Client.
func serve(t *testing.T, f *fakeSwitch) *Client {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	pb.RegisterTpmEnrollzServiceServer(srv, f)
	pb.RegisterTpmAttestzServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	c, err := Dial(context.Background(), Config{
		Addr:     "passthrough:///bufconn",
		Insecure: true,
		DialOptions: []grpc.DialOption{
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		},
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestEnroll_HappyPath(t *testing.T) {
	v := newLabVendor(t, testSerial)
	owner := newOwner(t)
	f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: testSerial}
	c := serve(t, f)

	res, err := c.Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{
		ExpectedSerial: testSerial, SSLProfileID: "mgmt", Validity: 48 * time.Hour,
	})
	require.NoError(t, err)

	require.Equal(t, testSerial, res.Serial)
	require.Equal(t, "Lab Networks", res.VendorID.GetChassisManufacturer())
	require.True(t, certutil.SamePublicKey(res.AKPub, &v.iakKey.PublicKey), "AKPub is the IAK key")
	require.True(t, certutil.SamePublicKey(res.OIAKCert.PublicKey, &v.iakKey.PublicKey))
	require.True(t, certutil.SamePublicKey(res.OIDevIDCert.PublicKey, &v.devKey.PublicKey))
	require.NoError(t, certutil.VerifyChain(res.OIAKCert, owner.Pool(), nil, time.Now()))

	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotNil(t, f.rotated, "RotateOIakCert was called")
	require.Equal(t, "mgmt", f.rotated.GetSslProfileId())
	require.Len(t, f.rotated.GetUpdates(), 1)
	up := f.rotated.GetUpdates()[0]
	require.Equal(t, pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE, up.GetControlCardSelection().GetRole())
	oiak, err := certutil.ParseCertPEM(up.GetOiakCert())
	require.NoError(t, err)
	require.True(t, certutil.SamePublicKey(oiak.PublicKey, &v.iakKey.PublicKey), "installed oIAK is over the device IAK key")
	oidevid, err := certutil.ParseCertPEM(up.GetOidevidCert())
	require.NoError(t, err)
	require.True(t, certutil.SamePublicKey(oidevid.PublicKey, &v.devKey.PublicKey))
	// Default (nil) selection also works.
	require.Nil(t, EnrollOptions{}.Selection)
}

func TestEnroll_FailsClosed(t *testing.T) {
	owner := newOwner(t)

	t.Run("IAK not from vendor roots", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		rogue := newLabVendor(t, testSerial) // different CA, same serial
		f := &fakeSwitch{iakPEM: rogue.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: testSerial}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{})
		require.ErrorContains(t, err, "IAK does not chain")
		require.Nil(t, f.rotated, "no owner certs installed on failure")
	})
	t.Run("IDevID not from vendor roots", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		rogue := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: rogue.idevid.PEM(), serial: testSerial}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{})
		require.ErrorContains(t, err, "IDevID does not chain")
	})
	t.Run("IDevID serial differs from IAK serial", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		other, err := certutil.IssueLeaf(v.ca.cert, v.ca.key, &v.devKey.PublicKey, certutil.Template{
			Subject: certutil.SubjectWithSerial("IDevID", "DIFFERENT"), Role: certutil.RoleDevID, Validity: time.Hour,
		})
		require.NoError(t, err)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: certutil.CertPEM(other), serial: testSerial}
		_, err = serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{})
		require.ErrorContains(t, err, "disagree")
	})
	t.Run("inventory serial mismatch", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: testSerial}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{ExpectedSerial: "JPE00000000"})
		require.ErrorContains(t, err, "inventory expects")
		require.Nil(t, f.rotated)
	})
	t.Run("reported control_card_serial mismatch", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: "SOMETHING-ELSE"}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{})
		require.ErrorContains(t, err, "reports control-card serial")
	})
	t.Run("missing IDevID", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), serial: testSerial}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{})
		require.ErrorContains(t, err, "no IDevID")
	})
	t.Run("expired IAK at Now", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: testSerial}
		_, err := serve(t, f).Enroll(context.Background(), owner, v.ca.Pool(), EnrollOptions{
			Now: func() time.Time { return time.Now().Add(48 * time.Hour) },
		})
		require.ErrorContains(t, err, "does not chain")
	})
	t.Run("nil CA / roots", func(t *testing.T) {
		v := newLabVendor(t, testSerial)
		f := &fakeSwitch{iakPEM: v.iak.PEM(), idevidPEM: v.idevid.PEM(), serial: testSerial}
		c := serve(t, f)
		_, err := c.Enroll(context.Background(), nil, v.ca.Pool(), EnrollOptions{})
		require.Error(t, err)
		_, err = c.Enroll(context.Background(), owner, nil, EnrollOptions{})
		require.Error(t, err)
	})
}

func TestAttest_PassesRequestThroughAndConverts(t *testing.T) {
	v := newLabVendor(t, testSerial)
	owner := newOwner(t)
	oiak, err := owner.IssueOIAK(v.iak.cert, time.Hour)
	require.NoError(t, err)

	nonce := newNonce(t)
	pcrs := pcrBank(order...)
	attest, sig := signedQuote(t, v.iakKey, nonce, pcrs, order)
	f := &fakeSwitch{serial: testSerial, attestResp: attestResponse(attest, sig, pcrs, certutil.CertPEM(oiak))}
	c := serve(t, f)

	resp, err := c.Attest(context.Background(), nil, nonce, crypto.SHA384, order)
	require.NoError(t, err)

	f.mu.Lock()
	req := f.attestReq
	f.mu.Unlock()
	require.Equal(t, nonce, req.GetNonce())
	require.Equal(t, pb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384, req.GetHashAlgo())
	require.Equal(t, []int32{0, 1, 2, 3, 4, 5, 6, 7}, req.GetPcrIndices())
	require.Equal(t, pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE, req.GetControlCardSelection().GetRole())

	// The whole verifier-side path: cert -> AK pub, response -> bundle, gates.
	pemStr, err := AttestationCertPEM(resp)
	require.NoError(t, err)
	cert, err := certutil.ParseCertPEM(pemStr)
	require.NoError(t, err)
	require.NoError(t, certutil.VerifyChain(cert, owner.Pool(), nil, time.Now()))
	akPub, err := certutil.ECDSAPublicKey(cert)
	require.NoError(t, err)
	b, err := BundleFromAttestResponse(resp, "wdl2-leaf1a")
	require.NoError(t, err)
	require.NoError(t, Preverify(b, akPub, nonce, order, crypto.SHA384))
}

func TestAttest_RefusesBadRequests(t *testing.T) {
	f := &fakeSwitch{serial: testSerial, attestError: status.Error(codes.FailedPrecondition, "not enrolled")}
	c := serve(t, f)

	_, err := c.Attest(context.Background(), nil, nil, crypto.SHA384, order)
	require.ErrorContains(t, err, "empty nonce")
	_, err = c.Attest(context.Background(), nil, newNonce(t), crypto.SHA384, nil)
	require.ErrorContains(t, err, "no PCRs")
	_, err = c.Attest(context.Background(), nil, newNonce(t), crypto.SHA1, order)
	require.Error(t, err)

	_, err = c.Attest(context.Background(), nil, newNonce(t), crypto.SHA384, order)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "gRPC status is preserved: %v", err)
}

func TestDial_RequiresTLSOrInsecure(t *testing.T) {
	_, err := Dial(context.Background(), Config{Addr: "switch.lab"})
	require.ErrorContains(t, err, "TLS is required")
	_, err = Dial(context.Background(), Config{})
	require.Error(t, err)
}

func TestWithDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"switch.lab":          "switch.lab:9339",
		"switch.lab:1234":     "switch.lab:1234",
		"fc00:4:f01:4::3":     "[fc00:4:f01:4::3]:9339",
		"[fc00:4:f01:4::3]:9": "[fc00:4:f01:4::3]:9",
		"10.0.0.1":            "10.0.0.1:9339",
	} {
		got, err := withDefaultPort(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
}

func TestTLSConfigForSwitch(t *testing.T) {
	v := newLabVendor(t, testSerial)
	owner := newOwner(t)

	tc, warn := TLSConfigForSwitch(v.ca.Pool(), owner.Pool(), nil, "switch.lab", false)
	require.NotNil(t, tc.VerifyConnection)
	require.Len(t, warn, 1, "only the missing-client-cert warning")

	_, warn = TLSConfigForSwitch(nil, nil, nil, "", true)
	require.GreaterOrEqual(t, len(warn), 2)
	require.Contains(t, warn[len(warn)-1], "NOT verified")
}
