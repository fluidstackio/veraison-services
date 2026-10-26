// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// DefaultPort is where attestz is served, shared with gNOI/gNSI/gNMI.
const DefaultPort = "9339"

const (
	defaultTimeout  = 30 * time.Second
	defaultValidity = 90 * 24 * time.Hour
)

// Config describes how to reach one switch.
type Config struct {
	Addr        string            // host or host:port; port defaults to 9339
	TLS         *tls.Config       // required unless Insecure
	Insecure    bool              // plaintext, lab only
	DialOptions []grpc.DialOption // appended after the credentials option (tests: bufconn)
	Timeout     time.Duration     // per-RPC deadline when the ctx has none; default 30s
}

// Client is a connection to one switch's enrollz and attestz services.
type Client struct {
	conn    *grpc.ClientConn
	enroll  pb.TpmEnrollzServiceClient
	attest  pb.TpmAttestzServiceClient
	timeout time.Duration
}

// Dial opens the gRPC connection. With Insecure set it uses plaintext and logs
// a warning; otherwise cfg.TLS is required.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	addr, err := withDefaultPort(cfg.Addr)
	if err != nil {
		return nil, err
	}
	var opts []grpc.DialOption
	switch {
	case cfg.Insecure:
		log.Printf("WARNING: attestz: dialing %s in PLAINTEXT (lab only)", addr)
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	case cfg.TLS != nil:
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(cfg.TLS)))
	default:
		return nil, fmt.Errorf("attestz: Config.TLS is required unless Insecure is set")
	}
	opts = append(opts, cfg.DialOptions...)

	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("attestz: dialing %s: %w", addr, err)
	}
	t := cfg.Timeout
	if t <= 0 {
		t = defaultTimeout
	}
	return &Client{
		conn:    conn,
		enroll:  pb.NewTpmEnrollzServiceClient(conn),
		attest:  pb.NewTpmAttestzServiceClient(conn),
		timeout: t,
	}, nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

func withDefaultPort(addr string) (string, error) {
	if addr == "" {
		return "", fmt.Errorf("attestz: empty address")
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr, nil
	}
	// Bare IPv6 literal or bare host.
	if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
		return net.JoinHostPort(addr, DefaultPort), nil
	}
	return net.JoinHostPort(addr, DefaultPort), nil
}

func (c *Client) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.timeout)
}

// ActiveCard selects the active control card.
func ActiveCard() *pb.ControlCardSelection {
	return &pb.ControlCardSelection{
		ControlCardId: &pb.ControlCardSelection_Role{Role: pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE},
	}
}

// GetIakCert fetches the vendor-issued IAK and IDevID certs.
func (c *Client) GetIakCert(ctx context.Context, sel *pb.ControlCardSelection) (*pb.GetIakCertResponse, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	if sel == nil {
		sel = ActiveCard()
	}
	resp, err := c.enroll.GetIakCert(ctx, &pb.GetIakCertRequest{ControlCardSelection: sel})
	if err != nil {
		return nil, fmt.Errorf("GetIakCert: %w", err)
	}
	return resp, nil
}

// GetControlCardVendorID fetches the control card's vendor identity.
func (c *Client) GetControlCardVendorID(ctx context.Context, sel *pb.ControlCardSelection) (*pb.ControlCardVendorId, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	if sel == nil {
		sel = ActiveCard()
	}
	resp, err := c.enroll.GetControlCardVendorID(ctx, &pb.GetControlCardVendorIDRequest{ControlCardSelection: sel})
	if err != nil {
		return nil, fmt.Errorf("GetControlCardVendorID: %w", err)
	}
	return resp.GetControlCardId(), nil
}

// RotateOIakCert installs owner certs on the device.
func (c *Client) RotateOIakCert(ctx context.Context, req *pb.RotateOIakCertRequest) error {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	if _, err := c.enroll.RotateOIakCert(ctx, req); err != nil {
		return fmt.Errorf("RotateOIakCert: %w", err)
	}
	return nil
}

// Attest requests a quote over pcrs in the given bank, bound to nonce.
func (c *Client) Attest(ctx context.Context, sel *pb.ControlCardSelection, nonce []byte, alg crypto.Hash, pcrs []int) (*pb.AttestResponse, error) {
	if len(nonce) == 0 {
		return nil, fmt.Errorf("Attest: refusing to request a quote with an empty nonce")
	}
	if len(pcrs) == 0 {
		return nil, fmt.Errorf("Attest: no PCRs requested")
	}
	algo, err := AlgoFor(alg)
	if err != nil {
		return nil, fmt.Errorf("Attest: %w", err)
	}
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	if sel == nil {
		sel = ActiveCard()
	}
	idx := make([]int32, len(pcrs))
	for i, p := range pcrs {
		idx[i] = int32(p)
	}
	resp, err := c.attest.Attest(ctx, &pb.AttestRequest{
		ControlCardSelection: sel,
		Nonce:                nonce,
		HashAlgo:             algo,
		PcrIndices:           idx,
	})
	if err != nil {
		return nil, fmt.Errorf("Attest: %w", err)
	}
	return resp, nil
}

// EnrollOptions tunes Enroll.
type EnrollOptions struct {
	Selection      *pb.ControlCardSelection // nil = active card
	ExpectedSerial string                   // inventory serial; "" skips the inventory check
	Validity       time.Duration            // owner cert lifetime; default 90 days
	SSLProfileID   string
	Intermediates  []*x509.Certificate // vendor intermediates, if the device omits them
	Now            func() time.Time
}

// EnrollResult is what Enroll established. AKPub is the Veraison trust anchor.
type EnrollResult struct {
	Serial      string
	VendorID    *pb.ControlCardVendorId
	IAKCert     *x509.Certificate
	IDevIDCert  *x509.Certificate
	OIAKCert    *x509.Certificate
	OIDevIDCert *x509.Certificate
	AKPub       *ecdsa.PublicKey
}

// Enroll runs the vendor-certificate enrollment flow: fetch the IAK and IDevID,
// chain both to the vendor roots, require the two certs and the device's
// reported serial to agree (and match inventory if given), re-issue both under
// the owner CA over the same keys, and install them with RotateOIakCert.
// Every check fails closed.
func (c *Client) Enroll(ctx context.Context, ca *OwnerCA, vendorRoots *x509.CertPool, opts EnrollOptions) (*EnrollResult, error) {
	if ca == nil {
		return nil, fmt.Errorf("enroll: owner CA is required")
	}
	if vendorRoots == nil {
		return nil, fmt.Errorf("enroll: vendor trust roots are required")
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	validity := opts.Validity
	if validity <= 0 {
		validity = defaultValidity
	}
	sel := opts.Selection
	if sel == nil {
		sel = ActiveCard()
	}

	resp, err := c.GetIakCert(ctx, sel)
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if resp.GetIakCert() == "" {
		return nil, fmt.Errorf("enroll: device returned no IAK certificate")
	}
	if resp.GetIdevidCert() == "" {
		return nil, fmt.Errorf("enroll: device returned no IDevID certificate (required on the active card)")
	}

	iak, err := certutil.ParseCertPEM(resp.GetIakCert())
	if err != nil {
		return nil, fmt.Errorf("enroll: IAK cert: %w", err)
	}
	idevid, err := certutil.ParseCertPEM(resp.GetIdevidCert())
	if err != nil {
		return nil, fmt.Errorf("enroll: IDevID cert: %w", err)
	}

	at := now()
	if err := certutil.VerifyChain(iak, vendorRoots, opts.Intermediates, at); err != nil {
		return nil, fmt.Errorf("enroll: IAK does not chain to the vendor roots: %w", err)
	}
	if err := certutil.VerifyChain(idevid, vendorRoots, opts.Intermediates, at); err != nil {
		return nil, fmt.Errorf("enroll: IDevID does not chain to the vendor roots: %w", err)
	}

	iakSerial, err := certutil.SerialOf(iak)
	if err != nil {
		return nil, fmt.Errorf("enroll: IAK: %w", err)
	}
	idevidSerial, err := certutil.SerialOf(idevid)
	if err != nil {
		return nil, fmt.Errorf("enroll: IDevID: %w", err)
	}
	if iakSerial != idevidSerial {
		return nil, fmt.Errorf("enroll: IAK serial %q and IDevID serial %q disagree", iakSerial, idevidSerial)
	}
	vid := resp.GetControlCardId()
	if reported := vid.GetControlCardSerial(); reported != "" && reported != iakSerial {
		return nil, fmt.Errorf("enroll: device reports control-card serial %q but its IAK is bound to %q", reported, iakSerial)
	}
	if opts.ExpectedSerial != "" && opts.ExpectedSerial != iakSerial {
		return nil, fmt.Errorf("enroll: inventory expects serial %q, device IAK is bound to %q", opts.ExpectedSerial, iakSerial)
	}

	akPub, err := certutil.ECDSAPublicKey(iak)
	if err != nil {
		return nil, fmt.Errorf("enroll: IAK: %w", err)
	}

	oiak, err := ca.IssueOIAK(iak, validity)
	if err != nil {
		return nil, fmt.Errorf("enroll: issuing oIAK: %w", err)
	}
	oidevid, err := ca.IssueOIDevID(idevid, validity)
	if err != nil {
		return nil, fmt.Errorf("enroll: issuing oIDevID: %w", err)
	}

	req := &pb.RotateOIakCertRequest{
		SslProfileId: opts.SSLProfileID,
		Updates: []*pb.ControlCardCertUpdate{{
			ControlCardSelection: sel,
			OiakCert:             certutil.CertPEM(oiak),
			OidevidCert:          certutil.CertPEM(oidevid),
		}},
	}
	if err := c.RotateOIakCert(ctx, req); err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}

	return &EnrollResult{
		Serial:      iakSerial,
		VendorID:    vid,
		IAKCert:     iak,
		IDevIDCert:  idevid,
		OIAKCert:    oiak,
		OIDevIDCert: oidevid,
		AKPub:       akPub,
	}, nil
}

// TLSConfigForSwitch builds the client TLS config for dialing a switch. The
// device presents its vendor-issued IDevID before enrollment and our oIDevID
// after, so the peer chain is accepted if it verifies against either the vendor
// roots or the owner roots (hostname checked against serverName when given).
// skipVerify is for the lab only; the returned warnings must be logged.
func TLSConfigForSwitch(vendorRoots, ownerRoots *x509.CertPool, clientCert *tls.Certificate, serverName string, skipVerify bool) (*tls.Config, []string) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	var warnings []string

	if clientCert != nil {
		tc.Certificates = []tls.Certificate{*clientCert}
	} else {
		warnings = append(warnings, "no client certificate; the switch may refuse a one-way TLS enrollment")
	}

	if skipVerify {
		tc.InsecureSkipVerify = true
		warnings = append(warnings, "InsecureSkipVerify is set: the switch's identity is NOT verified (lab only)")
		return tc, warnings
	}

	var pools []*x509.CertPool
	for _, p := range []*x509.CertPool{vendorRoots, ownerRoots} {
		if p != nil {
			pools = append(pools, p)
		}
	}
	if len(pools) == 0 {
		warnings = append(warnings, "no vendor or owner roots given; the switch's certificate will fail to verify")
	}
	// Go verifies against a single RootCAs pool; the union is done by hand so a
	// switch is trusted under whichever CA currently signs its IDevID.
	tc.InsecureSkipVerify = true // replaced by VerifyConnection below
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("switch presented no certificate")
		}
		leaf := cs.PeerCertificates[0]
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		var lastErr error
		for _, roots := range pools {
			opts := x509.VerifyOptions{
				Roots:         roots,
				Intermediates: inter,
				DNSName:       serverName,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny},
			}
			if _, err := leaf.Verify(opts); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no trust roots configured")
		}
		return fmt.Errorf("switch certificate %q not trusted under vendor or owner roots: %w", leaf.Subject.CommonName, lastErr)
	}
	return tc, warnings
}
