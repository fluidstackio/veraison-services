// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// serveTLS runs the fake behind a real TLS listener presenting serverCert.
func serveTLS(t *testing.T, f *fakeSwitch, serverCert tls.Certificate) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12,
	})))
	pb.RegisterTpmEnrollzServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func TestTLSConfigForSwitch_TrustsVendorThenOwner(t *testing.T) {
	v := newLabVendor(t, testSerial)
	owner := newOwner(t)
	devKeyPEM, err := certutil.KeyPEM(v.devKey)
	require.NoError(t, err)

	idevidTLS, err := tls.X509KeyPair([]byte(v.idevid.PEM()), []byte(devKeyPEM))
	require.NoError(t, err)
	oidevid, err := owner.IssueOIDevID(v.idevid.cert, time.Hour)
	require.NoError(t, err)
	oidevidTLS, err := tls.X509KeyPair([]byte(certutil.CertPEM(oidevid)), []byte(devKeyPEM))
	require.NoError(t, err)

	dial := func(addr string, tc *tls.Config) error {
		c, err := Dial(context.Background(), Config{Addr: addr, TLS: tc, Timeout: 3 * time.Second})
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.GetControlCardVendorID(context.Background(), nil)
		return err
	}

	f := &fakeSwitch{serial: testSerial}
	tc, _ := TLSConfigForSwitch(v.ca.Pool(), owner.Pool(), nil, "switch.lab", false)

	require.NoError(t, dial(serveTLS(t, f, idevidTLS), tc), "pre-enrollment: vendor IDevID accepted")
	require.NoError(t, dial(serveTLS(t, f, oidevidTLS), tc), "post-enrollment: owner oIDevID accepted")

	rogue := newLabVendor(t, testSerial)
	rogueKeyPEM, _ := certutil.KeyPEM(rogue.devKey)
	rogueTLS, err := tls.X509KeyPair([]byte(rogue.idevid.PEM()), []byte(rogueKeyPEM))
	require.NoError(t, err)
	require.Error(t, dial(serveTLS(t, f, rogueTLS), tc), "unknown CA rejected")

	wrongName, _ := TLSConfigForSwitch(v.ca.Pool(), owner.Pool(), nil, "other.lab", false)
	require.Error(t, dial(serveTLS(t, f, idevidTLS), wrongName), "hostname mismatch rejected")

	lab, _ := TLSConfigForSwitch(nil, nil, nil, "", true)
	require.NoError(t, dial(serveTLS(t, f, rogueTLS), lab), "skipVerify accepts anything (lab)")
}
