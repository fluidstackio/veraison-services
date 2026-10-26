// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/veraison/services/scheme/tcg-tpm/bundle"
	"github.com/veraison/services/scheme/tcg-tpm/enrolllog"
	"github.com/veraison/services/scheme/tcg-tpm/wire"
)

// --- subcommands ---

func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cc := addClientFlags(fs)
	bootstrapCert := fs.String("bootstrap-cert", "", "bootstrap/IDevID client cert PEM (required)")
	bootstrapKey := fs.String("bootstrap-key", "", "bootstrap/IDevID client key PEM (required)")
	ekCert := fs.String("ek-cert", "", "device EK certificate, PEM or DER (required)")
	ekCtx := fs.String("ek-ctx", "0x81010001", "EK context file or persistent handle for credential activation")
	platform := fs.String("platform", "", "device platform / firmware class, e.g. opengear-cm8100/25.11.2 (optional)")
	outKey := fs.String("out-key", "client.key", "where to write the issued client private key")
	outCert := fs.String("out-cert", "client.crt", "where to write the issued client certificate")
	enrollLog := fs.String("enroll-log", "enroll-log.json", "where to write the signed enrollment transcript")
	logUploadURL := fs.String("log-upload-url", "", "where to upload the signed enrollment transcript (default: the collector); \"none\" to skip")
	attestorOut := fs.String("attestor-out", "", "where to write an attestor build the collector delivers (default: <this executable>.new)")
	installAttestor := fs.Bool("install-attestor", false, "replace this executable with the delivered build (atomic rename) instead of leaving it beside it")
	noFetch := fs.Bool("no-fetch-attestor", false, "ignore an attestor offer from the collector")
	_ = fs.Parse(args)

	if *bootstrapCert == "" || *bootstrapKey == "" || *ekCert == "" {
		return fmt.Errorf("--bootstrap-cert, --bootstrap-key and --ek-cert are required")
	}
	if err := cc.check(); err != nil {
		return err
	}
	httpc, err := dialer(*bootstrapCert, *bootstrapKey, cc.serverCA, cc.serverPin)
	if err != nil {
		return err
	}
	ag := newExecAgent(cc.quoteCfg(), *ekCtx, *ekCert)

	// One transcript spans the whole enrollment. It is sealed and signed with the
	// per-device key on success, or written unsigned for the audit trail on failure.
	lg := enrolllog.New(enrolllog.RoleClient, Version)
	lg.Identify("", *platform, "")

	keyPEM, certPEM, offer, err := enrollFlow(ag, httpc, cc.collector, *platform, lg)
	if err != nil {
		if werr := enrolllog.WriteUnsigned(*enrollLog, lg.Finalize(enrolllog.OutcomeFailed)); werr != nil {
			fmt.Fprintf(os.Stderr, "warning: writing enrollment log: %v\n", werr)
		}
		return err
	}
	if err := writeFiles(*outKey, keyPEM, *outCert, certPEM); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "enrolled; wrote %s and %s\n", *outCert, *outKey)

	// The AK is established and we hold a per-device credential: if the collector
	// ships a different attestor for this architecture, fetch it with that
	// credential now, so the box attests with the build the collector expects.
	if offer != nil && offer.Required && !*noFetch {
		devc, err := dialer(*outCert, *outKey, cc.serverCA, cc.serverPin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: not fetching attestor: %v\n", err)
		} else if path, err := fetchAttestor(devc, cc.collector, offer, *attestorOut, *installAttestor); err != nil {
			fmt.Fprintf(os.Stderr, "warning: attestor delivery failed: %v\n", err)
		} else if *installAttestor {
			fmt.Fprintf(os.Stderr, "attestor %s/%s installed at %s (was %s)\n", offer.Version, offer.Arch, path, Version)
		} else {
			fmt.Fprintf(os.Stderr, "attestor %s/%s written to %s; install it over this executable to use it\n", offer.Version, offer.Arch, path)
		}
	} else if offer != nil {
		fmt.Fprintf(os.Stderr, "attestor is current (%s/%s)\n", offer.Version, offer.Arch)
	}

	// Seal the transcript with the key the device just enrolled, carrying the issued
	// cert so the collector can verify it. Then persist and upload it.
	if err := sealAndShipEnrollLog(lg, keyPEM, certPEM, *enrollLog, uploadTarget(*logUploadURL, cc.collector), httpc); err != nil {
		fmt.Fprintf(os.Stderr, "warning: enrollment succeeded but logging failed: %v\n", err)
	}
	return nil
}

// uploadTarget resolves where the signed transcript is sent: an explicit URL, the
// literal "none" to skip, or (default) the collector's log endpoint.
func uploadTarget(flagVal, collector string) string {
	switch flagVal {
	case "none":
		return ""
	case "":
		return collector + wire.PathEnrollLog
	default:
		return flagVal
	}
}

// sealAndShipEnrollLog signs the finished transcript with the enrolled key, writes
// it to logPath, and (if uploadURL is non-empty) uploads it over httpc.
func sealAndShipEnrollLog(lg *enrolllog.Log, keyPEM, certPEM []byte, logPath, uploadURL string, httpc *http.Client) error {
	key, err := parseECPrivateKeyPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("parsing enrolled key to sign log: %w", err)
	}
	nodeID, _ := nodeIDFromCertPEM(certPEM) // best-effort identity for the record
	lg.Identify(nodeID, "", "")

	sealed, err := enrolllog.Seal(lg.Finalize(enrolllog.OutcomeEnrolled), key, certPEM, "device-client-key")
	if err != nil {
		return fmt.Errorf("sealing log: %w", err)
	}
	if err := enrolllog.WriteSealed(logPath, sealed); err != nil {
		return fmt.Errorf("writing log: %w", err)
	}
	fmt.Fprintf(os.Stderr, "enrollment log sealed (%s) -> %s\n", sealed.Hash[:16], logPath)

	if uploadURL == "" {
		return nil
	}
	sealedJSON, err := json.Marshal(sealed)
	if err != nil {
		return fmt.Errorf("marshalling sealed log: %w", err)
	}
	var resp wire.EnrollLogResponse
	if err := postJSON(httpc, uploadURL, wire.EnrollLogUpload{SealedJSON: sealedJSON}, &resp); err != nil {
		return fmt.Errorf("uploading log to %s: %w", uploadURL, err)
	}
	fmt.Fprintf(os.Stderr, "enrollment log uploaded to %s (stored=%v)\n", uploadURL, resp.Stored)
	return nil
}

func runAttest(args []string) error {
	fs := flag.NewFlagSet("attest", flag.ExitOnError)
	cc := addClientFlags(fs)
	clientCert := fs.String("client-cert", "", "per-device client cert PEM (required unless --config)")
	clientKey := fs.String("client-key", "", "per-device client key PEM (required unless --config)")
	conf := fs.String("config", "", "bundle fs-attestor.conf: takes collector, pin, node id, TPM and credential paths from it (what `schedule` runs)")
	every := fs.Duration("every", 0, "keep attesting at this interval (e.g. 60m) instead of once; the loop mode of the schedule")
	rounds := fs.Int("rounds", 0, "with --every: stop after this many rounds (0 = forever)")
	renewBefore := fs.Duration("renew-before", 24*time.Hour, "renew the credential when it expires within this long (--config mode)")
	_ = fs.Parse(args)

	if *conf != "" {
		ac, err := attestConfigFrom(*conf)
		if err != nil {
			return err
		}
		round := func() error {
			ear, err := attestOnce(ac, cc.serverCA, *renewBefore, func(q quoteConfig) tpmAgent { return newExecAgent(q, "", "") })
			if err != nil {
				return err
			}
			fmt.Printf("%s %s\n", time.Now().UTC().Format(time.RFC3339), earSummary(ear))
			return nil
		}
		if *every <= 0 {
			return round()
		}
		ctx, cancel := loopContext()
		defer cancel()
		fmt.Fprintf(os.Stderr, "attesting %s every %s (renew when < %s left)\n", ac.nodeID, *every, *renewBefore)
		attestLoop(ctx, *every, *rounds, round)
		return nil
	}
	if *clientCert == "" || *clientKey == "" {
		return fmt.Errorf("--client-cert and --client-key are required (or --config)")
	}
	if err := cc.check(); err != nil {
		return err
	}
	if cc.nodeID == "" {
		return fmt.Errorf("--node-id is required (it must match the quote and the channel cert)")
	}
	httpc, err := dialer(*clientCert, *clientKey, cc.serverCA, cc.serverPin)
	if err != nil {
		return err
	}
	ag := newExecAgent(cc.quoteCfg(), "", "")

	ear, err := attestFlow(ag, httpc, cc.collector)
	if err != nil {
		return err
	}
	fmt.Println(string(ear))
	return nil
}

func runRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	cc := addClientFlags(fs)
	clientCert := fs.String("client-cert", "", "current per-device client cert PEM (required)")
	clientKey := fs.String("client-key", "", "current per-device client key PEM (required)")
	outKey := fs.String("out-key", "", "where to write the new client key (default: overwrite --client-key)")
	outCert := fs.String("out-cert", "", "where to write the new client cert (default: overwrite --client-cert)")
	_ = fs.Parse(args)

	if *clientCert == "" || *clientKey == "" {
		return fmt.Errorf("--client-cert and --client-key are required")
	}
	if err := cc.check(); err != nil {
		return err
	}
	httpc, err := dialer(*clientCert, *clientKey, cc.serverCA, cc.serverPin)
	if err != nil {
		return err
	}

	keyPEM, certPEM, err := renewFlow(httpc, cc.collector)
	if err != nil {
		return err
	}
	kp, cp := *outKey, *outCert
	if kp == "" {
		kp = *clientKey
	}
	if cp == "" {
		cp = *clientCert
	}
	if err := writeFiles(kp, keyPEM, cp, certPEM); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "renewed; wrote %s and %s\n", cp, kp)
	return nil
}

// --- flows (pure; testable against a fake agent and a stand-in collector) ---

// enrollFlow runs the enrollment handshake and returns the device's new client key
// and the issued certificate. It records every step and its result into lg.
func enrollFlow(ag tpmAgent, httpc *http.Client, base, platform string, lg *enrolllog.Log) (keyPEM, certPEM []byte, offer *wire.AttestorOffer, err error) {
	ekPEM, err := ag.EKCertPEM()
	if err != nil {
		return nil, nil, nil, lg.Fail("read-ek-cert", err)
	}
	lg.OK("read-ek-cert", "EK certificate read from the TPM")

	akPubPEM, akName, err := ag.AK()
	if err != nil {
		return nil, nil, nil, lg.Fail("read-ak", err)
	}
	lg.OK("read-ak", "AK public key and name read from the TPM")

	var ekResp wire.EnrollEKResponse
	if err := postJSON(httpc, base+wire.PathEnrollEK, wire.EnrollEKRequest{
		EKCertPEM: ekPEM,
		AKPubPEM:  akPubPEM,
		AKNameB64: base64.StdEncoding.EncodeToString(akName),
		Platform:  platform,
	}, &ekResp); err != nil {
		return nil, nil, nil, lg.Fail("enroll/ek", fmt.Errorf("enroll/ek: %w", err))
	}
	lg.Identify("", "", ekResp.EnrollID)
	lg.OK("enroll/ek", "collector returned a credential-activation challenge")

	credBlob, err := base64.StdEncoding.DecodeString(ekResp.CredBlobB64)
	if err != nil {
		return nil, nil, nil, lg.Fail("decode-challenge", fmt.Errorf("decoding cred blob: %w", err))
	}
	secretBlob, err := base64.StdEncoding.DecodeString(ekResp.SecretBlobB64)
	if err != nil {
		return nil, nil, nil, lg.Fail("decode-challenge", fmt.Errorf("decoding secret blob: %w", err))
	}
	recovered, err := ag.ActivateCredential(credBlob, secretBlob)
	if err != nil {
		return nil, nil, nil, lg.Fail("activate-credential", fmt.Errorf("credential activation: %w", err))
	}
	lg.OK("activate-credential", "TPM recovered the challenge secret (AK is on this EK)")

	keyPEM, csrPEM, err := genKeyCSR()
	if err != nil {
		return nil, nil, nil, lg.Fail("generate-key-csr", err)
	}
	lg.OK("generate-key-csr", "generated the per-device key and CSR")

	var certResp wire.CertResponse
	if err := postJSON(httpc, base+wire.PathEnrollActivate, wire.EnrollActivateRequest{
		EnrollID:           ekResp.EnrollID,
		RecoveredSecretB64: base64.StdEncoding.EncodeToString(recovered),
		CSRPEM:             csrPEM,
		Attestor:           selfInfo(),
	}, &certResp); err != nil {
		return nil, nil, nil, lg.Fail("enroll/activate", fmt.Errorf("enroll/activate: %w", err))
	}
	lg.OK("enroll/activate", "collector issued the per-device client certificate")
	if certResp.Attestor != nil && certResp.Attestor.Required {
		lg.OK("attestor-offer", fmt.Sprintf("collector offers attestor %s/%s (%s)", certResp.Attestor.Version, certResp.Attestor.Arch, certResp.Attestor.SHA256[:12]))
	}
	return keyPEM, []byte(certResp.ClientCertPEM), certResp.Attestor, nil
}

// attestFlow runs one attestation round and returns the verifier's EAR.
func attestFlow(ag tpmAgent, httpc *http.Client, base string) ([]byte, error) {
	var ch wire.ChallengeResponse
	if err := getJSON(httpc, base+wire.PathAttestChallenge, &ch); err != nil {
		return nil, fmt.Errorf("attest/challenge: %w", err)
	}
	nonce, err := decodeNonce(ch.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decoding nonce: %w", err)
	}
	wireBytes, err := ag.Quote(nonce)
	if err != nil {
		return nil, fmt.Errorf("quote: %w", err)
	}

	var ev wire.EvidenceResponse
	url := base + wire.PathAttestEvidence + "?" + wire.QueryAttestID + "=" + ch.AttestID
	if err := postBytes(httpc, url, bundle.EvidenceMediaType, wireBytes, &ev); err != nil {
		return nil, fmt.Errorf("attest/evidence: %w", err)
	}
	return ev.EAR, nil
}

// renewFlow asks for a fresh credential over the existing channel; no TPM needed.
func renewFlow(httpc *http.Client, base string) (keyPEM, certPEM []byte, err error) {
	keyPEM, csrPEM, err := genKeyCSR()
	if err != nil {
		return nil, nil, err
	}
	var certResp wire.CertResponse
	if err := postJSON(httpc, base+wire.PathAttestRenew, wire.RenewRequest{CSRPEM: csrPEM, Attestor: selfInfo()}, &certResp); err != nil {
		return nil, nil, fmt.Errorf("attest/renew: %w", err)
	}
	return keyPEM, []byte(certResp.ClientCertPEM), nil
}

// --- HTTP helpers ---

func postJSON(httpc *http.Client, url string, reqBody, out any) error {
	body, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	return do(httpc, http.MethodPost, url, "application/json", body, out)
}

func postBytes(httpc *http.Client, url, contentType string, body []byte, out any) error {
	return do(httpc, http.MethodPost, url, contentType, body, out)
}

func getJSON(httpc *http.Client, url string, out any) error {
	return do(httpc, http.MethodGet, url, "", nil, out)
}

func do(httpc *http.Client, method, url, contentType string, body []byte, out any) error {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return serverError(resp.StatusCode, respBody)
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decoding %s response: %w", resp.Status, err)
		}
	}
	return nil
}

// serverError renders a non-2xx response, surfacing a security Detection where one
// is present so a rejection reads clearly in the device log.
func serverError(code int, body []byte) error {
	var er wire.ErrorResponse
	if json.Unmarshal(body, &er) == nil {
		if er.Detection != nil {
			return fmt.Errorf("HTTP %d: detection %s: %s", code, er.Detection.Kind, er.Detection.Detail)
		}
		if er.Error != "" {
			return fmt.Errorf("HTTP %d: %s", code, er.Error)
		}
	}
	return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(body)))
}

// --- credential generation ---

// genKeyCSR generates the device-held client key and a CSR for it. The collector
// sets the real SANs, so the CSR subject is cosmetic.
func genKeyCSR() (keyPEM []byte, csrPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generating client key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "fs-tpm-device"},
	}, key)
	if err != nil {
		return nil, "", fmt.Errorf("creating CSR: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("marshalling client key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	csrPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	return keyPEM, csrPEM, nil
}

// parseECPrivateKeyPEM parses the per-device key (PKCS#8 as genKeyCSR writes it, or
// SEC1) back into an ECDSA signer, to sign the enrollment transcript.
func parseECPrivateKeyPEM(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("no PEM private key found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key is %T, not ECDSA", k)
		}
		return ec, nil
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// nodeIDFromCertPEM extracts the device node-id from the issued client cert's
// urn:fluidstack:tpm:node-id SAN. Kept inline so the attestor needs no server-side
// package.
func nodeIDFromCertPEM(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", fmt.Errorf("no PEM certificate found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	const prefix = "urn:fluidstack:tpm:node-id:"
	for _, u := range cert.URIs {
		if s := u.String(); strings.HasPrefix(s, prefix) {
			return strings.TrimPrefix(s, prefix), nil
		}
	}
	return "", fmt.Errorf("certificate carries no node-id SAN")
}

// --- TLS dialer ---

// dialer builds an mTLS client presenting cert/key and trusting the collector by CA
// bundle or by a pinned server SPKI fingerprint.
func dialer(certPath, keyPath, serverCAPath, serverPin string) (*http.Client, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading client credential: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}

	if serverPin != "" {
		pin := strings.ToLower(strings.TrimSpace(serverPin))
		if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
			return nil, fmt.Errorf("--server-pin must be 64 hex chars")
		}
		tc.InsecureSkipVerify = true // replaced by the SPKI pin below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("collector presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if got := hex.EncodeToString(sum[:]); got != pin {
				return fmt.Errorf("collector SPKI %s does not match pin %s", got, pin)
			}
			return nil
		}
	}
	if serverCAPath != "" {
		pemBytes, err := os.ReadFile(serverCAPath)
		if err != nil {
			return nil, fmt.Errorf("reading --server-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("--server-ca contained no certificates")
		}
		tc.RootCAs = pool
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}, nil
}

// --- shared client flags ---

type clientFlags struct {
	collector  string
	serverCA   string
	serverPin  string
	nodeID     string
	pcrs       string
	akCtx      string
	tpm        string
	quoteCmd   string
	pcrreadCmd string
}

func addClientFlags(fs *flag.FlagSet) *clientFlags {
	c := &clientFlags{}
	fs.StringVar(&c.collector, "collector", "", "collector base URL, e.g. https://collector:9443 (required)")
	fs.StringVar(&c.serverCA, "server-ca", "", "PEM bundle to verify the collector")
	fs.StringVar(&c.serverPin, "server-pin", "", "hex sha-256 of the collector's server SPKI to pin")
	fs.StringVar(&c.nodeID, "node-id", "", "stable device identity (required for attest; must match the channel cert)")
	fs.StringVar(&c.pcrs, "pcrs", "sha256:0,1,4,15", "PCR selection to quote, as bank:csv")
	fs.StringVar(&c.akCtx, "ak-ctx", "0x81010002", "AK context: a persistent handle or a context file")
	fs.StringVar(&c.tpm, "tpm", "device:/dev/tpmrm0", "TPM device for tpm2-tools -T")
	fs.StringVar(&c.quoteCmd, "quote-cmd", "tpm2_quote", "tpm2_quote binary")
	fs.StringVar(&c.pcrreadCmd, "pcrread-cmd", "tpm2_pcrread", "tpm2_pcrread binary")
	return c
}

func (c *clientFlags) check() error {
	switch {
	case c.collector == "":
		return fmt.Errorf("--collector is required")
	case c.serverCA == "" && c.serverPin == "":
		return fmt.Errorf("one of --server-ca or --server-pin is required")
	}
	return nil
}

func (c *clientFlags) quoteCfg() quoteConfig {
	return quoteConfig{
		nodeID:     c.nodeID,
		pcrs:       c.pcrs,
		akCtx:      c.akCtx,
		tpm:        c.tpm,
		agentVer:   Version,
		quoteCmd:   c.quoteCmd,
		pcrreadCmd: c.pcrreadCmd,
	}
}

func writeFiles(keyPath string, keyPEM []byte, certPath string, certPEM []byte) error {
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("writing cert: %w", err)
	}
	return nil
}

// earSummary pulls ear.status out of a collector response for the loop's log
// line, falling back to a size so a terse EAR is still visible.
func earSummary(ear []byte) string {
	var r struct {
		Tier   string `json:"tier"`
		Result string `json:"result"`
	}
	if err := json.Unmarshal(ear, &r); err == nil {
		if r.Tier != "" {
			return "ear.status=" + r.Tier
		}
		// The verifier session wraps the EAR as a JWT; read its submods' status.
		if parts := strings.Split(r.Result, "."); len(parts) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				var e struct {
					Submods map[string]struct {
						Status string `json:"ear.status"`
					} `json:"submods"`
				}
				if json.Unmarshal(payload, &e) == nil {
					for scheme, sm := range e.Submods {
						return "ear.status=" + sm.Status + " (" + scheme + ")"
					}
				}
			}
		}
	}
	return fmt.Sprintf("attested (%d bytes)", len(ear))
}
