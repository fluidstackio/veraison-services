// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"context"
	"crypto"
	"encoding/binary"
	"fmt"
	"log"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/veraison/services/scheme/tcg-tpm/attestz/certutil"
	"github.com/veraison/services/scheme/tcg-tpm/attestz/pb"
)

// Identity is what the control card says about itself.
type Identity struct {
	Serial, Slot, ChassisManufacturer, ChassisPartNumber, ChassisSerial string
	Role                                                                pb.ControlCardRole // default ACTIVE
}

// VendorID renders the identity as the attestz ControlCardVendorId.
func (id Identity) VendorID() *pb.ControlCardVendorId {
	role := id.Role
	if role == pb.ControlCardRole_CONTROL_CARD_ROLE_UNSPECIFIED {
		role = pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE
	}
	return &pb.ControlCardVendorId{
		ControlCardRole:     role,
		ControlCardSerial:   id.Serial,
		ControlCardSlot:     id.Slot,
		ChassisManufacturer: id.ChassisManufacturer,
		ChassisPartNumber:   id.ChassisPartNumber,
		ChassisSerialNumber: id.ChassisSerial,
	}
}

func (id Identity) role() pb.ControlCardRole {
	if id.Role == pb.ControlCardRole_CONTROL_CARD_ROLE_UNSPECIFIED {
		return pb.ControlCardRole_CONTROL_CARD_ROLE_ACTIVE
	}
	return id.Role
}

// Server serves TpmEnrollzService and TpmAttestzService for one control card.
type Server struct {
	pb.UnimplementedTpmEnrollzServiceServer
	pb.UnimplementedTpmAttestzServiceServer

	id     Identity
	signer Signer
	store  Store
	log    *log.Logger

	mu sync.Mutex // serialises enrollment writes
}

// NewServer builds a server; logger may be nil.
func NewServer(id Identity, signer Signer, store Store, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.Default()
	}
	return &Server{id: id, signer: signer, store: store, log: logger}
}

// Register registers both services on g.
func (s *Server) Register(g *grpc.Server) {
	pb.RegisterTpmEnrollzServiceServer(g, s)
	pb.RegisterTpmAttestzServiceServer(g, s)
}

// Enrolled reports whether an owner-issued oIAK is present.
func (s *Server) Enrolled() bool {
	c, err := s.store.Load()
	return err == nil && c.OIAKCertPEM != ""
}

// selected reports whether sel targets this card.
func (s *Server) selected(sel *pb.ControlCardSelection) error {
	if sel == nil {
		return nil
	}
	switch v := sel.GetControlCardId().(type) {
	case nil:
		return nil
	case *pb.ControlCardSelection_Role:
		if v.Role == pb.ControlCardRole_CONTROL_CARD_ROLE_UNSPECIFIED || v.Role == s.id.role() {
			return nil
		}
		return status.Errorf(codes.NotFound, "no such control card: role %v (this card is %v)", v.Role, s.id.role())
	case *pb.ControlCardSelection_Serial:
		if v.Serial == s.id.Serial {
			return nil
		}
		return status.Errorf(codes.NotFound, "no such control card: serial %q", v.Serial)
	case *pb.ControlCardSelection_Slot:
		if v.Slot == s.id.Slot {
			return nil
		}
		return status.Errorf(codes.NotFound, "no such control card: slot %q", v.Slot)
	default:
		return status.Error(codes.InvalidArgument, "unrecognised control card selection")
	}
}

// --- TpmEnrollzService ------------------------------------------------------

// GetIakCert returns the vendor-issued IAK and IDevID certs.
func (s *Server) GetIakCert(_ context.Context, req *pb.GetIakCertRequest) (*pb.GetIakCertResponse, error) {
	if err := s.selected(req.GetControlCardSelection()); err != nil {
		return nil, err
	}
	c, err := s.store.Load()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "loading certificates: %v", err)
	}
	if c.IAKCertPEM == "" {
		return nil, status.Error(codes.FailedPrecondition, "no IAK certificate on this card")
	}
	s.log.Printf("attestz: GetIakCert serial=%s", s.id.Serial)
	return &pb.GetIakCertResponse{
		ControlCardId:               s.id.VendorID(),
		IakCert:                     c.IAKCertPEM,
		IdevidCert:                  c.IDevIDCertPEM,
		AtomicCertRotationSupported: true,
	}, nil
}

// RotateOIakCert installs owner-issued certs after checking each is over the
// key this card actually holds. A cert over a foreign key is refused: it would
// let an owner "enroll" a key that is not in this TPM.
func (s *Server) RotateOIakCert(_ context.Context, req *pb.RotateOIakCertRequest) (*pb.RotateOIakCertResponse, error) {
	updates := req.GetUpdates()
	if len(updates) == 0 {
		//nolint:staticcheck // deprecated fields accepted for older callers
		if req.GetOiakCert() == "" && req.GetOidevidCert() == "" {
			return nil, status.Error(codes.InvalidArgument, "no certificate updates")
		}
		//nolint:staticcheck
		updates = []*pb.ControlCardCertUpdate{{
			ControlCardSelection: req.GetControlCardSelection(),
			OiakCert:             req.GetOiakCert(),
			OidevidCert:          req.GetOidevidCert(),
		}}
	}
	c, err := s.store.Load()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "loading certificates: %v", err)
	}
	var idevid crypto.PublicKey
	if c.IDevIDCertPEM != "" {
		cert, err := certutil.ParseCertPEM(c.IDevIDCertPEM)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "stored IDevID cert: %v", err)
		}
		idevid = cert.PublicKey
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range updates {
		if err := s.selected(u.GetControlCardSelection()); err != nil {
			return nil, err
		}
		if u.GetOiakCert() == "" {
			return nil, status.Error(codes.InvalidArgument, "oiak_cert is required in every update")
		}
		oiak, err := certutil.ParseCertPEM(u.GetOiakCert())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "oiak_cert: %v", err)
		}
		if !certutil.SamePublicKey(oiak.PublicKey, s.signer.IAKPublic()) {
			return nil, status.Error(codes.InvalidArgument, "oiak_cert public key is not this card's IAK")
		}
		if u.GetOidevidCert() != "" {
			oidevid, err := certutil.ParseCertPEM(u.GetOidevidCert())
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "oidevid_cert: %v", err)
			}
			if idevid == nil || !certutil.SamePublicKey(oidevid.PublicKey, idevid) {
				return nil, status.Error(codes.InvalidArgument, "oidevid_cert public key is not this card's IDevID")
			}
		}
		if err := s.store.SaveOwner(u.GetOiakCert(), u.GetOidevidCert()); err != nil {
			return nil, status.Errorf(codes.Internal, "persisting owner certificates: %v", err)
		}
		s.log.Printf("attestz: RotateOIakCert serial=%s oiak=%q ssl_profile_id=%q oidevid=%v",
			s.id.Serial, oiak.Subject.CommonName, req.GetSslProfileId(), u.GetOidevidCert() != "")
	}
	return &pb.RotateOIakCertResponse{}, nil
}

// GetControlCardVendorID returns this card's identity.
func (s *Server) GetControlCardVendorID(_ context.Context, req *pb.GetControlCardVendorIDRequest) (*pb.GetControlCardVendorIDResponse, error) {
	if err := s.selected(req.GetControlCardSelection()); err != nil {
		return nil, err
	}
	return &pb.GetControlCardVendorIDResponse{ControlCardId: s.id.VendorID()}, nil
}

const vendorCertFlowOnly = "this implementation supports the vendor-certificate enrollment flow only (GetIakCert / RotateOIakCert)"

// RotateAIKCert is TPM 1.2 only; not supported.
func (s *Server) RotateAIKCert(pb.TpmEnrollzService_RotateAIKCertServer) error {
	return status.Error(codes.Unimplemented, vendorCertFlowOnly)
}

// GetIdevidCsr belongs to the HMAC-challenge flow; not supported.
func (s *Server) GetIdevidCsr(context.Context, *pb.GetIdevidCsrRequest) (*pb.GetIdevidCsrResponse, error) {
	return nil, status.Error(codes.Unimplemented, vendorCertFlowOnly)
}

// Challenge belongs to the HMAC-challenge flow; not supported.
func (s *Server) Challenge(context.Context, *pb.ChallengeRequest) (*pb.ChallengeResponse, error) {
	return nil, status.Error(codes.Unimplemented, vendorCertFlowOnly)
}

// --- TpmAttestzService ------------------------------------------------------

// Attest quotes the selected PCRs over the caller's nonce.
func (s *Server) Attest(ctx context.Context, req *pb.AttestRequest) (*pb.AttestResponse, error) {
	if err := s.selected(req.GetControlCardSelection()); err != nil {
		return nil, err
	}
	nonce := req.GetNonce()
	if len(nonce) == 0 || len(nonce) > 64 {
		return nil, status.Error(codes.InvalidArgument, "nonce must be 1-64 bytes")
	}
	alg, err := HashFor(req.GetHashAlgo())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	pcrs, err := checkPCRs(req.GetPcrIndices())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	c, err := s.store.Load()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "loading certificates: %v", err)
	}
	if c.OIAKCertPEM == "" {
		return nil, status.Error(codes.FailedPrecondition, "not enrolled: no oIAK certificate")
	}

	q, err := s.signer.Quote(ctx, nonce, alg, pcrs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "quoting: %v", err)
	}
	if len(q.Attest) > 0xFFFF {
		return nil, status.Error(codes.Internal, "TPMS_ATTEST exceeds TPM2B size")
	}
	quoted := make([]byte, 2+len(q.Attest))
	binary.BigEndian.PutUint16(quoted, uint16(len(q.Attest)))
	copy(quoted[2:], q.Attest)

	values := make(map[int32][]byte, len(q.PCRs))
	for i, v := range q.PCRs {
		values[int32(i)] = v
	}
	resp := &pb.AttestResponse{
		ControlCardId:   s.id.VendorID(),
		PcrValues:       values,
		Quoted:          quoted,
		QuoteSignature:  q.Signature,
		AttestationCert: &pb.AttestResponse_AttestationCert{Value: &pb.AttestResponse_AttestationCert_OiakCert{OiakCert: c.OIAKCertPEM}},
		Format:          pb.AttestResponse_ATTESTATION_FORMAT_TPM_RAW,
	}
	resp.OiakCert = c.OIAKCertPEM //nolint:staticcheck // deprecated field kept for older callers
	if s.id.role() == pb.ControlCardRole_CONTROL_CARD_ROLE_STANDBY {
		resp.OidevidCert = c.OIDevIDCertPEM
	}
	s.log.Printf("attestz: Attest serial=%s bank=%v pcrs=%v", s.id.Serial, alg, pcrs)
	return resp, nil
}

func checkPCRs(in []int32) ([]int, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("pcr_indices is required")
	}
	seen := map[int32]bool{}
	out := make([]int, 0, len(in))
	for _, i := range in {
		if i < 0 || i > 23 {
			return nil, fmt.Errorf("PCR index %d out of range 0-23", i)
		}
		if seen[i] {
			return nil, fmt.Errorf("PCR index %d repeated", i)
		}
		seen[i] = true
		out = append(out, int(i))
	}
	return out, nil
}
