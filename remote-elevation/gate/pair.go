package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Pairing handshake (TOFU, Policy A): the phone starts a pairing, both sides
// derive a short authentication string (SAS) from the transcript, the SAS
// reaches the user through the OpenCode chat (plugin relay), and enrollment
// completes only when the phone signs a finish payload binding that SAS.
// Initiation is unauthenticated by design; the biometric-signed finish is
// the authorization. The elevated CLI enroll/revoke-key remain break-glass.

const (
	pairContext       = "opencode-elevation-pair/v1"
	pairSASContext    = "opencode-elevation-pair/v1/sas"
	pairFinishContext = "opencode-elevation-pair/finish/v1"
	pairTTL           = 5 * time.Minute
)

type identityRecord struct {
	PrivateKeyPEM string `json:"privateKeyPem"`
}

type pairPending struct {
	ApprovalSPKI      string `json:"approvalSpki"`
	ApprovalPubPEM    string `json:"approvalPubPem"`
	PhoneEphemeral    string `json:"phoneEphemeral"`
	GateEphemeralPub  string `json:"gateEphemeralPub"`
	GateEphemeralPriv string `json:"gateEphemeralPriv"`
	NoncePhone        string `json:"noncePhone"`
	NonceGate         string `json:"nonceGate"`
	Label             string `json:"label"`
	SAS               string `json:"sas"`
	ExpiresAt         int64  `json:"expiresAt"`
	Attempts          int    `json:"attempts"`
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func pairTranscript(approvalSpkiB64, phoneEphB64, gateEphB64, noncePhoneB64, nonceGateB64, label string, shared []byte) string {
	return strings.Join([]string{
		pairContext, approvalSpkiB64, phoneEphB64, gateEphB64,
		noncePhoneB64, nonceGateB64, label, sha256HexBytes(shared),
	}, "\n")
}

func sasFor(approvalSpkiB64, phoneEphB64, gateEphB64, noncePhoneB64, nonceGateB64, label string, shared []byte) string {
	transcript := pairTranscript(approvalSpkiB64, phoneEphB64, gateEphB64, noncePhoneB64, nonceGateB64, label, shared)
	digest := sha256.Sum256([]byte(pairSASContext + "\n" + transcript))
	n := binary.BigEndian.Uint32(digest[:4]) % 1000000
	return fmt.Sprintf("%06d", n)
}

func canonicalPairFinish(p *pairPending) string {
	approvalDER, _ := base64.StdEncoding.DecodeString(p.ApprovalSPKI)
	phoneEph, _ := base64.StdEncoding.DecodeString(p.PhoneEphemeral)
	gateEph, _ := base64.StdEncoding.DecodeString(p.GateEphemeralPub)
	return strings.Join([]string{
		pairFinishContext,
		sha256HexBytes(approvalDER),
		sha256HexBytes(phoneEph),
		sha256HexBytes(gateEph),
		p.NoncePhone, p.NonceGate, p.SAS, fmt.Sprint(p.ExpiresAt),
	}, "\n")
}

func publicKeyPEMOf(pub *ecdsa.PublicKey) (string, []byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", nil, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), der, nil
}

func parsePrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("expected a PEM PRIVATE KEY block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, errors.New("expected an EC P-256 private key")
	}
	return ecKey, nil
}

// ensureIdentityLocked returns the gate identity key, generating and saving
// one on first use. Caller holds g.mu.
func (g *gate) ensureIdentityLocked() (*ecdsa.PrivateKey, []byte, error) {
	if g.state.Identity != nil {
		priv, err := parsePrivateKeyPEM([]byte(g.state.Identity.PrivateKeyPEM))
		if err != nil {
			return nil, nil, err
		}
		_, der, err := publicKeyPEMOf(&priv.PublicKey)
		return priv, der, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der8}))
	g.state.Identity = &identityRecord{PrivateKeyPEM: pemText}
	if err := g.saveLocked(); err != nil {
		return nil, nil, err
	}
	g.audit("identity-created")
	_, spki, err := publicKeyPEMOf(&priv.PublicKey)
	return priv, spki, err
}

func (g *gate) expirePairLocked(now time.Time) {
	if g.state.PendingPair != nil && now.Unix() > g.state.PendingPair.ExpiresAt {
		g.audit("pair-expired", "label="+g.state.PendingPair.Label)
		g.state.PendingPair = nil
	}
}

type pairStartBody struct {
	ApprovalSPKI string `json:"approvalSpki"`
	EphemeralPub string `json:"ephemeralPub"`
	NoncePhone   string `json:"noncePhone"`
	Label        string `json:"label"`
}

func (g *gate) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body pairStartBody
	if !decodeBody(w, r, &body) {
		return
	}
	approvalDER, err := base64.StdEncoding.DecodeString(body.ApprovalSPKI)
	if err != nil || len(approvalDER) == 0 {
		writeError(w, http.StatusBadRequest, "invalid approvalSpki")
		return
	}
	pubAny, err := x509.ParsePKIXPublicKey(approvalDER)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid approval public key")
		return
	}
	approvalPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || approvalPub.Curve != elliptic.P256() {
		writeError(w, http.StatusBadRequest, "approval key must be EC P-256")
		return
	}
	phoneEphBytes, err := base64.StdEncoding.DecodeString(body.EphemeralPub)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid ephemeralPub")
		return
	}
	phoneEph, err := ecdh.P256().NewPublicKey(phoneEphBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid ephemeral public key")
		return
	}
	noncePhone, err := base64.StdEncoding.DecodeString(body.NoncePhone)
	if err != nil || len(noncePhone) != 32 {
		writeError(w, http.StatusBadRequest, "noncePhone must decode to 32 bytes")
		return
	}
	label := body.Label
	if runes := []rune(label); len(runes) > 64 {
		label = string(runes[:64])
	}
	approvalPEM, _, err := publicKeyPEMOf(approvalPub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot encode approval key")
		return
	}
	approvalB64 := base64.StdEncoding.EncodeToString(approvalDER)
	phoneEphB64 := base64.StdEncoding.EncodeToString(phoneEphBytes)

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, _, err := g.ensureIdentityLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "identity unavailable")
		return
	}
	g.expirePairLocked(g.now())
	if g.state.PendingPair != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "pairing already in progress", "expiresAt": g.state.PendingPair.ExpiresAt,
		})
		return
	}
	gateEph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ephemeral generation failed")
		return
	}
	shared, err := gateEph.ECDH(phoneEph)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ecdh failed")
		return
	}
	nonceGate := make([]byte, 32)
	if _, err := rand.Read(nonceGate); err != nil {
		writeError(w, http.StatusInternalServerError, "nonce generation failed")
		return
	}
	nonceGateB64 := base64.StdEncoding.EncodeToString(nonceGate)
	sas := sasFor(approvalB64, phoneEphB64, base64.StdEncoding.EncodeToString(gateEph.PublicKey().Bytes()), body.NoncePhone, nonceGateB64, label, shared)
	expiresAt := g.now().Add(pairTTL).Unix()
	g.state.PendingPair = &pairPending{
		ApprovalSPKI:      approvalB64,
		ApprovalPubPEM:    approvalPEM,
		PhoneEphemeral:    phoneEphB64,
		GateEphemeralPub:  base64.StdEncoding.EncodeToString(gateEph.PublicKey().Bytes()),
		GateEphemeralPriv: base64.StdEncoding.EncodeToString(gateEph.Bytes()),
		NoncePhone:        body.NoncePhone,
		NonceGate:         nonceGateB64,
		Label:             label,
		SAS:               sas,
		ExpiresAt:         expiresAt,
	}
	_ = g.saveLocked()
	g.audit("pair-started", "key="+keyIDOf(approvalDER), "label="+label)
	_, gateSPKI, _ := g.ensureIdentityLocked()
	writeJSON(w, http.StatusCreated, map[string]any{
		"nonceGate":    nonceGateB64,
		"ephemeralPub": base64.StdEncoding.EncodeToString(gateEph.PublicKey().Bytes()),
		"gateSpki":     base64.StdEncoding.EncodeToString(gateSPKI),
		"expiresAt":    expiresAt,
	})
}

type pairFinishBody struct {
	Signature string `json:"signature"`
}

func (g *gate) handlePairFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body pairFinishBody
	if !decodeBody(w, r, &body) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expirePairLocked(g.now())
	pending := g.state.PendingPair
	if pending == nil {
		writeError(w, http.StatusNotFound, "no pairing in progress")
		return
	}
	if err := verifySignature(pending.ApprovalPubPEM, canonicalPairFinish(pending), body.Signature); err != nil {
		pending.Attempts++
		g.audit("pair-rejected", "label="+pending.Label, "reason="+err.Error())
		if pending.Attempts >= 3 {
			g.state.PendingPair = nil
			_ = g.saveLocked()
			writeError(w, http.StatusForbidden, "pairing cancelled after failed attempts")
			return
		}
		_ = g.saveLocked()
		writeError(w, http.StatusForbidden, "signature verification failed")
		return
	}
	approvalDER, _ := base64.StdEncoding.DecodeString(pending.ApprovalSPKI)
	keyID := keyIDOf(approvalDER)
	_, already := g.state.Keys[keyID]
	g.state.Keys[keyID] = keyRecord{PublicKeyPEM: pending.ApprovalPubPEM}
	label := pending.Label
	g.state.PendingPair = nil
	_ = g.saveLocked()
	g.audit("pair-finished", "key="+keyID, "label="+label)
	writeJSON(w, http.StatusOK, map[string]any{"keyID": keyID, "alreadyEnrolled": already})
}

func (g *gate) handlePairPending(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expirePairLocked(g.now())
	pending := g.state.PendingPair
	if pending == nil {
		writeError(w, http.StatusNotFound, "no pairing in progress")
		return
	}
	approvalDER, _ := base64.StdEncoding.DecodeString(pending.ApprovalSPKI)
	writeJSON(w, http.StatusOK, map[string]any{
		"sas": pending.SAS, "expiresAt": pending.ExpiresAt,
		"label": pending.Label, "keyID": keyIDOf(approvalDER),
	})
}

func (g *gate) handlePairCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	cleared := g.state.PendingPair != nil
	g.state.PendingPair = nil
	_ = g.saveLocked()
	if cleared {
		g.audit("pair-cancelled")
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": cleared})
}

func (g *gate) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	keyID := r.URL.Query().Get("keyID")
	g.mu.Lock()
	defer g.mu.Unlock()
	_, gateSPKI, err := g.ensureIdentityLocked()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "identity unavailable")
		return
	}
	_, enrolled := g.state.Keys[keyID]
	writeJSON(w, http.StatusOK, map[string]any{
		"enrolled": enrolled, "keyID": keyID,
		"gateSpki": base64.StdEncoding.EncodeToString(gateSPKI),
	})
}

func revokeKey(dir, id string) error {
	g := &gate{dir: dir, now: time.Now}
	if err := g.load(); err != nil {
		return err
	}
	if _, ok := g.state.Keys[id]; !ok {
		return fmt.Errorf("unknown key %s", id)
	}
	delete(g.state.Keys, id)
	if err := g.saveLocked(); err != nil {
		return err
	}
	g.audit("key-revoked", "key="+id)
	fmt.Printf("revoked key %s\n", id)
	return nil
}
