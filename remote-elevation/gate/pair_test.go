package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Fixed-input SAS vector: the Android test asserts the same value, pinning
// the cross-language transcript format.
func TestSASVectorFixed(t *testing.T) {
	sas := sasFor("QUFBQUFB", "QkJCQkJC", "Q0NDQ0ND", "ERERERE=", "R0dHR0c=", "test-phone", []byte("shared-secret"))
	if sas != "414909" {
		t.Fatalf("sas vector drifted: got %s want 414909", sas)
	}
	if len(sas) != 6 {
		t.Fatalf("sas %q is not 6 digits", sas)
	}
	for _, c := range sas {
		if c < '0' || c > '9' {
			t.Fatalf("sas %q is not numeric", sas)
		}
	}
}

type phonePair struct {
	approvalPriv *ecdsa.PrivateKey
	approvalDER  []byte
	ephPriv      *ecdh.PrivateKey
	noncePhone   []byte
	shared       []byte
}

func newPhone(t *testing.T) *phonePair {
	t.Helper()
	approval, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, der, err := publicKeyPEMOf(&approval.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return &phonePair{approvalPriv: approval, approvalDER: der, ephPriv: eph, noncePhone: nonce}
}

func (p *phonePair) startBody() string {
	body, _ := json.Marshal(map[string]string{
		"approvalSpki": base64.StdEncoding.EncodeToString(p.approvalDER),
		"ephemeralPub": base64.StdEncoding.EncodeToString(p.ephPriv.PublicKey().Bytes()),
		"noncePhone":   base64.StdEncoding.EncodeToString(p.noncePhone),
		"label":        "test-phone",
	})
	return string(body)
}

func (p *phonePair) sas(start map[string]any) string {
	gateEphBytes, _ := base64.StdEncoding.DecodeString(start["ephemeralPub"].(string))
	gateEph, err := ecdh.P256().NewPublicKey(gateEphBytes)
	if err != nil {
		panic(err)
	}
	shared, err := p.ephPriv.ECDH(gateEph)
	if err != nil {
		panic(err)
	}
	p.shared = shared
	return sasFor(
		base64.StdEncoding.EncodeToString(p.approvalDER),
		base64.StdEncoding.EncodeToString(p.ephPriv.PublicKey().Bytes()),
		start["ephemeralPub"].(string),
		base64.StdEncoding.EncodeToString(p.noncePhone),
		start["nonceGate"].(string),
		"test-phone",
		shared,
	)
}

func (p *phonePair) finishSignature(start map[string]any) string {
	pending := &pairPending{
		ApprovalSPKI:     base64.StdEncoding.EncodeToString(p.approvalDER),
		PhoneEphemeral:   base64.StdEncoding.EncodeToString(p.ephPriv.PublicKey().Bytes()),
		GateEphemeralPub: start["ephemeralPub"].(string),
		NoncePhone:       base64.StdEncoding.EncodeToString(p.noncePhone),
		NonceGate:        start["nonceGate"].(string),
		SAS:              p.sas(start),
		ExpiresAt:        int64(start["expiresAt"].(float64)),
	}
	digest := sha256.Sum256([]byte(canonicalPairFinish(pending)))
	sig, err := ecdsa.SignASN1(rand.Reader, p.approvalPriv, digest[:])
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func TestPairHandshakeEnrolls(t *testing.T) {
	g, _ := newTestGate(t)
	srv := httptest.NewServer(g.routes())
	defer srv.Close()
	phone := newPhone(t)

	code, started := post(t, srv.URL+"/pair/start", phone.startBody())
	if code != http.StatusCreated {
		t.Fatalf("start status %d: %v", code, started)
	}
	if started["gateSpki"] == nil || started["nonceGate"] == nil {
		t.Fatalf("start response missing fields: %v", started)
	}
	code, pending := func() (int, map[string]any) {
		resp, err := http.Get(srv.URL + "/pair/pending")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var decoded map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, decoded
	}()
	if code != http.StatusOK || pending["sas"] != phone.sas(started) {
		t.Fatalf("pending sas mismatch: code=%d pending=%v phone=%s", code, pending, phone.sas(started))
	}

	// A second start while one is pending is refused.
	code, _ = post(t, srv.URL+"/pair/start", phone.startBody())
	if code != http.StatusConflict {
		t.Fatalf("second start status %d, want 409", code)
	}

	sigBody, _ := json.Marshal(map[string]string{"signature": phone.finishSignature(started)})
	code, finished := post(t, srv.URL+"/pair/finish", string(sigBody))
	if code != http.StatusOK {
		t.Fatalf("finish status %d: %v", code, finished)
	}
	wantID := keyIDOf(phone.approvalDER)
	if finished["keyID"] != wantID {
		t.Fatalf("keyID %v want %s", finished["keyID"], wantID)
	}
	g.mu.Lock()
	_, enrolledNow := g.state.Keys[wantID]
	g.mu.Unlock()
	if !enrolledNow {
		t.Fatal("key was not enrolled in gate state")
	}
}

func TestPairFinishRejectsBadSignatureAndExpires(t *testing.T) {
	now := time.Now()
	g, _ := newTestGate(t)
	g.now = func() time.Time { return now }
	srv := httptest.NewServer(g.routes())
	defer srv.Close()
	phone := newPhone(t)
	other := newPhone(t)

	_, started := post(t, srv.URL+"/pair/start", phone.startBody())
	badSig := sign(t, other.approvalPriv, canonicalPairFinish((&pairPending{
		ApprovalSPKI:     base64.StdEncoding.EncodeToString(phone.approvalDER),
		PhoneEphemeral:   base64.StdEncoding.EncodeToString(phone.ephPriv.PublicKey().Bytes()),
		GateEphemeralPub: started["ephemeralPub"].(string),
		NoncePhone:       base64.StdEncoding.EncodeToString(phone.noncePhone),
		NonceGate:        started["nonceGate"].(string),
		SAS:              phone.sas(started),
		ExpiresAt:        int64(started["expiresAt"].(float64)),
	})))
	body, _ := json.Marshal(map[string]string{"signature": badSig})
	code, _ := post(t, srv.URL+"/pair/finish", string(body))
	if code != http.StatusForbidden {
		t.Fatalf("bad signature status %d, want 403", code)
	}

	// After the TTL the pending pairing is gone, even for a correct signature.
	now = now.Add(pairTTL + time.Second)
	goodSig := phone.finishSignature(started)
	body, _ = json.Marshal(map[string]string{"signature": goodSig})
	code, _ = post(t, srv.URL+"/pair/finish", string(body))
	if code != http.StatusNotFound {
		t.Fatalf("expired finish status %d, want 404", code)
	}
	if !strings.Contains("", "") {
		t.Fatal("unreachable")
	}
}
