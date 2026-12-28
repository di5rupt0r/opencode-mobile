package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func mustKey(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	return priv, keyIDOf(spki), pemText
}

func sign(t *testing.T, priv *ecdsa.PrivateKey, canonical string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(canonical))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func newTestGate(t *testing.T) (*gate, string) {
	t.Helper()
	dir := t.TempDir()
	g := &gate{dir: dir, now: time.Now}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	return g, dir
}

func post(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var decoded map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, decoded
}

func TestApproveExecutesSignedCommand(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("gate executes through PowerShell")
	}
	priv, keyID, pemText := mustKey(t)
	g, _ := newTestGate(t)
	g.state.Keys[keyID] = keyRecord{PublicKeyPEM: pemText}
	srv := httptest.NewServer(g.routes())
	defer srv.Close()

	_, created := post(t, srv.URL+"/requests", `{"sessionID":"ses_1","command":"Write-Output hello-elevation"}`)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("no request id: %v", created)
	}
	g.mu.Lock()
	req := g.state.Requests[id]
	g.mu.Unlock()

	sig := sign(t, priv, canonicalApprove(req.ID, req.SessionID, req.Command, req.Directory, 5, req.ExpiresAt))
	code, _ := post(t, srv.URL+"/requests/"+id+"/approve",
		`{"keyID":"`+keyID+`","signature":"`+sig+`","leaseMinutes":5}`)
	if code != http.StatusOK {
		t.Fatalf("approve status %d", code)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		done := g.state.Requests[id]
		lease := g.state.Leases["ses_1"]
		g.mu.Unlock()
		if done.Status == "completed" {
			if !strings.Contains(done.Output, "hello-elevation") {
				t.Fatalf("output %q", done.Output)
			}
			if lease.ExpiresAt == 0 {
				t.Fatal("lease was not recorded")
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("request did not complete")
}

func TestApproveRejectsBadSignature(t *testing.T) {
	priv, keyID, pemText := mustKey(t)
	other, _, _ := mustKey(t)
	g, _ := newTestGate(t)
	g.state.Keys[keyID] = keyRecord{PublicKeyPEM: pemText}
	srv := httptest.NewServer(g.routes())
	defer srv.Close()

	_, created := post(t, srv.URL+"/requests", `{"sessionID":"ses_1","command":"Write-Output nope"}`)
	id := created["id"].(string)
	g.mu.Lock()
	req := g.state.Requests[id]
	g.mu.Unlock()

	sig := sign(t, other, canonicalApprove(req.ID, req.SessionID, req.Command, req.Directory, 0, req.ExpiresAt))
	_ = priv
	code, _ := post(t, srv.URL+"/requests/"+id+"/approve",
		`{"keyID":"`+keyID+`","signature":"`+sig+`","leaseMinutes":0}`)
	if code != http.StatusForbidden {
		t.Fatalf("approve status %d, want 403", code)
	}
	g.mu.Lock()
	if g.state.Requests[id].Status != "pending" {
		t.Fatal("request must stay pending after a bad signature")
	}
	g.mu.Unlock()
}

func TestLeaseGateAndRevoke(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("gate executes through PowerShell")
	}
	priv, keyID, pemText := mustKey(t)
	g, _ := newTestGate(t)
	g.state.Keys[keyID] = keyRecord{PublicKeyPEM: pemText}
	srv := httptest.NewServer(g.routes())
	defer srv.Close()

	_, created := post(t, srv.URL+"/requests", `{"sessionID":"ses_1","command":"Write-Output one"}`)
	id := created["id"].(string)
	g.mu.Lock()
	req := g.state.Requests[id]
	g.mu.Unlock()
	sig := sign(t, priv, canonicalApprove(req.ID, req.SessionID, req.Command, req.Directory, 10, req.ExpiresAt))
	post(t, srv.URL+"/requests/"+id+"/approve", `{"keyID":"`+keyID+`","signature":"`+sig+`","leaseMinutes":10}`)

	code, leased := post(t, srv.URL+"/leased", `{"sessionID":"ses_1","command":"Write-Output two"}`)
	if code != http.StatusCreated {
		t.Fatalf("leased status %d: %v", code, leased)
	}
	code, _ = post(t, srv.URL+"/leased", `{"sessionID":"ses_other","command":"Write-Output three"}`)
	if code != http.StatusForbidden {
		t.Fatalf("leased without lease status %d, want 403", code)
	}

	g.mu.Lock()
	expires := g.state.Leases["ses_1"].ExpiresAt
	g.mu.Unlock()
	revokeSig := sign(t, priv, canonicalRevoke("ses_1", expires))
	code, _ = post(t, srv.URL+"/revoke", `{"sessionID":"ses_1","keyID":"`+keyID+`","signature":"`+revokeSig+`"}`)
	if code != http.StatusOK {
		t.Fatalf("revoke status %d", code)
	}
	code, _ = post(t, srv.URL+"/leased", `{"sessionID":"ses_1","command":"Write-Output four"}`)
	if code != http.StatusForbidden {
		t.Fatalf("leased after revoke status %d, want 403", code)
	}
}

func TestEnrollAcceptsECKey(t *testing.T) {
	_, _, pemText := mustKey(t)
	path := os.TempDir() + string(os.PathSeparator) + "gate-test-key.pem"
	if err := os.WriteFile(path, []byte(pemText), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	dir := t.TempDir()
	if err := enroll(dir, path); err != nil {
		t.Fatalf("valid EC key must enroll: %v", err)
	}
	g := &gate{dir: dir, now: time.Now}
	if err := g.load(); err != nil {
		t.Fatal(err)
	}
	if len(g.state.Keys) != 1 {
		t.Fatalf("expected one enrolled key, got %d", len(g.state.Keys))
	}
}
