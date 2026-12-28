// Command gate is the privileged half of remote elevation for OpenCode.
//
// It runs as an administrator on the PC and listens on loopback only
// (published to the phone through `tailscale serve`). It executes a command
// only after verifying a signature from an enrolled phone key over the exact
// command snapshot stored here, so the agent that asks can never approve its
// own request. Enrollment is a local CLI command, never an HTTP endpoint.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultAddr        = "127.0.0.1:48152"
	defaultTTL         = 10 * time.Minute
	maxLeaseMinutes    = 15
	maxPendingRequests = 20
	maxOutputBytes     = 256 * 1024
	execTimeout        = 15 * time.Minute
	approveContext     = "opencode-elevation/v1"
	revokeContext      = "opencode-elevation-revoke/v1"
)

type keyRecord struct {
	PublicKeyPEM string `json:"publicKeyPem"`
}

type requestRecord struct {
	ID             string `json:"id"`
	SessionID      string `json:"sessionID"`
	Command        string `json:"command"`
	Directory      string `json:"directory"`
	Reason         string `json:"reason"`
	Status         string `json:"status"` // pending|running|completed|failed|denied|expired|cancelled
	LeaseMinutes   int    `json:"leaseMinutes"`
	ApprovedBy     string `json:"approvedBy,omitempty"`
	ExpiresAt      int64  `json:"expiresAt"`
	LeaseExpiresAt int64  `json:"leaseExpiresAt,omitempty"`
	Output         string `json:"output,omitempty"`
	ExitCode       int    `json:"exitCode"`
	FinishedAt     int64  `json:"finishedAt,omitempty"`
}

type leaseRecord struct {
	KeyID     string `json:"keyID"`
	ExpiresAt int64  `json:"expiresAt"`
}

type state struct {
	Keys     map[string]keyRecord     `json:"keys"`
	Requests map[string]requestRecord `json:"requests"`
	Leases   map[string]leaseRecord   `json:"leases"`
}

type gate struct {
	dir   string
	mu    sync.Mutex
	state state
	now   func() time.Time
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func canonicalApprove(id, sessionID, command, directory string, leaseMinutes int, expiresAt int64) string {
	return strings.Join([]string{
		approveContext, id, sessionID, sha256Hex(command), sha256Hex(directory),
		fmt.Sprint(leaseMinutes), fmt.Sprint(expiresAt),
	}, "\n")
}

func canonicalRevoke(sessionID string, leaseExpiresAt int64) string {
	return strings.Join([]string{revokeContext, sessionID, fmt.Sprint(leaseExpiresAt)}, "\n")
}

func keyIDOf(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return hex.EncodeToString(sum[:])[:16]
}

func parsePublicKeyPEM(data []byte) (*ecdsa.PublicKey, []byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, nil, errors.New("expected a PEM PUBLIC KEY block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, nil, errors.New("expected an EC P-256 public key")
	}
	return ecPub, block.Bytes, nil
}

func (g *gate) statePath() string { return filepath.Join(g.dir, "state.json") }
func (g *gate) auditPath() string { return filepath.Join(g.dir, "audit.log") }

func (g *gate) load() error {
	g.state = state{
		Keys:     map[string]keyRecord{},
		Requests: map[string]requestRecord{},
		Leases:   map[string]leaseRecord{},
	}
	data, err := os.ReadFile(g.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &g.state); err != nil {
		return err
	}
	if g.state.Keys == nil {
		g.state.Keys = map[string]keyRecord{}
	}
	if g.state.Requests == nil {
		g.state.Requests = map[string]requestRecord{}
	}
	if g.state.Leases == nil {
		g.state.Leases = map[string]leaseRecord{}
	}
	return nil
}

func (g *gate) saveLocked() error {
	data, err := json.MarshalIndent(g.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := g.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.statePath())
}

func (g *gate) audit(event string, fields ...string) {
	line := time.Now().Format(time.RFC3339) + " " + event
	if len(fields) > 0 {
		line += " " + strings.Join(fields, " ")
	}
	f, err := os.OpenFile(g.auditPath(), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeBody(w http.ResponseWriter, r *http.Request, into any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "unreadable body")
		return false
	}
	if err := json.Unmarshal(data, into); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return false
	}
	return true
}

type createRequestBody struct {
	ID         string `json:"id"`
	SessionID  string `json:"sessionID"`
	Command    string `json:"command"`
	Directory  string `json:"directory"`
	Reason     string `json:"reason"`
	TTLSeconds int    `json:"ttlSeconds"`
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "elev-" + hex.EncodeToString(b[:])
}

func (g *gate) expireLocked(now time.Time) {
	for id, req := range g.state.Requests {
		if req.Status == "pending" && now.Unix() > req.ExpiresAt {
			req.Status = "expired"
			g.state.Requests[id] = req
		}
	}
	for sessionID, lease := range g.state.Leases {
		if now.Unix() > lease.ExpiresAt {
			delete(g.state.Leases, sessionID)
		}
	}
}

func (g *gate) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body createRequestBody
	if !decodeBody(w, r, &body) {
		return
	}
	if body.SessionID == "" || strings.TrimSpace(body.Command) == "" {
		writeError(w, http.StatusBadRequest, "sessionID and command are required")
		return
	}
	ttl := defaultTTL
	if body.TTLSeconds > 0 {
		ttl = time.Duration(body.TTLSeconds) * time.Second
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(g.now())
	pending := 0
	for _, req := range g.state.Requests {
		if req.Status == "pending" {
			pending++
		}
	}
	if pending >= maxPendingRequests {
		writeError(w, http.StatusTooManyRequests, "too many pending requests")
		return
	}
	id := body.ID
	if id == "" {
		id = newRequestID()
	}
	if _, exists := g.state.Requests[id]; exists {
		writeError(w, http.StatusConflict, "request id already exists")
		return
	}
	req := requestRecord{
		ID: id, SessionID: body.SessionID, Command: body.Command,
		Directory: body.Directory, Reason: body.Reason, Status: "pending",
		ExpiresAt: g.now().Add(ttl).Unix(),
	}
	g.state.Requests[id] = req
	_ = g.saveLocked()
	g.audit("created", "id="+id, "session="+body.SessionID)
	writeJSON(w, http.StatusCreated, req)
}

func (g *gate) handleGet(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/requests/")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(g.now())
	req, ok := g.state.Requests[id]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown request")
		return
	}
	writeJSON(w, http.StatusOK, req)
}

type approveBody struct {
	KeyID        string `json:"keyID"`
	Signature    string `json:"signature"`
	LeaseMinutes int    `json:"leaseMinutes"`
}

func verifySignature(pemText, canonical, signatureB64 string) error {
	pub, _, err := parsePublicKeyPEM([]byte(pemText))
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	digest := sha256.Sum256([]byte(canonical))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("signature does not match")
	}
	return nil
}

func clampLease(minutes int) int {
	if minutes < 0 {
		return 0
	}
	if minutes > maxLeaseMinutes {
		return maxLeaseMinutes
	}
	return minutes
}

func (g *gate) handleApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/requests/"), "/approve")
	var body approveBody
	if !decodeBody(w, r, &body) {
		return
	}
	g.mu.Lock()
	g.expireLocked(g.now())
	req, ok := g.state.Requests[id]
	if !ok {
		g.mu.Unlock()
		writeError(w, http.StatusNotFound, "unknown request")
		return
	}
	// A retry after a lost reply lands here again: report, never re-run.
	if req.Status != "pending" {
		g.mu.Unlock()
		writeJSON(w, http.StatusOK, req)
		return
	}
	key, enrolled := g.state.Keys[body.KeyID]
	if !enrolled {
		g.mu.Unlock()
		writeError(w, http.StatusForbidden, "unknown approval key")
		return
	}
	leaseMinutes := clampLease(body.LeaseMinutes)
	canonical := canonicalApprove(req.ID, req.SessionID, req.Command, req.Directory, leaseMinutes, req.ExpiresAt)
	if err := verifySignature(key.PublicKeyPEM, canonical, body.Signature); err != nil {
		g.audit("approve-rejected", "id="+id, "key="+body.KeyID, "reason="+err.Error())
		g.mu.Unlock()
		writeError(w, http.StatusForbidden, "signature verification failed")
		return
	}
	req.Status = "running"
	req.LeaseMinutes = leaseMinutes
	req.ApprovedBy = body.KeyID
	if leaseMinutes > 0 {
		req.LeaseExpiresAt = g.now().Add(time.Duration(leaseMinutes) * time.Minute).Unix()
		g.state.Leases[req.SessionID] = leaseRecord{KeyID: body.KeyID, ExpiresAt: req.LeaseExpiresAt}
	}
	g.state.Requests[id] = req
	_ = g.saveLocked()
	g.audit("approved", "id="+id, "session="+req.SessionID, "key="+body.KeyID, fmt.Sprintf("leaseMinutes=%d", leaseMinutes))
	g.mu.Unlock()
	go g.execute(req)
	writeJSON(w, http.StatusOK, req)
}

func (g *gate) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/requests/"), "/cancel")
	g.mu.Lock()
	defer g.mu.Unlock()
	req, ok := g.state.Requests[id]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown request")
		return
	}
	if req.Status == "pending" {
		req.Status = "cancelled"
		g.state.Requests[id] = req
		_ = g.saveLocked()
		g.audit("cancelled", "id="+id)
	}
	writeJSON(w, http.StatusOK, req)
}

type leasedBody struct {
	SessionID string `json:"sessionID"`
	Command   string `json:"command"`
	Directory string `json:"directory"`
	Reason    string `json:"reason"`
}

func (g *gate) handleLeased(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body leasedBody
	if !decodeBody(w, r, &body) {
		return
	}
	if body.SessionID == "" || strings.TrimSpace(body.Command) == "" {
		writeError(w, http.StatusBadRequest, "sessionID and command are required")
		return
	}
	g.mu.Lock()
	g.expireLocked(g.now())
	lease, active := g.state.Leases[body.SessionID]
	if !active {
		g.mu.Unlock()
		writeError(w, http.StatusForbidden, "no active lease for this session")
		return
	}
	req := requestRecord{
		ID: newRequestID(), SessionID: body.SessionID, Command: body.Command,
		Directory: body.Directory, Reason: body.Reason, Status: "running",
		ApprovedBy: lease.KeyID, LeaseExpiresAt: lease.ExpiresAt,
		ExpiresAt: g.now().Add(execTimeout).Unix(),
	}
	g.state.Requests[req.ID] = req
	_ = g.saveLocked()
	g.audit("leased-execute", "id="+req.ID, "session="+body.SessionID)
	g.mu.Unlock()
	go g.execute(req)
	writeJSON(w, http.StatusCreated, req)
}

func (g *gate) handleLease(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("sessionID")
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(g.now())
	lease, active := g.state.Leases[sessionID]
	writeJSON(w, http.StatusOK, map[string]any{
		"active": active, "sessionID": sessionID, "expiresAt": lease.ExpiresAt,
	})
}

type revokeBody struct {
	SessionID string `json:"sessionID"`
	KeyID     string `json:"keyID"`
	Signature string `json:"signature"`
}

func (g *gate) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body revokeBody
	if !decodeBody(w, r, &body) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(g.now())
	lease, active := g.state.Leases[body.SessionID]
	if !active {
		writeError(w, http.StatusNotFound, "no active lease for this session")
		return
	}
	key, enrolled := g.state.Keys[body.KeyID]
	if !enrolled || lease.KeyID != body.KeyID {
		writeError(w, http.StatusForbidden, "unknown approval key")
		return
	}
	if err := verifySignature(key.PublicKeyPEM, canonicalRevoke(body.SessionID, lease.ExpiresAt), body.Signature); err != nil {
		g.audit("revoke-rejected", "session="+body.SessionID, "reason="+err.Error())
		writeError(w, http.StatusForbidden, "signature verification failed")
		return
	}
	delete(g.state.Leases, body.SessionID)
	_ = g.saveLocked()
	g.audit("lease-revoked", "session="+body.SessionID, "key="+body.KeyID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (g *gate) execute(req requestRecord) {
	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", req.Command)
	if req.Directory != "" {
		if info, err := os.Stat(req.Directory); err == nil && info.IsDir() {
			cmd.Dir = req.Directory
		}
	}
	out, err := cmd.CombinedOutput()
	text := string(out)
	if len(text) > maxOutputBytes {
		text = text[len(text)-maxOutputBytes:]
	}
	exitCode := 0
	status := "completed"
	if err != nil {
		status = "failed"
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
			text += "\n" + err.Error()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	current, ok := g.state.Requests[req.ID]
	if !ok {
		return
	}
	current.Status = status
	current.Output = text
	current.ExitCode = exitCode
	current.FinishedAt = g.now().Unix()
	g.state.Requests[req.ID] = current
	_ = g.saveLocked()
	g.audit("finished", "id="+req.ID, fmt.Sprintf("exit=%d", exitCode))
}

func (g *gate) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/requests", g.handleCreate)
	mux.HandleFunc("/requests/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/approve"):
			g.handleApprove(w, r)
		case strings.HasSuffix(r.URL.Path, "/cancel"):
			g.handleCancel(w, r)
		default:
			g.handleGet(w, r)
		}
	})
	mux.HandleFunc("/leased", g.handleLeased)
	mux.HandleFunc("/lease", g.handleLease)
	mux.HandleFunc("/revoke", g.handleRevoke)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	return mux
}

func enroll(dir, pemPath string) error {
	data, err := os.ReadFile(pemPath)
	if err != nil {
		return err
	}
	_, spkiDER, err := parsePublicKeyPEM(data)
	if err != nil {
		return err
	}
	g := &gate{dir: dir, now: time.Now}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := g.load(); err != nil {
		return err
	}
	id := keyIDOf(spkiDER)
	g.state.Keys[id] = keyRecord{PublicKeyPEM: string(data)}
	if err := g.saveLocked(); err != nil {
		return err
	}
	g.audit("enrolled", "key="+id)
	fmt.Printf("enrolled key %s\n", id)
	return nil
}

func revokeAll(dir string) error {
	g := &gate{dir: dir, now: time.Now}
	if err := g.load(); err != nil {
		return err
	}
	g.state.Leases = map[string]leaseRecord{}
	if err := g.saveLocked(); err != nil {
		return err
	}
	g.audit("all-leases-revoked")
	fmt.Println("all leases revoked")
	return nil
}

func status(dir string) error {
	g := &gate{dir: dir, now: time.Now}
	if err := g.load(); err != nil {
		return err
	}
	g.expireLocked(time.Now())
	keys := make([]string, 0, len(g.state.Keys))
	for id := range g.state.Keys {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	fmt.Printf("keys: %v\n", keys)
	for sessionID, lease := range g.state.Leases {
		fmt.Printf("lease session=%s key=%s expiresAt=%d\n", sessionID, lease.KeyID, lease.ExpiresAt)
	}
	pending := 0
	for _, req := range g.state.Requests {
		if req.Status == "pending" || req.Status == "running" {
			pending++
		}
	}
	fmt.Printf("active requests: %d\n", pending)
	return nil
}

func defaultDir() string {
	if env := os.Getenv("OPENCODE_ELEVATION_DIR"); env != "" {
		return env
	}
	if programData := os.Getenv("ProgramData"); programData != "" {
		return filepath.Join(programData, "OpenCodeElevation")
	}
	return filepath.Join(".", "opencode-elevation")
}

func main() {
	dir := flag.String("dir", defaultDir(), "state directory (admin-only)")
	addr := flag.String("addr", defaultAddr, "listen address (loopback only)")
	flag.Parse()
	args := flag.Args()
	var err error
	switch {
	case len(args) == 0 || args[0] == "serve":
		g := &gate{dir: *dir, now: time.Now}
		if err = os.MkdirAll(*dir, 0o700); err == nil {
			err = g.load()
		}
		if err == nil {
			if runWindowsServiceIfService(g, *addr) {
				err = nil
			} else {
				fmt.Printf("elevation gate listening on %s (state: %s)\n", *addr, *dir)
				err = http.ListenAndServe(*addr, g.routes())
			}
		}
	case args[0] == "enroll" && len(args) == 2:
		err = enroll(*dir, args[1])
	case args[0] == "revoke-all":
		err = revokeAll(*dir)
	case args[0] == "status":
		err = status(*dir)
	default:
		fmt.Fprintln(os.Stderr, "usage: gate [-dir DIR] [-addr ADDR] [serve|enroll <public-key.pem>|revoke-all|status]")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gate:", err)
		os.Exit(1)
	}
}
