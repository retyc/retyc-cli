package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/crypto"
	"github.com/retyc/retyc-cli/core/crypto/cryptotest"
)

// transferServer fakes the routes of SendTransfer. publicKeys is the
// public_keys POST /share answers; keyless says that a recipient has no key,
// so that POST /share refuses use_passphrase false with 409
// PASSPHRASE_REQUIRED, as the API does. The organization service account is
// not served: SendTransfer no longer reads it.
type transferServer struct {
	t          *testing.T
	userKey    *age.HybridIdentity
	publicKeys []string
	keyless    bool
	webURL     string // web_url of POST /share, "" for an older API

	mu       sync.Mutex
	creates  []map[string]any
	shares   int
	requests int
	files    []map[string]any
	complete map[string]any
	deleted  bool
	details  int
}

func (s *transferServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/user/me/key/active":
		_ = json.NewEncoder(w).Encode(api.UserKey{ID: "k1", PublicKey: s.userKey.Recipient().String()})
	case r.Method == http.MethodPost && r.URL.Path == "/share":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Errorf("decoding create body: %v", err)
		}
		s.creates = append(s.creates, body)
		if usePass, _ := body["use_passphrase"].(bool); !usePass && s.keyless {
			w.Header().Set(api.ErrorCodeHeader, "PASSPHRASE_REQUIRED")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"detail":"Share passphrase must be provided"}`))

			return
		}
		s.shares++
		_ = json.NewEncoder(w).Encode(api.ShareCreateResponse{ID: "sh1", PublicKeys: s.publicKeys, WebURL: s.webURL})
	case r.Method == http.MethodPost && r.URL.Path == "/share/sh1/file":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Errorf("decoding file body: %v", err)
		}
		s.files = append(s.files, body)
		_ = json.NewEncoder(w).Encode(api.FileModel{ID: "f1", ChunkCount: 1})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/file/f1/"):
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut && r.URL.Path == "/share/sh1/complete":
		if err := json.NewDecoder(r.Body).Decode(&s.complete); err != nil {
			s.t.Errorf("decoding complete body: %v", err)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/share/sh1/details":
		s.details++
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sh1", "web_url": "https://details.example/sh1"})
	case r.Method == http.MethodDelete && r.URL.Path == "/share/sh1/force":
		s.deleted = true
		w.WriteHeader(http.StatusNoContent)
	default:
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func sendTestTransfer(t *testing.T, s *transferServer, p SendTransferParams) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.FilePaths = []string{file}
	p.ExpireSecs = 3600
	_, err := SendTransfer(context.Background(), nil, newKeyTestClient(srv), p, nil, nil)

	return err
}

// usePassphraseSent returns the use_passphrase of the only POST /share.
func (s *transferServer) usePassphraseSent(t *testing.T) bool {
	t.Helper()
	if len(s.creates) != 1 {
		t.Fatalf("POST /share calls = %d, want 1", len(s.creates))
	}
	v, ok := s.creates[0]["use_passphrase"].(bool)
	if !ok {
		t.Fatal("use_passphrase not sent")
	}

	return v
}

// Every recipient has a key and no passphrase is given: the transfer is
// created without use_passphrase (only its recipients can open it) and has no
// passphrase path. The organization key in public_keys opens it too.
func TestSendTransfer_RecipientsWithKeysNoPassphrase(t *testing.T) {
	userKey, recipient, orgKey := mustKeyPair(t), mustKeyPair(t), mustKeyPair(t)
	s := &transferServer{
		t: t, userKey: userKey,
		publicKeys: []string{recipient.Recipient().String(), orgKey.Recipient().String()},
	}

	if err := sendTestTransfer(t, s, SendTransferParams{ToEmails: []string{"a@x"}}); err != nil {
		t.Fatalf("SendTransfer() error = %v", err)
	}
	if s.usePassphraseSent(t) {
		t.Error("use_passphrase = true for a transfer without passphrase")
	}
	if _, ok := s.complete["session_private_key_enc_for_passphrase"]; ok {
		t.Error("a passphrase path was added although no passphrase was given")
	}
	for who, id := range map[string]*age.HybridIdentity{"user": userKey, "recipient": recipient, "organization": orgKey} {
		assertOpens(t, s.complete, id, who)
	}
}

// A recipient without a key and no passphrase: the API refuses the creation,
// nothing is left on the server and the error asks for a passphrase.
func TestSendTransfer_RecipientWithoutKeyNeedsPassphrase(t *testing.T) {
	s := &transferServer{t: t, userKey: mustKeyPair(t), keyless: true}

	err := sendTestTransfer(t, s, SendTransferParams{ToEmails: []string{"a@x"}})
	if err == nil || !strings.Contains(err.Error(), "passphrase required") {
		t.Fatalf("SendTransfer() error = %v, want passphrase required", err)
	}
	if api.ErrorCode(err) != api.CodePassphraseRequired {
		t.Errorf("ErrorCode = %q, want %s", api.ErrorCode(err), api.CodePassphraseRequired)
	}
	if s.shares != 0 || s.deleted {
		t.Errorf("shares created = %d, deleted = %v, want none", s.shares, s.deleted)
	}
}

// A passphrase given or generated: use_passphrase is sent and the passphrase
// path is added, recipients or not.
func TestSendTransfer_PassphraseSetsUsePassphrase(t *testing.T) {
	tests := []struct {
		name string
		p    SendTransferParams
	}{
		{name: "given, no recipient", p: SendTransferParams{Passphrase: transferTestPassphrase}},
		{name: "generated, no recipient", p: SendTransferParams{GeneratePassphrase: true}},
		{
			name: "given, keyless recipient",
			p:    SendTransferParams{Passphrase: transferTestPassphrase, ToEmails: []string{"a@x"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &transferServer{t: t, userKey: mustKeyPair(t), keyless: true}
			if err := sendTestTransfer(t, s, tt.p); err != nil {
				t.Fatalf("SendTransfer() error = %v", err)
			}
			if !s.usePassphraseSent(t) {
				t.Error("use_passphrase = false for a transfer with a passphrase")
			}
			if _, ok := s.complete["session_private_key_enc_for_passphrase"]; !ok {
				t.Error("no passphrase path although a passphrase was given")
			}
		})
	}
}

// Neither recipient nor passphrase: nobody could open the transfer, it is
// refused before any API call.
func TestSendTransfer_NoRecipientNoPassphrase(t *testing.T) {
	s := &transferServer{t: t, userKey: mustKeyPair(t)}

	err := sendTestTransfer(t, s, SendTransferParams{})
	if err == nil || !strings.Contains(err.Error(), "passphrase required") {
		t.Fatalf("SendTransfer() error = %v, want passphrase required", err)
	}
	if len(s.creates) != 0 {
		t.Errorf("POST /share calls = %d, want 0", len(s.creates))
	}
}

const transferTestPassphrase = "pw"

// recipientServer fakes a transfer received by the user: like the API,
// GET /share/{id}/details is for the owner only (403 SHARE_FORBIDDEN), and
// GET /share/{id} serves the key material to a recipient.
type recipientServer struct {
	t       *testing.T
	userKey *age.HybridIdentity
	sessKey *age.HybridIdentity
	owner   bool

	mu      sync.Mutex
	details int
}

func (s *recipientServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sessPub := s.sessKey.Recipient().String()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/user/me/key/active":
		enc, err := cryptotest.EncryptWithPassphrase([]byte(s.userKey.String()), transferTestPassphrase)
		if err != nil {
			s.t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(api.UserKey{ID: "k1", PublicKey: s.userKey.Recipient().String(), PrivateKeyEnc: enc})
	case r.Method == http.MethodGet && r.URL.Path == "/share/sh1/details":
		s.details++
		if !s.owner {
			w.Header().Set(api.ErrorCodeHeader, api.CodeShareForbidden)
			w.WriteHeader(http.StatusForbidden)

			return
		}
		s.writeShare(w, true)
	case r.Method == http.MethodGet && r.URL.Path == "/share/sh1":
		s.writeShare(w, false)
	case r.Method == http.MethodGet && r.URL.Path == "/share/sh1/files":
		name, err := crypto.EncryptStringForKeys("hello.txt", []string{sessPub})
		if err != nil {
			s.t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(api.TransferFilePage{
			Items: []api.TransferFile{{ID: "f1", NameEnc: name, OriginalSize: 5, ChunkCount: 1}},
			Total: 1, Page: 1, Pages: 1,
		})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/file/f1/"):
		chunk, err := crypto.EncryptBinaryForKey([]byte("hello"), sessPub)
		if err != nil {
			s.t.Error(err)
		}
		_, _ = w.Write(chunk)
	default:
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

// writeShare answers the transfer, with its recipients when withRecipients
// (only /details has them).
func (s *recipientServer) writeShare(w http.ResponseWriter, withRecipients bool) {
	priv, err := crypto.EncryptStringForKeys(s.sessKey.String(), []string{s.userKey.Recipient().String()})
	if err != nil {
		s.t.Error(err)
	}
	pub := s.sessKey.Recipient().String()
	out := map[string]any{
		"id": "sh1", "status": "active", "slug": "x", "use_passphrase": false,
		"session_private_key_enc": priv, "session_public_key": pub,
	}
	if withRecipients {
		out["recipients"] = []map[string]any{{"share_id": "sh1", "email": "a@x"}}
	}
	_ = json.NewEncoder(w).Encode(out)
}

func newRecipientTestClient(t *testing.T, s *recipientServer) *api.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)

	return newKeyTestClient(srv)
}

func transferTestReader() (string, error) { return transferTestPassphrase, nil }

// A recipient downloads a transfer they received: the key material comes
// from GET /share/{id}, never from the owner-only /details.
func TestDownloadTransfer_Recipient(t *testing.T) {
	s := &recipientServer{t: t, userKey: mustKeyPair(t), sessKey: mustKeyPair(t)}
	out := filepath.Join(t.TempDir(), "out")

	res, err := DownloadTransfer(context.Background(), &config.Config{}, newRecipientTestClient(t, s),
		DownloadTransferParams{ShareID: "sh1", OutputDir: out}, transferTestReader, nil)
	if err != nil {
		t.Fatalf("DownloadTransfer() error = %v", err)
	}
	if len(res.Files) != 1 {
		t.Fatalf("files = %v, want one", res.Files)
	}
	got, err := os.ReadFile(filepath.Join(out, res.Files[0])) //nolint:gosec // test path
	if err != nil || string(got) != "hello" {
		t.Fatalf("content = %q, %v, want hello", got, err)
	}
	if s.details != 0 {
		t.Errorf("GET /details calls = %d, want 0", s.details)
	}
}

// The info of a transfer: the owner gets /details (with its recipients), a
// recipient falls back on GET /share/{id} when /details refuses them.
func TestGetTransferInfo_OwnerAndRecipient(t *testing.T) {
	for _, owner := range []bool{true, false} {
		name := map[bool]string{true: "owner", false: "recipient"}[owner]
		t.Run(name, func(t *testing.T) {
			s := &recipientServer{t: t, userKey: mustKeyPair(t), sessKey: mustKeyPair(t), owner: owner}

			res, err := GetTransferInfo(context.Background(), &config.Config{}, newRecipientTestClient(t, s),
				"sh1", transferTestReader)
			if err != nil {
				t.Fatalf("GetTransferInfo() error = %v", err)
			}
			if len(res.Files) != 1 || res.Files[0].Name != "hello.txt" {
				t.Errorf("files = %+v, want hello.txt", res.Files)
			}
			if got, want := len(res.Details.Recipients), map[bool]int{true: 1, false: 0}[owner]; got != want {
				t.Errorf("recipients = %d, want %d", got, want)
			}
		})
	}
}

// sentFile is a file of a transfer as its recipients see it.
type sentFile struct{ name, mimeType string }

// sentFiles decrypts the names and types of the files registered on s.
func (s *transferServer) sentFiles(t *testing.T) []sentFile {
	t.Helper()
	keyEnc, _ := s.complete["session_private_key_enc"].(string)
	key, err := crypto.DecryptToString(keyEnc, s.userKey)
	if err != nil {
		t.Fatalf("decrypting session key: %v", err)
	}
	session, err := crypto.ParseIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	files := make([]sentFile, 0, len(s.files))
	for _, f := range s.files {
		nameEnc, _ := f["name_enc"].(string)
		typeEnc, _ := f["type_enc"].(string)
		name, err := crypto.DecryptToString(nameEnc, session)
		if err != nil {
			t.Fatalf("decrypting name: %v", err)
		}
		mimeType, err := crypto.DecryptToString(typeEnc, session)
		if err != nil {
			t.Fatalf("decrypting type: %v", err)
		}
		files = append(files, sentFile{name, mimeType})
	}

	return files
}

// FilePaths are named by their base, Sources by their Name, or by the base of
// their Path without one. The recipients and the progress see the same names,
// so two files with the same base in different folders stay apart.
func TestSendTransfer_FileNames(t *testing.T) {
	s := &transferServer{t: t, userKey: mustKeyPair(t)}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	local := func(rel string) string {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}

		return path
	}

	var mu sync.Mutex
	progressed := map[string]int{}
	_, err := SendTransfer(context.Background(), nil, newKeyTestClient(srv), SendTransferParams{
		FilePaths: []string{local("plain/a.png")},
		Sources: []TransferSource{
			{Path: local("p/2025/devis.pdf"), Name: "Projet/2025/devis.pdf"},
			{Path: local("p/2026/devis.pdf"), Name: "Projet/2026/devis.pdf"},
			{Path: local("p/b.png")},
			{Path: local("p/blob"), Name: "Projet/..c: d.png"},
		},
		Passphrase: transferTestPassphrase,
		ExpireSecs: 3600,
	}, nil, func(name string, n int, _ int64) {
		mu.Lock()
		defer mu.Unlock()
		progressed[name] += n
	})
	if err != nil {
		t.Fatalf("SendTransfer() error = %v", err)
	}

	want := []sentFile{
		{"a.png", "image/png"},
		{"Projet/2025/devis.pdf", "application/pdf"},
		{"Projet/2026/devis.pdf", "application/pdf"},
		{"b.png", "image/png"},
		{"Projet/..c: d.png", "image/png"},
	}
	if got := s.sentFiles(t); !slices.Equal(got, want) {
		t.Errorf("files sent = %q, want %q", got, want)
	}
	for _, f := range want {
		if progressed[f.name] != len("hello") {
			t.Errorf("progress of %q = %d bytes, want %d", f.name, progressed[f.name], len("hello"))
		}
	}
	if len(progressed) != len(want) {
		t.Errorf("progress names = %v, want %d names", progressed, len(want))
	}
}

// An invalid name is refused before any request, wherever it is in the list.
func TestSendTransfer_InvalidSourceName(t *testing.T) {
	for _, name := range []string{
		"/etc/passwd", "/", "C:/a.txt", "c:a.txt", `a\b.txt`, `\\srv\a.txt`,
		"a//b.txt", "a/", ".", "..", "./a.txt", "a/./b.txt", "../a.txt", "a/../b.txt", "a/..",
	} {
		t.Run(name, func(t *testing.T) {
			s := &transferServer{t: t, userKey: mustKeyPair(t)}
			err := sendTestTransfer(t, s, SendTransferParams{
				Sources:    []TransferSource{{Path: "unused", Name: name}},
				Passphrase: transferTestPassphrase,
			})
			if err == nil || !strings.Contains(err.Error(), "invalid file name") {
				t.Errorf("SendTransfer() error = %v, want invalid file name", err)
			}
			if s.requests != 0 {
				t.Errorf("%d requests sent, want none", s.requests)
			}
		})
	}
}

// The link comes from the creation; the details are read only for an API that
// does not send it there.
func TestSendTransfer_WebURL(t *testing.T) {
	for _, tt := range []struct {
		name, created, want string
		details             int
	}{
		{"from the creation", "https://create.example/sh1", "https://create.example/sh1", 0},
		{"older API", "", "https://details.example/sh1", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &transferServer{t: t, userKey: mustKeyPair(t), webURL: tt.created}
			srv := httptest.NewServer(http.HandlerFunc(s.handler))
			t.Cleanup(srv.Close)

			res, err := SendTransfer(context.Background(), nil, newKeyTestClient(srv),
				SendTransferParams{ToEmails: []string{"a@x"}}, nil, nil)
			if err != nil {
				t.Fatalf("SendTransfer() error = %v", err)
			}
			if res.WebURL != tt.want {
				t.Errorf("WebURL = %q, want %q", res.WebURL, tt.want)
			}
			if s.details != tt.details {
				t.Errorf("GET /details calls = %d, want %d", s.details, tt.details)
			}
		})
	}
}

// The format is the one of the web app: five groups of four, without the
// characters that look alike.
func TestGenerateTransferPassphrase(t *testing.T) {
	format := regexp.MustCompile(`^[a-km-np-zA-HJ-NP-Z2-9]{4}(-[a-km-np-zA-HJ-NP-Z2-9]{4}){4}$`)
	seen := map[rune]bool{}
	for range 200 {
		p, err := GenerateTransferPassphrase()
		if err != nil {
			t.Fatal(err)
		}
		if !format.MatchString(p) {
			t.Fatalf("passphrase %q does not match %s", p, format)
		}
		for _, r := range p {
			seen[r] = true
		}
	}
	// 4000 draws: a character of the alphabet is missing once in 10^29 runs.
	if len(seen) != 56+1 {
		t.Errorf("%d distinct characters, want the 56 of the alphabet and the dash", len(seen))
	}
}
