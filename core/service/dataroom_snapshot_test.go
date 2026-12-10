package service

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/crypto"
	"github.com/retyc/retyc-cli/core/crypto/cryptotest"
)

const snapshotTestPassphrase = "pw"

// snapshotServer fakes the routes of a restore: the snapshot snap1 of the
// dataroom src, the user's key (behind snapshotTestPassphrase), the
// organization's service account and POST /dataroom. createCodes are the
// X-Error-Code of the refusals served in order by POST /dataroom ("" or past
// the end: 202).
type snapshotServer struct {
	t           *testing.T
	userKey     *age.HybridIdentity
	sessKey     *age.HybridIdentity
	orgKey      *age.HybridIdentity
	createCodes []string
	// answerSource is the source_snapshot_id POST /dataroom answers, snap1
	// when empty (a replay may answer a space of another snapshot).
	answerSource string

	mu      sync.Mutex
	creates []map[string]any
}

func newSnapshotServer(t *testing.T) *snapshotServer {
	t.Helper()

	return &snapshotServer{t: t, userKey: mustKeyPair(t), sessKey: mustKeyPair(t)}
}

func (s *snapshotServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/dataroom/snapshot/snap1":
		_ = json.NewEncoder(w).Encode(api.DataroomSnapshot{ID: "snap1", DataroomID: "src", Name: "before"})
	case r.Method == http.MethodGet && r.URL.Path == "/dataroom/snapshot/missing":
		w.Header().Set(api.ErrorCodeHeader, api.CodeSnapshotNotFound)
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodGet && r.URL.Path == "/user/me/key/active":
		enc, err := cryptotest.EncryptWithPassphrase([]byte(s.userKey.String()), snapshotTestPassphrase)
		if err != nil {
			s.t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(api.UserKey{ID: "k1", PublicKey: s.userKey.Recipient().String(), PrivateKeyEnc: enc})
	case r.Method == http.MethodGet && r.URL.Path == "/dataroom/src":
		priv, err := crypto.EncryptStringForKeys(s.sessKey.String(), []string{s.userKey.Recipient().String()})
		if err != nil {
			s.t.Error(err)
		}
		salt, err := crypto.EncryptStringForKeys("salt", []string{s.sessKey.Recipient().String()})
		if err != nil {
			s.t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(api.Dataroom{
			ID: "src", SessionPublicKey: s.sessKey.Recipient().String(), SessionPrivateKeyEnc: priv, NodeNameSaltEnc: &salt,
		})
	case r.Method == http.MethodGet && r.URL.Path == "/organization/service-account":
		if s.orgKey == nil {
			_, _ = w.Write([]byte("null"))

			return
		}
		_ = json.NewEncoder(w).Encode(serviceAccountJSON("active", s.orgKey))
	case r.Method == http.MethodPost && r.URL.Path == "/dataroom":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			s.t.Errorf("decoding restore body: %v", err)
		}
		n := len(s.creates)
		s.creates = append(s.creates, body)
		if n < len(s.createCodes) && s.createCodes[n] != "" {
			status := http.StatusConflict
			if s.createCodes[n] == api.CodeRestoreCapacityTooSmall {
				status = http.StatusBadRequest
			}
			w.Header().Set(api.ErrorCodeHeader, s.createCodes[n])
			w.WriteHeader(status)

			return
		}
		w.WriteHeader(http.StatusAccepted)
		status := api.RestoreStatusRestoring
		_ = json.NewEncoder(w).Encode(api.Dataroom{
			ID: "new", Title: body["title"].(string), RestoreStatus: &status,
			SourceSnapshotID: new(cmp.Or(s.answerSource, "snap1")),
		})
	default:
		s.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (s *snapshotServer) restore(
	t *testing.T, snapshotID string, opts api.DataroomOptions,
) (*RestoreDataroomResult, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)

	return RestoreDataroomSnapshot(context.Background(), &config.Config{}, newKeyTestClient(srv),
		snapshotID, " Restored ", opts, func() (string, error) { return snapshotTestPassphrase, nil })
}

// A restore sends the snapshot's session public key back with its private
// key encrypted for the user and the organization key, and never a name salt
// nor a label: the server keeps those of the source.
func TestRestoreDataroomSnapshot(t *testing.T) {
	s := newSnapshotServer(t)
	s.orgKey = mustKeyPair(t)
	capacity := int64(64 << 30)

	res, err := s.restore(t, "snap1", api.DataroomOptions{StorageCapacity: &capacity})
	if err != nil {
		t.Fatalf("RestoreDataroomSnapshot() error = %v", err)
	}
	if res.ID != "new" || res.Title != "Restored" || res.SnapshotID != "snap1" || res.SourceDataroomID != "src" ||
		res.RestoreStatus != api.RestoreStatusRestoring {
		t.Errorf("result = %+v", res)
	}
	if len(s.creates) != 1 {
		t.Fatalf("POST /dataroom calls = %d, want 1", len(s.creates))
	}
	body := s.creates[0]
	if body["source_snapshot_id"] != "snap1" || body["title"] != "Restored" {
		t.Errorf("body = %v", body)
	}
	if body["session_public_key"] != s.sessKey.Recipient().String() {
		t.Errorf("session_public_key is not the snapshot dataroom's")
	}
	if body["master_public_key"] != s.orgKey.Recipient().String() {
		t.Errorf("master_public_key = %v, want the organization key", body["master_public_key"])
	}
	if body["storage_capacity"] != float64(capacity) {
		t.Errorf("storage_capacity = %v", body["storage_capacity"])
	}
	for _, k := range []string{"node_name_salt_enc", "label_id", "versioning_enabled"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s sent", k)
		}
	}
	for who, id := range map[string]*age.HybridIdentity{"user": s.userKey, "organization": s.orgKey} {
		enc, _ := body["session_private_key_enc"].(string)
		got, err := crypto.DecryptToString(enc, id)
		if err != nil || got != s.sessKey.String() {
			t.Errorf("session key does not open with the %s key to the snapshot's: %v", who, err)
		}
	}
}

// A changed organization key is read again and the restore sent once more.
func TestRestoreDataroomSnapshot_MasterKeyMismatchRetries(t *testing.T) {
	s := newSnapshotServer(t)
	s.orgKey = mustKeyPair(t)
	s.createCodes = []string{api.CodeMasterKeyMismatch}

	if _, err := s.restore(t, "snap1", api.DataroomOptions{}); err != nil {
		t.Fatalf("RestoreDataroomSnapshot() error = %v", err)
	}
	if len(s.creates) != 2 {
		t.Errorf("POST /dataroom calls = %d, want 2", len(s.creates))
	}
}

// A refusal keeps its API error reachable (the JSON kind relies on it) and
// says what to do.
func TestRestoreDataroomSnapshot_Refused(t *testing.T) {
	s := newSnapshotServer(t)
	s.createCodes = []string{api.CodeRestoreCapacityTooSmall}

	_, err := s.restore(t, "snap1", api.DataroomOptions{})
	if api.ErrorCode(err) != api.CodeRestoreCapacityTooSmall {
		t.Fatalf("error %v does not carry its code", err)
	}
	if !strings.Contains(err.Error(), "below the size of the snapshot") {
		t.Errorf("error %q lacks the hint", err)
	}
	if len(s.creates) != 1 {
		t.Errorf("POST /dataroom calls = %d, want 1", len(s.creates))
	}
}

// A replay that answers a space restored from another snapshot says so.
func TestRestoreDataroomSnapshot_ReplayOfAnotherSnapshot(t *testing.T) {
	s := newSnapshotServer(t)
	s.answerSource = "snap0"

	res, err := s.restore(t, "snap1", api.DataroomOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotID != "snap0" || res.SourceDataroomID != "" || len(res.Warnings) != 1 ||
		!strings.Contains(res.Warnings[0], "already restored") {
		t.Errorf("result = %+v", res)
	}
}

func TestRestoreDataroomSnapshot_UnknownSnapshot(t *testing.T) {
	s := newSnapshotServer(t)
	_, err := s.restore(t, "missing", api.DataroomOptions{})
	if !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("error = %v, want a not found", err)
	}
	if len(s.creates) != 0 {
		t.Errorf("restore sent for an unknown snapshot")
	}
}

func TestRestoreDataroomSnapshot_EmptyTitle(t *testing.T) {
	_, err := RestoreDataroomSnapshot(context.Background(), &config.Config{}, nil, "snap1", "  ",
		api.DataroomOptions{}, nil)
	if err == nil {
		t.Fatal("empty title accepted")
	}
}

// The name is trimmed and the lifetime checked before any request; the
// lifetime is sent in seconds, not at all when none; a refusal is explained.
func TestCreateDataroomSnapshot(t *testing.T) {
	var got []string
	var expires []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dataroom/dr1/snapshot" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var raw map[string]any
		_ = json.NewDecoder(r.Body).Decode(&raw)
		body := map[string]string{"name": fmt.Sprint(raw["name"])}
		got = append(got, body["name"])
		expires = append(expires, raw["expires"])
		if body["name"] == "taken" {
			w.Header().Set(api.ErrorCodeHeader, api.CodeSnapshotNameTaken)
			w.WriteHeader(http.StatusConflict)

			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.DataroomSnapshot{ID: "s1", DataroomID: "dr1", Name: body["name"]})
	}))
	t.Cleanup(srv.Close)
	client := newKeyTestClient(srv)
	ctx := context.Background()

	snap, err := CreateDataroomSnapshot(ctx, client, "dr1", "  before migration ", 0)
	if err != nil || snap.ID != "s1" {
		t.Fatalf("CreateDataroomSnapshot() = %+v, %v", snap, err)
	}
	if _, err := CreateDataroomSnapshot(ctx, client, "dr1", "taken", 30*24*time.Hour); !errors.Is(err, api.ErrConflict) ||
		!strings.Contains(err.Error(), "another snapshot") {
		t.Errorf("taken name: error %v", err)
	}
	for _, name := range []string{" ", strings.Repeat("é", SnapshotNameMax+1)} {
		if _, err := CreateDataroomSnapshot(ctx, client, "dr1", name, 0); err == nil {
			t.Errorf("name of %d runes accepted", len([]rune(name)))
		}
	}
	invalid := []time.Duration{
		-time.Hour, time.Hour, SnapshotLifetimeLongest + time.Second, 36*time.Hour + time.Millisecond,
	}
	for _, d := range invalid {
		if _, err := CreateDataroomSnapshot(ctx, client, "dr1", "x", d); err == nil {
			t.Errorf("lifetime %s accepted", d)
		}
	}
	if want := []string{"before migration", "taken"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("names sent = %q, want %q", got, want)
	}
	if want := []any{nil, float64(30 * 86400)}; fmt.Sprint(expires) != fmt.Sprint(want) {
		t.Errorf("expires sent = %v, want %v", expires, want)
	}
}

// Every page of the listing is fetched.
func TestListDataroomSnapshots(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dataroom/dr1/snapshots" || r.URL.Query().Get("size") != "100" {
			t.Errorf("unexpected request %s", r.URL)
		}
		page := r.URL.Query().Get("page")
		_ = json.NewEncoder(w).Encode(api.DataroomSnapshotPage{
			Items: []api.DataroomSnapshot{{ID: "s" + page}}, Page: 1, Pages: 2, Total: 2,
		})
	}))
	t.Cleanup(srv.Close)

	snaps, err := ListDataroomSnapshots(context.Background(), newKeyTestClient(srv), "dr1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 2 || snaps[0].ID != "s1" || snaps[1].ID != "s2" {
		t.Errorf("snapshots = %+v", snaps)
	}
}

// The wait polls until the restore status clears, and reports a failure.
func TestWaitDataroomRestore(t *testing.T) {
	for _, tc := range []struct {
		final   *string
		wantErr error
	}{
		{nil, nil},
		{new(api.RestoreStatusFailed), ErrRestoreFailed},
	} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			st := tc.final
			if calls < 3 {
				st = new(api.RestoreStatusRestoring)
			}
			_ = json.NewEncoder(w).Encode(api.Dataroom{ID: "new", RestoreStatus: st})
		}))
		dr, err := WaitDataroomRestore(context.Background(), newKeyTestClient(srv), "new", time.Millisecond)
		srv.Close()
		if !errors.Is(err, tc.wantErr) || dr == nil || calls != 3 {
			t.Errorf("final %v: dr %v, err %v, calls %d", tc.final, dr, err, calls)
		}
	}
}

// A cancelled wait returns the context's error.
func TestWaitDataroomRestore_Cancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.Dataroom{ID: "new", RestoreStatus: new(api.RestoreStatusRestoring)})
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := WaitDataroomRestore(ctx, newKeyTestClient(srv), "new", time.Hour)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the deadline", err)
	}
}
