package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"
)

// The snapshot routes of both APIs, and the decoding of a snapshot.
func TestDataroomSnapshotRoutes(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			if r.URL.Path == "/dataroom/snapshot/s1" {
				_, _ = w.Write([]byte(`{"id":"s1","dataroom_id":"dr1","name":"n","revision":7,"nodes_count":3,` +
					`"files_count":2,"size":42,"created_at":"2026-12-10T10:00:00Z","created_user_id":"u1",` +
					`"expires_at":"2027-01-09T10:00:00Z",` +
					`"created_user_email":"a@x.co","created_user_full_name":null}`))

				return
			}
			_, _ = w.Write([]byte(`{"items":[],"total":0,"page":1,"size":20,"pages":0}`))
		default:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["name"] != "n" || len(body) != 1 {
				t.Errorf("create body = %v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"s1","dataroom_id":"dr1","name":"n","revision":1}`))
		}
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "retyc-test/1.0", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"}), false)
	ctx := context.Background()

	if _, err := c.CreateDataroomSnapshot(ctx, "dr1", "n", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListDataroomSnapshots(ctx, "dr1", 2, 50); err != nil {
		t.Fatal(err)
	}
	snap, err := c.GetDataroomSnapshot(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Revision != 7 || snap.NodesCount != 3 || snap.FilesCount != 2 || snap.Size != 42 ||
		snap.CreatedUserEmail == nil || *snap.CreatedUserEmail != "a@x.co" || snap.CreatedUserFullName != nil ||
		snap.ExpiresAt == nil || snap.ExpiresAt.Day() != 9 {
		t.Errorf("snapshot = %+v", snap)
	}
	if err := c.DeleteDataroomSnapshot(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AdminListDataroomSnapshots(ctx, "dr1", 1); err != nil {
		t.Fatal(err)
	}
	if err := c.AdminDeleteDataroomSnapshot(ctx, "dr1", "s1"); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"POST /dataroom/dr1/snapshot",
		"GET /dataroom/dr1/snapshots?page=2&size=50",
		"GET /dataroom/snapshot/s1",
		"DELETE /dataroom/snapshot/s1",
		"GET /dataroom/dr1/snapshots?page=1&size=100",
		"DELETE /dataroom/dr1/snapshot/s1",
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// A restore accepted (202) decodes its restore status; the options left nil
// and an empty organization key are not sent.
func TestRestoreDataroom(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"new","title":"T","restore_status":"restoring","source_snapshot_id":"s1",` +
			`"writable":false}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "retyc-test/1.0", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"}), false)

	dr, err := c.RestoreDataroom(context.Background(), DataroomRestore{
		SnapshotID: "s1", Title: "T", SessionPublicKey: "age1pq1x", SessionPrivateKeyEnc: "enc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dr.Restoring() || dr.CanWrite() || *dr.SourceSnapshotID != "s1" {
		t.Errorf("dataroom = %+v", dr)
	}
	if len(body) != 4 || body["source_snapshot_id"] != "s1" {
		t.Errorf("body = %v", body)
	}
}

// A restore status alone makes the dataroom read-only, whatever writable says.
func TestDataroomCanWriteWhileRestoring(t *testing.T) {
	failed := RestoreStatusFailed
	if (&Dataroom{RestoreStatus: &failed}).CanWrite() {
		t.Error("a failed restore is writable")
	}
	if !(&Dataroom{}).CanWrite() {
		t.Error("a plain dataroom is read-only")
	}
}
