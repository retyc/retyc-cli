package vfs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// A dataroom deleted and not purged yet is still listed by the API: the FS
// (the root of `fs mount --all`, /spaces in WebDAV) leaves it out, and an
// active dataroom of the same title keeps its plain name, though the deleted
// one has the smaller ID.
func TestFSDatarooms_SkipsDeleted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dataroom" {
			http.NotFound(w, r)

			return
		}
		fmt.Fprint(w, `{"items":[`+
			`{"id":"dr-0","title":"Docs","status":"deleted","deleted_at":"2026-12-12T08:46:20.939134Z"},`+
			`{"id":"dr-1","title":"Docs","status":"active","deleted_at":null},`+
			`{"id":"dr-2","title":"Old","status":"deleted"}`+
			`],"total":3,"page":1,"pages":1}`)
	}))
	defer srv.Close()

	fs := New(testClient(srv), Options{})
	ctx := context.Background()

	list, err := fs.Datarooms(ctx)
	if err != nil {
		t.Fatalf("Datarooms() error = %v", err)
	}
	if len(list) != 1 || list[0].ID != "dr-1" || list[0].DisplayName != "Docs" {
		t.Fatalf("Datarooms() = %+v, want only dr-1 as Docs", list)
	}

	if id, err := fs.DataroomByName(ctx, "Docs"); err != nil || id != "dr-1" {
		t.Errorf("DataroomByName(Docs) = (%q, %v), want (dr-1, nil)", id, err)
	}
	for _, name := range []string{"Docs (2)", "Old"} {
		if _, err := fs.DataroomByName(ctx, name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("DataroomByName(%s) error = %v, want os.ErrNotExist", name, err)
		}
	}
}
