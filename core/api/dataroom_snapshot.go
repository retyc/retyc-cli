// Dataroom snapshots: a frozen copy of a dataroom's tree, restored into a new
// dataroom.

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// DataroomSnapshot is a snapshot of a dataroom: its name and counters, never
// any node. A snapshot is read only by a restore (see RestoreDataroom).
type DataroomSnapshot struct {
	ID         string    `json:"id"`
	DataroomID string    `json:"dataroom_id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	// Revision is the dataroom's revision at the instant of the snapshot.
	Revision int64 `json:"revision"`
	// NodesCount counts every node of the snapshot, FilesCount those that
	// reference a version.
	NodesCount int `json:"nodes_count"`
	FilesCount int `json:"files_count"`
	// Size is the encrypted size of the versions the snapshot references.
	Size int64 `json:"size"`
	// CreatedUserID is the user who took the snapshot. The email and the
	// name are only answered by the user API, not by the admin one.
	// ExpiresAt is when the API deletes the snapshot, nil for never. A nightly
	// purge deletes it: until then, up to a day, it stays listed and
	// restorable.
	ExpiresAt           *time.Time `json:"expires_at"`
	CreatedUserID       *string    `json:"created_user_id"`
	CreatedUserEmail    *string    `json:"created_user_email,omitempty"`
	CreatedUserFullName *string    `json:"created_user_full_name,omitempty"`
}

// DataroomSnapshotPage is a paginated list of snapshots.
type DataroomSnapshotPage struct {
	Items []DataroomSnapshot `json:"items"`
	Total int                `json:"total"`
	Page  int                `json:"page"`
	Pages int                `json:"pages"`
}

// Restore statuses of a dataroom (Dataroom.RestoreStatus).
const (
	// RestoreStatusRestoring: the chunks of the snapshot are still being
	// copied; the tree is listed, the versions become complete one by one.
	RestoreStatusRestoring = "restoring"
	// RestoreStatusFailed: the copy gave up. The dataroom stays read-only and
	// a restore is never resumed: delete the dataroom and restore again.
	RestoreStatusFailed = "failed"
)

// CreateDataroomSnapshot takes a snapshot of a dataroom (owner or admin).
// name is clear text, unique in the dataroom. expiresSecs is the lifetime of
// the snapshot in seconds, 0 for none (then not sent).
func (c *Client) CreateDataroomSnapshot(
	ctx context.Context, dataroomID, name string, expiresSecs int64,
) (*DataroomSnapshot, error) {
	body := map[string]any{"name": name}
	if expiresSecs != 0 {
		body["expires"] = expiresSecs
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var result DataroomSnapshot
	path := "/dataroom/" + url.PathEscape(dataroomID) + "/snapshot"
	if err := c.Post(ctx, path, bytes.NewReader(data), &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// ListDataroomSnapshots returns one page of the snapshots of a dataroom.
func (c *Client) ListDataroomSnapshots(
	ctx context.Context, dataroomID string, page, size int,
) (*DataroomSnapshotPage, error) {
	var result DataroomSnapshotPage
	path := fmt.Sprintf("/dataroom/%s/snapshots?page=%d&size=%d", url.PathEscape(dataroomID), page, size)
	if err := c.Get(ctx, path, &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// GetDataroomSnapshot fetches a snapshot by its ID.
func (c *Client) GetDataroomSnapshot(ctx context.Context, snapshotID string) (*DataroomSnapshot, error) {
	var result DataroomSnapshot
	if err := c.Get(ctx, "/dataroom/snapshot/"+url.PathEscape(snapshotID), &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// DeleteDataroomSnapshot deletes a snapshot. The API refuses it (409
// SNAPSHOT_RESTORING) while a restore is still copying it.
func (c *Client) DeleteDataroomSnapshot(ctx context.Context, snapshotID string) error {
	return c.Delete(ctx, "/dataroom/snapshot/"+url.PathEscape(snapshotID))
}

// DataroomRestore is the request that restores a snapshot into a new
// dataroom (POST /dataroom with source_snapshot_id).
type DataroomRestore struct {
	SnapshotID string
	Title      string
	// SessionPublicKey must be the session key of the snapshot's dataroom,
	// SessionPrivateKeyEnc its private key encrypted for the new members
	// only: the caller, and the organization key when OrganizationKey is set.
	SessionPublicKey     string
	SessionPrivateKeyEnc string
	// OrganizationKey, as for CreateDataroom: empty, it is not sent.
	OrganizationKey string
	// Options left nil: no reservation, versioning of the snapshot's dataroom.
	Options DataroomOptions
}

// RestoreDataroom restores a snapshot into a new dataroom and returns it.
// The tree is listed at once and the chunks are copied in the background
// (Dataroom.RestoreStatus). The name salt and the label of the snapshot's
// dataroom are kept by the server and never sent. Sent again with the same
// title, it answers the dataroom already restored and creates nothing.
func (c *Client) RestoreDataroom(ctx context.Context, r DataroomRestore) (*Dataroom, error) {
	body := map[string]any{
		"title":                   r.Title,
		"session_private_key_enc": r.SessionPrivateKeyEnc,
		"session_public_key":      r.SessionPublicKey,
		"source_snapshot_id":      r.SnapshotID,
	}
	if r.OrganizationKey != "" {
		body["master_public_key"] = r.OrganizationKey
	}
	if r.Options.VersioningEnabled != nil {
		body["versioning_enabled"] = *r.Options.VersioningEnabled
	}
	if r.Options.StorageCapacity != nil {
		body["storage_capacity"] = *r.Options.StorageCapacity
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var result Dataroom
	if err := c.Post(ctx, "/dataroom", bytes.NewReader(data), &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// AdminListDataroomSnapshots returns one page of the snapshots of a dataroom
// of the organization (scope dataroom:read).
func (c *Client) AdminListDataroomSnapshots(
	ctx context.Context, dataroomID string, page int,
) (*AdminPage[DataroomSnapshot], error) {
	q := url.Values{}
	q.Set("page", strconv.Itoa(page))
	q.Set("size", "100")
	var p AdminPage[DataroomSnapshot]
	if err := c.Get(ctx, "/dataroom/"+url.PathEscape(dataroomID)+"/snapshots?"+q.Encode(), &p); err != nil {
		return nil, err
	}

	return &p, nil
}

// AdminDeleteDataroomSnapshot deletes a snapshot of a dataroom of the
// organization (scope dataroom:write). The organization API creates and
// restores no snapshot.
func (c *Client) AdminDeleteDataroomSnapshot(ctx context.Context, dataroomID, snapshotID string) error {
	return c.Delete(ctx, "/dataroom/"+url.PathEscape(dataroomID)+"/snapshot/"+url.PathEscape(snapshotID))
}
