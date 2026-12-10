// Dataroom snapshots: take, list, delete, and restore into a new dataroom.

package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/crypto"
)

// snapshotListPageSize is the page size of the snapshot listings (the API's
// maximum).
const snapshotListPageSize = 100

// SnapshotNameMax is the longest snapshot name the API accepts, in
// characters, once trimmed.
const SnapshotNameMax = 253

// The lifetimes a snapshot may be given (CreateDataroomSnapshot), besides 0
// for none: whole seconds, from a day to ten years.
const (
	SnapshotLifetimeShortest = 24 * time.Hour
	SnapshotLifetimeLongest  = 3650 * 24 * time.Hour
)

// ErrRestoreFailed is returned by WaitDataroomRestore when the copy of the
// snapshot gave up. The dataroom stays read-only and a restore is never
// resumed: delete it and restore the snapshot again.
var ErrRestoreFailed = errors.New("the restore of the storage space failed: delete it and restore the snapshot again")

// RestoreDataroomResult holds the result of a restore.
type RestoreDataroomResult struct {
	// ID and Title are those of the new dataroom.
	ID    string
	Title string
	// SnapshotID is the restored snapshot, SourceDataroomID its dataroom ("" when
	// unknown: a replay that answered a space restored from another snapshot).
	SnapshotID       string
	SourceDataroomID string
	// RestoreStatus is api.RestoreStatusRestoring while the chunks are being
	// copied in the background (see WaitDataroomRestore), api.RestoreStatusFailed
	// when the copy gave up, "" when the restore is over.
	RestoreStatus string
	// Warnings, as for CreateDataroomResult.
	Warnings []string
}

// snapshotHint explains the snapshot refusals a user can act on, "" for the
// others.
func snapshotHint(err error) string {
	switch api.ErrorCode(err) {
	case api.CodeRoleForbidden:
		return "only the owner or an admin of the storage space can manage its snapshots"
	case api.CodeSnapshotsNotInPlan:
		return "the plan of the storage space's owner does not include snapshots"
	case api.CodeSnapshotsLimit:
		return "the storage space holds the maximum number of snapshots of its owner's plan: delete one first"
	case api.CodeSnapshotNameTaken:
		return "another snapshot of the storage space has this name"
	case api.CodeNodeNameSaltMissing:
		return "the storage space predates per-space name salts: it cannot be snapshotted"
	case api.CodeSnapshotRestoring:
		return "a restore is still copying this snapshot: delete it once the restore is over"
	case api.CodeRestoreCapacityTooSmall:
		return "the storage capacity is below the size of the snapshot"
	case api.CodeDataroomNotRestored:
		return "the storage space is being restored from a snapshot, or its restore failed: it is read-only"
	}

	return ""
}

// snapshotErr prefixes err with action and the hint of its refusal, keeping
// the API error reachable.
func snapshotErr(action string, err error) error {
	if hint := snapshotHint(err); hint != "" {
		return fmt.Errorf("%s: %s: %w", action, hint, err)
	}

	return fmt.Errorf("%s: %w", action, err)
}

// CreateDataroomSnapshot takes a snapshot of a dataroom under a clear text
// name, unique in the dataroom. The caller must be its owner or an admin.
// expires is its lifetime, 0 for none, else whole seconds between
// SnapshotLifetimeShortest and SnapshotLifetimeLongest: the API deletes it on the first
// nightly purge after that. It cannot be changed afterwards.
func CreateDataroomSnapshot(
	ctx context.Context, client *api.Client, dataroomID, name string, expires time.Duration,
) (*api.DataroomSnapshot, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("the snapshot name is empty")
	}
	if n := len([]rune(name)); n > SnapshotNameMax {
		return nil, fmt.Errorf("the snapshot name is %d characters long, at most %d allowed", n, SnapshotNameMax)
	}
	outOfRange := expires < SnapshotLifetimeShortest || expires > SnapshotLifetimeLongest
	if expires != 0 && (outOfRange || expires%time.Second != 0) {
		return nil, fmt.Errorf("the snapshot lifetime is %s: it must be whole seconds from 1 to 3650 days, or none",
			expires)
	}
	snap, err := client.CreateDataroomSnapshot(ctx, dataroomID, name, int64(expires/time.Second))
	if err != nil {
		return nil, snapshotErr("taking the snapshot", err)
	}

	return snap, nil
}

// ListDataroomSnapshots returns every snapshot of a dataroom, all pages
// fetched, as the API orders them.
func ListDataroomSnapshots(ctx context.Context, client *api.Client, dataroomID string) ([]api.DataroomSnapshot, error) {
	pages, err := fetchAllPages(ctx,
		func(ctx context.Context, page int) ([]api.DataroomSnapshot, int, error) {
			result, err := client.ListDataroomSnapshots(ctx, dataroomID, page, snapshotListPageSize)
			if err != nil {
				return nil, 0, err
			}

			return result.Items, result.Pages, nil
		},
		func(_ context.Context, items []api.DataroomSnapshot) []api.DataroomSnapshot { return items })
	if err != nil {
		return nil, snapshotErr("listing the snapshots", err)
	}

	return slices.Concat(pages...), nil
}

// GetDataroomSnapshot fetches a snapshot by its ID.
func GetDataroomSnapshot(ctx context.Context, client *api.Client, snapshotID string) (*api.DataroomSnapshot, error) {
	snap, err := client.GetDataroomSnapshot(ctx, snapshotID)
	if err != nil {
		return nil, snapshotErr("fetching the snapshot", err)
	}

	return snap, nil
}

// DeleteDataroomSnapshot deletes a snapshot. The storage it held is released
// in the background: the dataroom's counters move a few seconds later.
func DeleteDataroomSnapshot(ctx context.Context, client *api.Client, snapshotID string) error {
	if err := client.DeleteDataroomSnapshot(ctx, snapshotID); err != nil {
		return snapshotErr("deleting the snapshot", err)
	}

	return nil
}

// RestoreDataroomSnapshot restores a snapshot into a new dataroom titled
// title; nothing is restored in place. The caller must be owner or admin of
// the snapshot's dataroom: its session key is decrypted (reader supplies the
// passphrase of the user's key when needed) and encrypted again for the new
// members only, the caller and the organization key when the organization
// has one. The members of the snapshot's dataroom are not copied. opts left
// nil: no reservation, the versioning of the snapshot's dataroom.
//
// The API copies the chunks in the background: the new dataroom is listed at
// once but read-only, and its files become downloadable one by one until
// RestoreStatus clears (see WaitDataroomRestore). Restoring the same snapshot
// again under the same title answers the dataroom already restored.
func RestoreDataroomSnapshot(
	ctx context.Context, cfg *config.Config, client *api.Client, snapshotID, title string,
	opts api.DataroomOptions, reader PassphraseReader,
) (*RestoreDataroomResult, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, errors.New("the title of the restored storage space is empty")
	}
	snap, err := GetDataroomSnapshot(ctx, client, snapshotID)
	if err != nil {
		return nil, err
	}
	userKey, err := client.GetActiveKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching encryption key: %w", err)
	}
	machine := machineOf(cfg) != nil
	if userKey == nil {
		return nil, errNoActiveKey(machine)
	}
	// The session of the snapshot's dataroom: its public key, checked against
	// the private one, is the one the API expects back.
	sess, err := resolveDataroomSession(ctx, cfg, client, snap.DataroomID, reader)
	if err != nil {
		return nil, err
	}

	dr, warnings, err := withOrganizationKey(ctx, client, machine, "restoring the snapshot",
		func(orgKey string) (*api.Dataroom, error) {
			keys := []string{userKey.PublicKey}
			if orgKey != "" && orgKey != userKey.PublicKey {
				keys = append(keys, orgKey)
			}
			privEnc, err := crypto.EncryptStringForKeys(sess.PrivateKey, keys)
			if err != nil {
				return nil, fmt.Errorf("encrypting session key: %w", err)
			}

			dr, err := client.RestoreDataroom(ctx, api.DataroomRestore{
				SnapshotID:           snap.ID,
				Title:                title,
				SessionPublicKey:     sess.PublicKey,
				SessionPrivateKeyEnc: privEnc,
				OrganizationKey:      orgKey,
				Options:              opts,
			})
			if hint := snapshotHint(err); hint != "" {
				return nil, fmt.Errorf("%s: %w", hint, err)
			}

			return dr, err
		})
	if err != nil {
		return nil, err
	}

	res := &RestoreDataroomResult{
		ID: dr.ID, Title: dr.Title, SnapshotID: snap.ID, SourceDataroomID: snap.DataroomID, Warnings: warnings,
	}
	if dr.RestoreStatus != nil {
		res.RestoreStatus = *dr.RestoreStatus
	}
	// A replay is matched on the title and the caller only: the space it
	// answers may come from another snapshot.
	if dr.SourceSnapshotID != nil && *dr.SourceSnapshotID != snap.ID {
		res.SnapshotID = *dr.SourceSnapshotID
		res.SourceDataroomID = ""
		res.Warnings = append(res.Warnings, fmt.Sprintf("a storage space titled %q was already restored, "+
			"from snapshot %s: it is returned and nothing was restored", dr.Title, *dr.SourceSnapshotID))
	}

	return res, nil
}

// WaitDataroomRestore polls a dataroom every interval until its restore is
// over and returns it. A restore that failed returns ErrRestoreFailed with
// the dataroom; a dataroom that is not being restored returns at once.
func WaitDataroomRestore(
	ctx context.Context, client *api.Client, dataroomID string, interval time.Duration,
) (*api.Dataroom, error) {
	for {
		dr, err := client.GetDataroom(ctx, dataroomID)
		if err != nil {
			return nil, fmt.Errorf("fetching storage space: %w", err)
		}
		switch {
		case !dr.Restoring():
			return dr, nil
		case *dr.RestoreStatus == api.RestoreStatusFailed:
			return dr, ErrRestoreFailed
		}

		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()

			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
