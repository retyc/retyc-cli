package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/service"
	"github.com/retyc/retyc-cli/core/ui"
)

// restorePollInterval is how often `snapshot restore --wait` asks whether the
// restore is over.
const restorePollInterval = 2 * time.Second

var dataroomSnapshotCmd = &cobra.Command{
	Use:   "snapshot",
	Short: "Take, list, delete and restore the snapshots of a storage space",
	Long: `A snapshot freezes the tree of a storage space. It is never browsed: it is
restored into a new storage space, of which you become the only member (plus
the organization key). Managing the snapshots of a space takes its owner or an admin.`,
}

// — snapshot ls ——————————————————————————————————————————————————————————————

var dataroomSnapshotLsCmd = &cobra.Command{
	Use:   "ls <space_id>",
	Short: "List the snapshots of a storage space",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		dataroomID, err := dataroomIDArg(args[0])
		if err != nil {
			return err
		}
		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		snaps, err := service.ListDataroomSnapshots(ctx, client, dataroomID)
		s.Stop()
		if err != nil {
			return err
		}

		return printSnapshots(snaps)
	},
}

// printSnapshots prints a snapshot listing, as JSON or as a table.
func printSnapshots(snaps []api.DataroomSnapshot) error {
	if jsonOutput {
		return printJSON(newItemsJSON(snaps))
	}
	if len(snaps) == 0 {
		fmt.Println("No snapshots found.")

		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SNAPSHOT ID\tNAME\tFILES\tSIZE\tCREATED\tEXPIRES")
	for _, sn := range snaps {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n",
			sn.ID, ui.Escape(sn.Name), sn.FilesCount, ui.FormatSize(sn.Size), sn.CreatedAt.Format("2006-01-02 15:04"),
			snapshotExpiry(&sn))
	}
	_ = w.Flush()

	return nil
}

// — snapshot create ——————————————————————————————————————————————————————————

var dataroomSnapshotCreateCmd = &cobra.Command{
	Use:   "create <space_id> <name> [--expires DURATION]",
	Short: "Take a snapshot of a storage space",
	Long: `Take a snapshot of a storage space, under a name unique in the space.

--expires gives it a lifetime, from 1 to 3650 days (30d, 720h…); without it, it is
kept until deleted. The lifetime cannot be changed afterwards. An expired snapshot
is deleted by a nightly purge: until then, up to a day, it can still be restored.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		dataroomID, err := dataroomIDArg(args[0])
		if err != nil {
			return err
		}
		raw, _ := cmd.Flags().GetString("expires")
		expires, err := parseSnapshotExpires(raw)
		if err != nil {
			return err
		}
		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		snap, err := service.CreateDataroomSnapshot(ctx, client, dataroomID, args[1], expires)
		s.Stop()
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(snap)
		}
		fmt.Printf("Snapshot %s created.\n", snap.ID)
		printSnapshot(snap)

		return nil
	},
}

// parseSnapshotExpires reads the --expires of a snapshot: "" or "0" for none,
// a number of days ("30d"), or a Go duration ("720h").
func parseSnapshotExpires(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "0" {
		return 0, nil
	}
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("--expires %q: want a number of days such as 30d, or a duration such as 720h", raw)
		}

		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("--expires %q: want a number of days such as 30d, or a duration such as 720h", raw)
	}

	return d, nil
}

// snapshotExpiry formats when a snapshot expires.
func snapshotExpiry(snap *api.DataroomSnapshot) string {
	if snap.ExpiresAt == nil {
		return "never"
	}

	return snap.ExpiresAt.Format("2006-01-02 15:04")
}

// printSnapshot prints the details of a snapshot.
func printSnapshot(snap *api.DataroomSnapshot) {
	fmt.Printf("Name:    %s\n", ui.Escape(snap.Name))
	fmt.Printf("Space:   %s\n", snap.DataroomID)
	fmt.Printf("Created: %s", snap.CreatedAt.Format("2006-01-02 15:04"))
	if snap.CreatedUserEmail != nil && *snap.CreatedUserEmail != "" {
		fmt.Printf(" by %s", ui.Escape(*snap.CreatedUserEmail))
	}
	fmt.Println()
	fmt.Printf("Content: %d files, %d nodes · %s (encrypted)\n",
		snap.FilesCount, snap.NodesCount, ui.FormatSize(snap.Size))
	fmt.Printf("Expires: %s\n", snapshotExpiry(snap))
}

// — snapshot info ————————————————————————————————————————————————————————————

var dataroomSnapshotInfoCmd = &cobra.Command{
	Use:   "info <snapshot_id>",
	Short: "Show the details of a snapshot",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		snap, err := service.GetDataroomSnapshot(ctx, client, args[0])
		s.Stop()
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(snap)
		}
		fmt.Printf("ID:      %s\n", snap.ID)
		printSnapshot(snap)

		return nil
	},
}

// — snapshot rm ——————————————————————————————————————————————————————————————

var dataroomSnapshotRmCmd = &cobra.Command{
	Use:   "rm <snapshot_id>",
	Short: "Delete a snapshot",
	Long: `Delete a snapshot. The storage space is left as it is; the storage only the
snapshot held is released in the background.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		yes, _ := cmd.Flags().GetBool("yes")
		ok, err := confirm(fmt.Sprintf("Delete snapshot %s?", args[0]), yes)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Aborted.")

			return nil
		}
		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		err = service.DeleteDataroomSnapshot(ctx, client, args[0])
		s.Stop()
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(idStatusJSON{ID: args[0], Status: "deleted"})
		}
		fmt.Printf("Snapshot %s deleted.\n", args[0])

		return nil
	},
}

// — snapshot restore —————————————————————————————————————————————————————————

var dataroomSnapshotRestoreCmd = &cobra.Command{
	Use:   "restore <snapshot_id> --title <title> [--wait] [--versioning=false] [--storage-capacity SIZE]",
	Short: "Restore a snapshot into a new storage space",
	Long: `Restore a snapshot into a new storage space; the snapshot's space is left
untouched. You become the owner and only member of the new space (plus the
organization key); its members are not copied. It keeps the versioning of the
snapshot's space unless --versioning is set, and reserves no storage unless
--storage-capacity is set.

The tree is listed at once, the files are copied in the background: the space is
read-only until the copy is over, and its files become downloadable one by one.
--wait returns once the copy is over. A failed restore is never resumed: delete
the new space and restore again. Restoring the same snapshot again under the same
title returns the space already restored.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		title, _ := cmd.Flags().GetString("title")
		wait, _ := cmd.Flags().GetBool("wait")
		opts, err := dataroomOptionsFromFlags(cmd.Flags())
		if err != nil {
			return err
		}

		ctx := cmd.Context()
		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		res, err := service.RestoreDataroomSnapshot(ctx, cfg, client, args[0], title, opts, spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}
		printWarnings(res.Warnings)

		// The space exists from here on: its ID is told before a wait that a
		// failed poll or a Ctrl-C may cut short.
		var waitErr error
		if wait && res.RestoreStatus == api.RestoreStatusRestoring {
			fmt.Fprintf(os.Stderr, "Storage space %s created, waiting for its files to be copied…\n", res.ID)
			s := ui.NewSpinner("Restoring…")
			s.Start()
			dr, err := service.WaitDataroomRestore(ctx, client, res.ID, restorePollInterval)
			s.Stop()
			if dr != nil {
				res.RestoreStatus = ""
				if dr.RestoreStatus != nil {
					res.RestoreStatus = *dr.RestoreStatus
				}
			}
			waitErr = err
		}
		if waitErr == nil && res.RestoreStatus == api.RestoreStatusFailed {
			waitErr = service.ErrRestoreFailed
		}

		if jsonOutput {
			out := dataroomRestoreJSON{
				ID: res.ID, Title: res.Title, SnapshotID: res.SnapshotID, SourceDataroomID: res.SourceDataroomID,
			}
			if res.RestoreStatus != "" {
				out.RestoreStatus = &res.RestoreStatus
			}
			if err := printJSON(out); err != nil {
				return err
			}

			return waitErr
		}
		switch res.RestoreStatus {
		case "":
			fmt.Printf("Storage space %s restored from snapshot %s.\n", res.ID, res.SnapshotID)
		case api.RestoreStatusRestoring:
			fmt.Printf("Storage space %s is being restored from snapshot %s.\n", res.ID, res.SnapshotID)
		default:
			fmt.Printf("Storage space %s: its restore from snapshot %s failed.\n", res.ID, res.SnapshotID)
		}
		fmt.Printf("Title: %s\n", ui.Escape(res.Title))
		if res.RestoreStatus == api.RestoreStatusRestoring {
			fmt.Println("Files are being copied in the background: the space is read-only until the copy is over.")
		}

		return waitErr
	},
}

func init() {
	dataroomSnapshotRmCmd.Flags().BoolP("yes", "y", false, "Skip confirmation prompt")
	dataroomSnapshotCreateCmd.Flags().String("expires", "",
		"Lifetime of the snapshot, 1 to 3650 days (e.g. 30d, 720h); none by default")

	dataroomSnapshotRestoreCmd.Flags().String("title", "", "Title of the new storage space")
	_ = dataroomSnapshotRestoreCmd.MarkFlagRequired("title")
	dataroomSnapshotRestoreCmd.Flags().Bool("wait", false, "Wait until the files are copied")
	addDataroomOptionFlags(dataroomSnapshotRestoreCmd.Flags())

	dataroomSnapshotCmd.AddCommand(
		dataroomSnapshotLsCmd, dataroomSnapshotCreateCmd, dataroomSnapshotInfoCmd,
		dataroomSnapshotRmCmd, dataroomSnapshotRestoreCmd,
	)
	dataroomCmd.AddCommand(dataroomSnapshotCmd)
}
