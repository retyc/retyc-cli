package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/service"
	"github.com/retyc/retyc-cli/core/ui"
)

var dataroomCmd = &cobra.Command{
	Use:     "space",
	Aliases: []string{"dataroom"},
	Short:   "Manage storage spaces (end-to-end encrypted shared storage)",
}

var dataroomUserCmd = &cobra.Command{
	Use:   "user",
	Short: "Manage the members of a storage space",
}

// — dataroom ls ——————————————————————————————————————————————————————————————

var dataroomLsCmd = &cobra.Command{
	Use:   "ls [retyc://space_id[/path]]",
	Short: "List your storage spaces, or the files at a path of one",
	Args:  cobra.RangeArgs(0, 1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		if len(args) == 0 {
			_, client, err := newAPIClient(ctx)
			if err != nil {
				return err
			}
			s := ui.NewSpinner()
			s.Start()
			result, err := service.ListDatarooms(ctx, client)
			s.Stop()
			if err != nil {
				return err
			}
			if jsonOutput {
				return printJSON(newItemsJSON(result.Items))
			}
			if len(result.Items) == 0 {
				fmt.Println("No storage spaces found.")

				return nil
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "SPACE ID\tTITLE\tROLE\tCREATED")
			for _, dr := range result.Items {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
					dr.ID,
					ui.Escape(dr.Title),
					dr.Role,
					dr.CreatedAt.Format("2006-01-02 15:04"),
				)
			}
			_ = w.Flush()

			return nil
		}

		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		nodes, err := service.ListNodes(ctx, cfg, client, args[0], spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(newItemsJSON(newDataroomNodesJSON(nodes)))
		}

		if len(nodes) == 0 {
			fmt.Println("No matching nodes.")

			return nil
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "TYPE\tNAME\tSIZE")
		for _, n := range nodes {
			switch n.Type {
			case "dir":
				fmt.Fprintf(w, "DIR\t%s\t\n", ui.Escape(n.Name))
			case "symlink":
				fmt.Fprintf(w, "LINK\t%s -> %s\t\n", ui.Escape(n.Name), ui.Escape(n.Target()))
			default:
				fmt.Fprintf(w, "FILE\t%s\t%s\n", ui.Escape(n.Name), ui.FormatSize(n.Size))
			}
		}
		_ = w.Flush()

		return nil
	},
}

// — dataroom create ——————————————————————————————————————————————————————————

var dataroomCreateCmd = &cobra.Command{
	Use:   "create --title <title> [--versioning=false] [--storage-capacity SIZE]",
	Short: "Create a new storage space",
	RunE: func(cmd *cobra.Command, args []string) error {
		title, _ := cmd.Flags().GetString("title")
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
		result, err := service.CreateDataroom(ctx, cfg, client, title, opts, spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}
		printWarnings(result.Warnings)

		if jsonOutput {
			return printJSON(dataroomCreateJSON{ID: result.ID, Title: result.Title})
		}
		fmt.Printf("Storage space %s created.\n", result.ID)
		if result.Title != "" {
			fmt.Printf("Title: %s\n", ui.Escape(result.Title))
		}

		return nil
	},
}

// — dataroom set —————————————————————————————————————————————————————————————

var dataroomSetCmd = &cobra.Command{
	Use:   "set <space_id|retyc://space_id> [--title T] [--versioning=true|false] [--storage-capacity SIZE]",
	Short: "Change a storage space's title, versioning or storage capacity (only the flags you set are sent)",
	Long: `Change a storage space's title, versioning or storage capacity. Only the flags you set are sent.

--versioning=false keeps one complete version per file: nothing is purged at once,
but the next completed upload of a file deletes its older versions.

--storage-capacity reserves space on the owner's plan (binary units: 50G = 50GiB =
50×1024³ bytes). A reservation can only be enlarged, never shrunk.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		dataroomID, err := dataroomIDArg(args[0])
		if err != nil {
			return err
		}
		var update api.DataroomUpdate
		if cmd.Flags().Changed("title") {
			title, _ := cmd.Flags().GetString("title")
			update.Title = &title
		}
		if update.DataroomOptions, err = dataroomOptionsFromFlags(cmd.Flags()); err != nil {
			return err
		}
		if update.Title == nil && update.VersioningEnabled == nil && update.StorageCapacity == nil {
			return errors.New("nothing to update: set at least one of --title, --versioning, --storage-capacity")
		}
		if update.VersioningEnabled != nil && !*update.VersioningEnabled {
			yes, _ := cmd.Flags().GetBool("yes")
			ok, err := confirm("Disable versioning? The next completed upload of each file deletes its older versions.", yes)
			if err != nil {
				return err
			}
			if !ok {
				fmt.Fprintln(os.Stderr, "Aborted.")

				return nil
			}
		}

		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		s := ui.NewSpinner()
		s.Start()
		dr, err := service.UpdateDataroom(ctx, client, dataroomID, update)
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(dr)
		}
		fmt.Printf("Storage space %s updated.\n", dr.ID)
		fmt.Printf("Title: %s\n", ui.Escape(dr.Title))
		if dr.Versioning() {
			fmt.Println("Versioning: enabled")
		} else {
			fmt.Println("Versioning: disabled")
		}
		if dr.StorageCapacity != nil {
			fmt.Printf("Storage capacity: %s\n", ui.FormatSize(*dr.StorageCapacity))
		} else {
			fmt.Println("Storage capacity: none (counts against the owner's plan)")
		}

		return nil
	},
}

// addDataroomOptionFlags registers the dataroom settings shared by create and set.
func addDataroomOptionFlags(flags *pflag.FlagSet) {
	// Only read when set: no default shown, so set does not suggest it turns versioning on.
	flags.Bool("versioning", false, "Keep every version of a file; --versioning=false keeps one complete version per file")
	flags.String("storage-capacity", "", "Storage reserved on the owner's plan, binary units (e.g. 50G, 50GiB, 1.5TiB)")
}

// dataroomOptionsFromFlags returns the dataroom settings whose flags were set.
func dataroomOptionsFromFlags(flags *pflag.FlagSet) (api.DataroomOptions, error) {
	var opts api.DataroomOptions
	if flags.Changed("versioning") {
		v, _ := flags.GetBool("versioning")
		opts.VersioningEnabled = &v
	}
	if flags.Changed("storage-capacity") {
		raw, _ := flags.GetString("storage-capacity")
		size, err := ui.ParseSize(raw)
		if err != nil {
			return opts, fmt.Errorf("--storage-capacity: %w", err)
		}
		opts.StorageCapacity = &size
	}

	return opts, nil
}

// dataroomIDArg accepts a bare dataroom ID or its root URI retyc://<id>.
func dataroomIDArg(arg string) (string, error) {
	if !strings.HasPrefix(arg, "retyc://") {
		return arg, nil
	}
	uri, err := service.ParseRetycURI(arg)
	if err != nil {
		return "", err
	}
	if !uri.IsRoot() {
		return "", fmt.Errorf("%q names a path, expected a storage space (retyc://<id>)", arg)
	}

	return uri.DataroomID, nil
}

// — dataroom info ————————————————————————————————————————————————————————————

var dataroomInfoCmd = &cobra.Command{
	Use:   "info <space_id>",
	Short: "Show storage space details, stats and members",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		info, err := service.GetDataroomInfo(ctx, client, args[0])
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(dataroomInfoJSON{
				Dataroom: info.Dataroom, Stats: info.Stats, Users: nonNil(info.Users),
			})
		}
		fmt.Printf("ID:      %s\n", info.Dataroom.ID)
		fmt.Printf("Title:   %s\n", ui.Escape(info.Dataroom.Title))
		fmt.Printf("Created: %s\n", info.Dataroom.CreatedAt.Format("2006-01-02 15:04"))
		if info.Dataroom.VersioningEnabled != nil {
			versioning := "enabled"
			if !info.Dataroom.Versioning() {
				versioning = "disabled (each upload replaces the previous version)"
			}
			fmt.Printf("Versioning: %s\n", versioning)
		}
		if dr := info.Dataroom; dr.SourceSnapshotID != nil {
			restore := "done"
			if dr.RestoreStatus != nil {
				restore = *dr.RestoreStatus
			}
			fmt.Printf("Restored from snapshot: %s (%s)\n", *dr.SourceSnapshotID, restore)
		}
		if n := info.Dataroom.SnapshotsCount; n != nil {
			fmt.Printf("Snapshots: %d", *n)
			if e := info.Dataroom.SnapshotsEnabled; e != nil && !*e {
				fmt.Print(" (not in the owner's plan)")
			}
			fmt.Println()
		}

		if info.Stats != nil {
			fmt.Printf("\nFiles:   %d · %s (encrypted)\n", info.Stats.FilesCount, ui.FormatSize(info.Stats.FilesEncryptedSize))
			printStorage(info.Stats)
		}

		if len(info.Users) > 0 {
			fmt.Println("\nUsers:")
			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "  EMAIL\tROLE\tUSER ID")
			for _, u := range info.Users {
				fmt.Fprintf(w, "  %s\t%s\t%s\n", ui.Escape(u.UserEmail), u.Role, u.UserID)
			}
			_ = w.Flush()
		}

		return nil
	},
}

// printStorage prints the storage line of dataroom info: the reserved
// capacity and what is left of it, or the usage against the owner's plan.
// An API that reports no storage counters prints nothing.
func printStorage(stats *api.DataroomStats) {
	switch {
	case stats.StorageUsed == nil:
	case stats.StorageCapacity != nil:
		fmt.Printf("Storage: %s used of %s reserved · %s free\n",
			ui.FormatSize(*stats.StorageUsed), ui.FormatSize(*stats.StorageCapacity), ui.FormatSize(stats.StorageFree))
	default:
		fmt.Printf("Storage: %s used · %s free on the owner's plan\n",
			ui.FormatSize(*stats.StorageUsed), ui.FormatSize(stats.StorageFree))
	}
}

// — dataroom user add ————————————————————————————————————————————————————————

var dataroomUserAddCmd = &cobra.Command{
	Use:   "add <space_id> <email>",
	Short: "Add a user to a storage space",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		drID := args[0]
		email := args[1]
		role, _ := cmd.Flags().GetString("role")

		ctx := cmd.Context()
		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		err = service.AddDataroomUser(ctx, cfg, client, drID, email, role, spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				DataroomID string `json:"dataroom_id"`
				Email      string `json:"email"`
				Role       string `json:"role"`
			}{drID, email, role})
		}
		fmt.Printf("Added %s with role %s.\n", email, role)

		return nil
	},
}

// — dataroom user rm —————————————————————————————————————————————————————————

var dataroomUserRmCmd = &cobra.Command{
	Use:   "rm <space_id> <user_id>",
	Short: "Remove a user from a storage space",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		drID := args[0]
		userID := args[1]

		ctx := cmd.Context()
		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		err = service.RemoveDataroomUser(ctx, cfg, client, drID, userID, spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				DataroomID string `json:"dataroom_id"`
				UserID     string `json:"user_id"`
				Status     string `json:"status"`
			}{drID, userID, "removed"})
		}
		fmt.Printf("User %s removed.\n", userID)

		return nil
	},
}

// — dataroom user chown ——————————————————————————————————————————————————————

var dataroomUserChownCmd = &cobra.Command{
	Use:   "chown <space_id> <user_id|email>",
	Short: "Transfer the ownership of a storage space to an admin member",
	Long: `Transfer the ownership of a storage space to a member who is already admin of it.
You become admin and cannot take the ownership back yourself. The space
then counts against the new owner's plan (space count and storage).`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		drID := args[0]

		ctx := cmd.Context()
		_, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}
		owner, err := service.ResolveNewDataroomOwner(ctx, client, drID, args[1])
		if err != nil {
			return err
		}

		yes, _ := cmd.Flags().GetBool("yes")
		ok, err := confirm(fmt.Sprintf("Transfer the ownership of storage space %s to %s? You will become admin.",
			drID, ui.Escape(owner.UserEmail)), yes)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Aborted.")

			return nil
		}

		s := ui.NewSpinner()
		s.Start()
		err = service.TransferDataroomOwnership(ctx, client, drID, owner.UserID)
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				DataroomID string `json:"dataroom_id"`
				OwnerID    string `json:"owner_id"`
				OwnerEmail string `json:"owner_email"`
			}{drID, owner.UserID, owner.UserEmail})
		}
		fmt.Printf("Storage space %s ownership transferred to %s.\n", drID, ui.Escape(owner.UserEmail))

		return nil
	},
}

// — dataroom cp ——————————————————————————————————————————————————————————————

// dataroomCopyRemote copies one file between two paths of the same dataroom
// on the server: the chunks are duplicated by the storage, nothing is
// downloaded. The command waits for the copy to be sealed.
func dataroomCopyRemote(ctx context.Context, srcURI, dstURI string) error {
	cfg, client, err := newAPIClient(ctx)
	if err != nil {
		return err
	}
	s := ui.NewSpinner("Copying on the server…")
	s.Start()
	node, err := service.CopyDataroomNode(ctx, cfg, client, srcURI, dstURI, spinnerReader(s))
	s.Stop()
	if err != nil {
		return err
	}
	if jsonOutput {
		return printJSON(newDataroomNodesJSON([]service.DataroomNodeInfo{node})[0])
	}
	fmt.Printf("Copied %s → %s (%s, id: %s)\n", srcURI, dstURI, ui.FormatSize(node.Size), node.ID)

	return nil
}

var dataroomCpCmd = &cobra.Command{
	Use: "cp <src...> <dst>",
	Short: "Copy files to, from or within a storage space (local→retyc:// uploads, retyc://→local downloads, " +
		"retyc://→retyc:// copies on the server)",
	Args: cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		yes, _ := cmd.Flags().GetBool("yes")

		dst := args[len(args)-1]
		srcs := args[:len(args)-1]

		_, dstErr := service.ParseRetycURI(dst)
		_, srcErr := service.ParseRetycURI(srcs[0])

		switch {
		case dstErr == nil && srcErr == nil:
			if len(srcs) > 1 {
				return errors.New("only one remote source is supported for a server-side copy")
			}

			return dataroomCopyRemote(cmd.Context(), srcs[0], dst)
		case dstErr != nil && srcErr != nil:
			return errors.New("either source or destination must be a retyc:// URI")
		case dstErr == nil:
			return dataroomUpload(cmd.Context(), srcs, dst, yes)
		default:
			if len(srcs) > 1 {
				return errors.New("only one remote source is supported for download")
			}

			return dataroomDownload(cmd.Context(), srcs[0], dst)
		}
	},
}

func dataroomUpload(ctx context.Context, localPaths []string, dstURI string, yes bool) error {
	type statEntry struct {
		path  string
		name  string
		size  int64
		isDir bool
	}

	var entries []statEntry
	var totalSize int64
	for _, p := range localPaths {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		size := info.Size()
		if info.IsDir() {
			size = 0
			if walkErr := filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				fi, err := d.Info()
				if err != nil {
					return err
				}
				size += fi.Size()

				return nil
			}); walkErr != nil {
				return fmt.Errorf("scanning %s: %w", p, walkErr)
			}
		}
		entries = append(entries, statEntry{path: p, name: info.Name(), size: size, isDir: info.IsDir()})
		totalSize += size
	}

	if !yes {
		if jsonOutput {
			return errJSONNeedsYes
		}
		const lineWidth = 44
		fmt.Fprintln(os.Stderr)
		for _, e := range entries {
			displayName := e.name
			if e.isDir {
				displayName = e.name + "/"
			}
			runes := []rune(displayName)
			if len(runes) > lineWidth-10 {
				displayName = string(runes[:lineWidth-13]) + "…"
			}
			fmt.Fprintf(os.Stderr, "  %-*s  %s\n", lineWidth-10, displayName, ui.FormatSize(e.size))
		}
		fmt.Fprintf(os.Stderr, "  %s\n", strings.Repeat("─", lineWidth))
		var dirCount, fileCount int
		for _, e := range entries {
			if e.isDir {
				dirCount++
			} else {
				fileCount++
			}
		}
		var labelParts []string
		if dirCount == 1 {
			labelParts = append(labelParts, "1 folder")
		} else if dirCount > 1 {
			labelParts = append(labelParts, fmt.Sprintf("%d folders", dirCount))
		}
		if fileCount == 1 {
			labelParts = append(labelParts, "1 file")
		} else if fileCount > 1 {
			labelParts = append(labelParts, fmt.Sprintf("%d files", fileCount))
		}
		fmt.Fprintf(os.Stderr, "  %-*s  %s\n", lineWidth-10, strings.Join(labelParts, ", "), ui.FormatSize(totalSize))
		fmt.Fprintln(os.Stderr)
		fmt.Fprintf(os.Stderr, "  Destination:  %s\n", dstURI)
		fmt.Fprintln(os.Stderr)
		ok, err := confirm("Proceed?", false)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Aborted.")

			return nil
		}
	}

	cfg, client, err := newAPIClient(ctx)
	if err != nil {
		return err
	}

	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		select {
		case <-sigCh:
			fmt.Fprintln(os.Stderr, "\nUpload interrupted.")
			cancelUpload()
		case <-uploadCtx.Done():
		}
	}()

	bars := make(map[string]*progressbar.ProgressBar)

	if err := service.UploadToDataroom(
		uploadCtx, cfg, client, localPaths, dstURI, readKeyPassphrase, cliProgressFn(bars),
	); err != nil {
		return err
	}

	if jsonOutput {
		// UploadToDataroom reports no per-node result, so only completion is reported.
		return printJSON(struct {
			Uploaded    bool     `json:"uploaded"`
			Sources     []string `json:"sources"`
			Destination string   `json:"destination"`
		}{true, localPaths, dstURI})
	}

	return nil
}

func dataroomDownload(ctx context.Context, srcURI, localDst string) error {
	cfg, client, err := newAPIClient(ctx)
	if err != nil {
		return err
	}

	bars := make(map[string]*progressbar.ProgressBar)

	files, err := service.DownloadFromDataroom(
		ctx, cfg, client, srcURI, localDst, readKeyPassphrase, cliProgressFn(bars),
	)
	if err != nil {
		return err
	}

	if jsonOutput {
		return printJSON(downloadJSON{OutputDir: localDst, Files: nonNil(files)})
	}
	fmt.Fprintf(os.Stderr, "\nDownloaded %d file(s) to %s/\n", len(files), localDst)

	return nil
}

// — dataroom mv ——————————————————————————————————————————————————————————————

var dataroomMvCmd = &cobra.Command{
	Use:   "mv <retyc://src_path> <retyc://dst_path>",
	Short: "Move or rename a node within a storage space",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		err = service.MoveDataroomNode(ctx, cfg, client, args[0], args[1], spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				Source      string `json:"source"`
				Destination string `json:"destination"`
			}{args[0], args[1]})
		}
		fmt.Printf("Moved %s → %s\n", args[0], args[1])

		return nil
	},
}

// — dataroom rm ——————————————————————————————————————————————————————————————

var dataroomRmCmd = &cobra.Command{
	Use:   "rm <retyc://path>",
	Short: "Delete a node, or the whole storage space when path is omitted (retyc://id)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		yes, _ := cmd.Flags().GetBool("yes")
		uri := args[0]

		ctx := cmd.Context()

		// Parse URI to decide confirmation message.
		parsed, err := service.ParseRetycURI(uri)
		if err != nil {
			return err
		}

		prompt := fmt.Sprintf("Delete %s?", uri)
		if parsed.IsRoot() {
			prompt = fmt.Sprintf("Delete storage space %s and all its contents?", parsed.DataroomID)
		}
		ok, err := confirm(prompt, yes)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Aborted.")

			return nil
		}

		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		count, err := service.DeleteDataroomNode(ctx, cfg, client, uri, spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				DataroomID   string `json:"dataroom_id"`
				URI          string `json:"uri"`
				DeletedCount int    `json:"deleted_count"`
			}{parsed.DataroomID, uri, count})
		}

		if parsed.IsRoot() {
			fmt.Printf("Storage space %s deleted.\n", parsed.DataroomID)
		} else if count > 1 {
			fmt.Printf("Deleted %d node(s).\n", count)
		} else {
			fmt.Printf("Deleted %s\n", uri)
		}

		return nil
	},
}

// — dataroom mkdir ———————————————————————————————————————————————————————————

var dataroomMkdirCmd = &cobra.Command{
	Use:   "mkdir <retyc://path>",
	Short: "Create a folder in a storage space",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		cfg, client, err := newAPIClient(ctx)
		if err != nil {
			return err
		}

		s := ui.NewSpinner()
		s.Start()
		nodeID, err := service.MkdirDataroom(ctx, cfg, client, args[0], spinnerReader(s))
		s.Stop()
		if err != nil {
			return err
		}

		if jsonOutput {
			return printJSON(struct {
				NodeID string `json:"node_id"`
				URI    string `json:"uri"`
			}{nodeID, args[0]})
		}
		fmt.Printf("Created %s (id: %s)\n", args[0], nodeID)

		return nil
	},
}

// — init ——————————————————————————————————————————————————————————————————————

func init() {
	dataroomCreateCmd.Flags().String("title", "", "Title of the storage space")
	_ = dataroomCreateCmd.MarkFlagRequired("title")
	addDataroomOptionFlags(dataroomCreateCmd.Flags())

	dataroomSetCmd.Flags().String("title", "", "New title of the storage space")
	addDataroomOptionFlags(dataroomSetCmd.Flags())
	dataroomSetCmd.Flags().BoolP("yes", "y", false, "Skip the confirmation when disabling versioning")

	dataroomUserAddCmd.Flags().String("role", "viewer", "Role: viewer, editor, or admin")

	dataroomCpCmd.Flags().BoolP("yes", "y", false, "Skip confirmation prompt")

	dataroomRmCmd.Flags().BoolP("yes", "y", false, "Skip confirmation prompt")

	dataroomUserCmd.AddCommand(dataroomUserAddCmd)
	dataroomUserCmd.AddCommand(dataroomUserRmCmd)
	dataroomUserChownCmd.Flags().BoolP("yes", "y", false, "Skip confirmation prompt")
	dataroomUserCmd.AddCommand(dataroomUserChownCmd)

	dataroomCmd.AddCommand(dataroomLsCmd)
	dataroomCmd.AddCommand(dataroomCreateCmd)
	dataroomCmd.AddCommand(dataroomInfoCmd)
	dataroomCmd.AddCommand(dataroomSetCmd)
	dataroomCmd.AddCommand(dataroomCpCmd)
	dataroomCmd.AddCommand(dataroomMvCmd)
	dataroomCmd.AddCommand(dataroomRmCmd)
	dataroomCmd.AddCommand(dataroomMkdirCmd)
	dataroomCmd.AddCommand(dataroomUserCmd)

	rootCmd.AddCommand(dataroomCmd)
}
