package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"filippo.io/age"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/ui"
)

// treeRules are the constraints of the platform on the names of a tree.
type treeRules struct {
	foldCase bool // names that differ only by case designate the same file
	windows  bool // reserved characters and device names
}

func platformTreeRules() treeRules {
	return treeRules{
		foldCase: runtime.GOOS == "windows" || runtime.GOOS == "darwin",
		windows:  runtime.GOOS == "windows",
	}
}

// key is what two names that designate the same file have in common.
func (r treeRules) key(name string) string {
	if !r.foldCase {
		return name
	}
	// Both ways: some letters have a common upper case only ("ſ" and "s").
	return strings.ToLower(strings.ToUpper(name))
}

// segment is the on-disk name of one component of a path chosen by the
// sender, never one that designates another directory, a device or an
// alternate data stream.
func (r treeRules) segment(name string) string {
	name = ui.FileName(name)
	if name == ".." {
		return "_"
	}
	if !r.windows {
		return name
	}
	name = strings.Map(func(c rune) rune {
		if strings.ContainsRune(`<>:"|?*\`, c) {
			return '_'
		}

		return c
	}, name)
	// Windows drops a final dot or space: "a." is "a", ".. " is "..".
	if last := len(name) - 1; name[last] == '.' || name[last] == ' ' {
		name = name[:last] + "_"
	}
	if isWindowsDevice(name) {
		name = "_" + name
	}

	return name
}

// isWindowsDevice reports whether Windows opens a device for name, whatever
// its extension ("NUL.txt").
func isWindowsDevice(name string) bool {
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	port, ok := strings.CutPrefix(stem, "COM")
	if !ok {
		port, ok = strings.CutPrefix(stem, "LPT")
	}
	if !ok {
		return false
	}
	switch port {
	case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
		return true
	}

	return false
}

// localTreeNames maps the decrypted names of the files of a transfer to
// distinct relative paths with "/" separators, each component sanitized. Two
// spellings of a folder that the platform does not tell apart become the first
// one. A file whose name is taken, by another file or by a folder, is suffixed
// ("a (2)") as localFileNames does.
func localTreeNames(names []string, rules treeRules) []string {
	taken := make(map[string]bool, len(names))
	folders := make(map[string]string) // key → path as first spelled
	dirs, bases := make([]string, len(names)), make([]string, len(names))

	// Folders first: a file gives way to a folder wherever it is in the list.
	for i, name := range names {
		var segments []string
		for s := range strings.SplitSeq(name, "/") {
			if s != "" && s != "." {
				segments = append(segments, rules.segment(s))
			}
		}
		if len(segments) == 0 {
			segments = []string{"_"}
		}
		last := len(segments) - 1
		bases[i] = segments[last]
		for _, s := range segments[:last] {
			dir := path.Join(dirs[i], s)
			key := rules.key(dir)
			if first, ok := folders[key]; ok {
				dir = first
			} else {
				folders[key] = dir
				taken[key] = true
			}
			dirs[i] = dir
		}
	}

	local := make([]string, len(names))
	for i, base := range bases {
		ext := path.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		local[i] = path.Join(dirs[i], base)
		for n := 2; taken[rules.key(local[i])]; n++ {
			local[i] = path.Join(dirs[i], fmt.Sprintf("%s (%d)%s", stem, n, ext))
		}
		taken[rules.key(local[i])] = true
	}

	return local
}

// treeFile is a file to write at name, a path of localTreeNames.
type treeFile struct {
	api.TransferFile
	name string
}

// downloadTree writes files under outputDir, which exists. Every access goes
// through an os.Root: a symbolic link found there never leads out of it.
// Nothing is downloaded when one of the files is already present. onFile is
// DownloadTransferParams.OnFile.
func downloadTree(
	ctx context.Context, client *api.Client, outputDir string, files []treeFile,
	identity *age.HybridIdentity, progress ProgressFn, onFile func(name string),
) error {
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return fmt.Errorf("opening output directory: %w", err)
	}
	defer root.Close() //nolint:errcheck

	for _, f := range files {
		if err := checkAbsent(root, f.name); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := downloadTreeFile(ctx, client, root, f, identity, progress); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		if onFile != nil {
			onFile(f.name)
		}
	}

	return nil
}

// checkAbsent refuses a name that exists in root, a dangling link included.
func checkAbsent(root *os.Root, name string) error {
	_, err := root.Lstat(name)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s", ErrFileExists, filepath.Join(root.Name(), name))
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}

	return fmt.Errorf("checking output file: %w", err)
}

// downloadTreeFile downloads f into a temporary file beside its destination,
// renamed once complete. The temporary name is random, since the transfer may
// itself hold a "name.part".
func downloadTreeFile(
	ctx context.Context, client *api.Client, root *os.Root, f treeFile,
	identity *age.HybridIdentity, progress ProgressFn,
) (retErr error) {
	dir := path.Dir(f.name)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	part := path.Join(dir, ".retyc-"+RandomLetters(12)+".part")
	out, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			_ = out.Close()
			_ = root.Remove(part)
		}
	}()

	var streamProgress ProgressFn
	if progress != nil {
		streamProgress = func(_ string, n int, total int64) { progress(f.name, n, total) }
	}
	if err := StreamDownloadChunks(ctx, out, f.OriginalSize, f.ChunkCount, identity, streamProgress,
		func(ctx context.Context, chunkID int) ([]byte, error) {
			return client.DownloadChunk(ctx, f.ID, chunkID)
		}); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("finalizing download: %w", err)
	}
	if err := checkAbsent(root, f.name); err != nil {
		return err
	}
	if err := root.Rename(part, f.name); err != nil {
		return fmt.Errorf("finalizing download: %w", err)
	}

	return nil
}
