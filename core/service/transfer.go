package service

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/crypto"
	"github.com/retyc/retyc-cli/core/diag"
)

// ListTransfers returns a page of the authenticated user's transfers.
// filter must be "sent" or "received".
func ListTransfers(ctx context.Context, client *api.Client, filter string, page int) (*ListTransfersResult, error) {
	result, err := client.ListTransfers(ctx, filter, page)
	if err != nil {
		return nil, fmt.Errorf("listing transfers: %w", err)
	}

	return &ListTransfersResult{
		Items: result.Items,
		Total: result.Total,
		Pages: result.Pages,
		Page:  result.Page,
	}, nil
}

// GetTransferInfo fetches and decrypts the full details of a transfer.
// reader is used to obtain the user's AGE key passphrase when not cached.
func GetTransferInfo(
	ctx context.Context, cfg *config.Config, client *api.Client, shareID string, reader PassphraseReader,
) (*TransferInfoResult, error) {
	type detailsRes struct {
		v   *api.TransferDetails
		err error
	}
	type keyRes struct {
		v   *api.UserKey
		err error
	}

	detailsCh := make(chan detailsRes, 1)
	keyCh := make(chan keyRes, 1)
	go func() { v, err := transferForCaller(ctx, client, shareID); detailsCh <- detailsRes{v, err} }()
	go func() { v, err := client.GetActiveKey(ctx); keyCh <- keyRes{v, err} }()

	dr := <-detailsCh
	kr := <-keyCh

	if dr.err != nil {
		return nil, fmt.Errorf("fetching transfer: %w", dr.err)
	}
	if kr.err != nil {
		return nil, fmt.Errorf("fetching encryption key: %w", kr.err)
	}

	result := &TransferInfoResult{Details: dr.v}

	if dr.v.SessionPrivateKeyEnc == nil || kr.v == nil {
		return result, nil
	}

	userIdentity, err := ResolveUserIdentity(ctx, cfg, kr.v, reader)
	if err != nil {
		return nil, err
	}

	sessionKeyStr, err := crypto.DecryptToString(*dr.v.SessionPrivateKeyEnc, userIdentity)
	if err != nil {
		return nil, fmt.Errorf("decrypting session key (key mismatch?): %w", err)
	}

	sessionIdentity, err := crypto.ParseIdentity(sessionKeyStr)
	if err != nil {
		return nil, fmt.Errorf("parsing session identity: %w", err)
	}

	if dr.v.MessageEnc != nil {
		msg, decErr := crypto.DecryptToString(*dr.v.MessageEnc, sessionIdentity)
		if decErr == nil {
			result.Message = msg
		}
	}

	for page := 1; ; page++ {
		filePage, err := client.ListFiles(ctx, shareID, page)
		if err != nil {
			return nil, fmt.Errorf("fetching files: %w", err)
		}
		for _, f := range filePage.Items {
			name, decErr := crypto.DecryptToString(f.NameEnc, sessionIdentity)
			if decErr != nil {
				name = "(encrypted)"
			}
			mimeType := ""
			if f.TypeEnc != "" {
				mimeType, _ = crypto.DecryptToString(f.TypeEnc, sessionIdentity)
			}
			result.Files = append(result.Files, TransferFileInfo{
				ID:         f.ID,
				Name:       name,
				MIMEType:   mimeType,
				Size:       f.OriginalSize,
				ChunkCount: f.ChunkCount,
			})
		}
		if page >= filePage.Pages {
			break
		}
	}

	return result, nil
}

// SendTransfer creates and uploads a new transfer.
// The passphrase (when needed) must be set in p.Passphrase or p.GeneratePassphrase
// must be true; no interactive prompt is performed.
// reader is used to obtain the user's AGE key passphrase.
// progress receives the name each file has in the transfer.
func SendTransfer(
	ctx context.Context, cfg *config.Config, client *api.Client,
	p SendTransferParams, reader PassphraseReader, progress ProgressFn,
) (result *SendTransferResult, err error) {
	sources, err := transferSources(p)
	if err != nil {
		return nil, err
	}

	userKey, err := client.GetActiveKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching encryption key: %w", err)
	}
	if userKey == nil {
		return nil, errors.New("no active encryption key - set up your key in the web interface first")
	}

	passphrase := p.Passphrase
	if p.GeneratePassphrase {
		passphrase, err = GenerateTransferPassphrase()
		if err != nil {
			return nil, fmt.Errorf("generating passphrase: %w", err)
		}
	}

	var titlePtr *string
	if p.Title != "" {
		titlePtr = &p.Title
	}

	// Without a passphrase only the recipients can open the transfer: it needs
	// some, and the API checks that each of them has a key (409
	// PASSPHRASE_REQUIRED otherwise). use_passphrase lets anyone with the link
	// fetch the encrypted files, so it is set only with a passphrase.
	needPassphrase := passphrase != ""
	if !needPassphrase && len(p.ToEmails) == 0 {
		return nil, errors.New("transfer passphrase required without recipients; it must be provided or generated")
	}

	share, err := client.CreateShare(ctx, p.ExpireSecs, titlePtr, needPassphrase, p.ToEmails)
	if err != nil {
		if api.ErrorCode(err) == api.CodePassphraseRequired {
			return nil, fmt.Errorf("transfer passphrase required: a recipient has no encryption key; "+
				"it must be provided or generated: %w", err)
		}

		return nil, fmt.Errorf("creating transfer: %w", err)
	}

	// Best-effort cleanup if anything fails after share creation.
	shareID := share.ID
	defer func() {
		if err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if delErr := client.ForceDeleteTransfer(cleanupCtx, shareID); delErr != nil {
				fmt.Fprintf(diag.Writer(),
					"warning: could not clean up pending transfer %s: %v\n", shareID, delErr)
			}
		}
	}()

	sessionIdentity, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generating session key: %w", err)
	}
	sessionPrivKey := sessionIdentity.String()
	sessionPubKey := sessionIdentity.Recipient().String()

	allPubKeys := append([]string{userKey.PublicKey}, share.PublicKeys...)
	sessionPrivKeyEnc, err := crypto.EncryptStringForKeys(sessionPrivKey, allPubKeys)
	if err != nil {
		return nil, fmt.Errorf("encrypting session key: %w", err)
	}

	var ephemeralPrivKeyEnc, ephemeralPubKey, sessionPrivKeyEncForPassphrase string
	if needPassphrase {
		ephemeralIdentity, genErr := crypto.GenerateKeyPair()
		if genErr != nil {
			return nil, fmt.Errorf("generating ephemeral key: %w", genErr)
		}
		ephPubKey := ephemeralIdentity.Recipient().String()
		ephPrivKey := ephemeralIdentity.String()

		enc, encErr := crypto.EncryptWithPassphrase([]byte(ephPrivKey), passphrase)
		if encErr != nil {
			return nil, fmt.Errorf("encrypting ephemeral key: %w", encErr)
		}
		sesEnc, encErr := crypto.EncryptStringForKeys(sessionPrivKey, []string{ephPubKey})
		if encErr != nil {
			return nil, fmt.Errorf("encrypting session key for passphrase: %w", encErr)
		}
		ephemeralPrivKeyEnc = enc
		ephemeralPubKey = ephPubKey
		sessionPrivKeyEncForPassphrase = sesEnc
	}

	for _, src := range sources {
		if uploadErr := uploadTransferFile(ctx, client, share.ID, src, sessionPubKey, progress); uploadErr != nil {
			return nil, fmt.Errorf("%s: %w", src.Name, uploadErr)
		}
	}

	var messageEnc *string
	if p.Message != "" {
		enc, encErr := crypto.EncryptStringForKeys(p.Message, []string{sessionPubKey})
		if encErr != nil {
			return nil, fmt.Errorf("encrypting message: %w", encErr)
		}
		messageEnc = &enc
	}

	req := api.CompleteTransferRequest{
		SessionPrivateKeyEnc: sessionPrivKeyEnc,
		SessionPublicKey:     sessionPubKey,
		MessageEnc:           messageEnc,
	}
	if needPassphrase {
		req.EphemeralPrivateKeyEnc = &ephemeralPrivKeyEnc
		req.EphemeralPublicKey = &ephemeralPubKey
		req.SessionPrivateKeyEncForPassphrase = &sessionPrivKeyEncForPassphrase
	}
	if err = client.CompleteTransfer(ctx, share.ID, req); err != nil {
		return nil, fmt.Errorf("completing transfer: %w", err)
	}

	out := &SendTransferResult{
		ID:         share.ID,
		WebURL:     share.WebURL,
		Passphrase: passphrase,
	}
	if out.WebURL == "" {
		if details, detErr := client.GetTransferDetails(ctx, share.ID); detErr == nil {
			out.WebURL = details.WebURL
		}
	}

	return out, nil
}

// transferForCaller reads a transfer as its owner (GET /share/{id}/details)
// or, when that route refuses the caller, as a recipient (GET /share/{id}),
// which has neither the recipients nor the dates of the details.
func transferForCaller(ctx context.Context, client *api.Client, shareID string) (*api.TransferDetails, error) {
	details, err := client.GetTransferDetails(ctx, shareID)
	if err == nil || !isShareForbidden(err) {
		return details, err
	}

	return client.GetTransfer(ctx, shareID)
}

// isShareForbidden reports whether err is the 403 of a transfer route the
// caller may not use: CodeShareForbidden, or a bare 403 from an API that
// sends no code.
func isShareForbidden(err error) bool {
	httpErr, ok := errors.AsType[*api.HTTPError](err)
	if !ok || httpErr.Status != http.StatusForbidden {
		return false
	}

	return httpErr.Code == "" || httpErr.Code == api.CodeShareForbidden
}

// DownloadTransfer downloads and decrypts all files from a transfer into outputDir.
// reader is used to obtain the user's AGE key passphrase when not cached.
// Set p.Passphrase when the user has no key for this transfer (passphrase path).
func DownloadTransfer(
	ctx context.Context, cfg *config.Config, client *api.Client,
	p DownloadTransferParams, reader PassphraseReader, progress ProgressFn,
) (*DownloadTransferResult, error) {
	type detailsRes struct {
		v   *api.TransferDetails
		err error
	}
	type keyRes struct {
		v   *api.UserKey
		err error
	}

	detailsCh := make(chan detailsRes, 1)
	keyCh := make(chan keyRes, 1)
	go func() { v, err := client.GetTransfer(ctx, p.ShareID); detailsCh <- detailsRes{v, err} }()
	go func() { v, err := client.GetActiveKey(ctx); keyCh <- keyRes{v, err} }()

	dr := <-detailsCh
	kr := <-keyCh

	if dr.err != nil {
		return nil, fmt.Errorf("fetching transfer: %w", dr.err)
	}
	if kr.err != nil {
		return nil, fmt.Errorf("fetching encryption key: %w", kr.err)
	}

	details := dr.v

	if details.SessionPrivateKeyEnc == nil && details.SessionPrivateKeyEncForPassphrase == nil {
		return nil, errors.New("transfer not yet completed - no encrypted content available")
	}

	var sessionIdentity *age.HybridIdentity

	if kr.v != nil && details.SessionPrivateKeyEnc != nil {
		userIdentity, err := ResolveUserIdentity(ctx, cfg, kr.v, reader)
		if err != nil {
			return nil, err
		}
		sessionPrivKey, err := crypto.DecryptToString(*details.SessionPrivateKeyEnc, userIdentity)
		if err != nil {
			return nil, fmt.Errorf("decrypting session key (key mismatch?): %w", err)
		}
		si, err := crypto.ParseIdentity(sessionPrivKey)
		if err != nil {
			return nil, fmt.Errorf("parsing session identity: %w", err)
		}
		sessionIdentity = si
	} else {
		if details.EphemeralPrivateKeyEnc == nil || details.SessionPrivateKeyEncForPassphrase == nil {
			return nil, errors.New("no decryption path available - neither user key nor passphrase data found")
		}
		if p.Passphrase == "" {
			return nil, errors.New("transfer passphrase required but not provided")
		}
		ephPrivKey, err := decryptKeyWithPassphrase(ctx, "transfer", *details.EphemeralPrivateKeyEnc, p.Passphrase)
		if err != nil {
			return nil, errors.New("wrong transfer passphrase")
		}
		ephIdentity, err := crypto.ParseIdentity(ephPrivKey)
		if err != nil {
			return nil, fmt.Errorf("parsing ephemeral identity: %w", err)
		}
		sessionPrivKey, err := crypto.DecryptToString(*details.SessionPrivateKeyEncForPassphrase, ephIdentity)
		if err != nil {
			return nil, fmt.Errorf("decrypting session key: %w", err)
		}
		si, err := crypto.ParseIdentity(sessionPrivKey)
		if err != nil {
			return nil, fmt.Errorf("parsing session identity: %w", err)
		}
		sessionIdentity = si
	}

	var allFiles []api.TransferFile
	for page := 1; ; page++ {
		pg, err := client.ListFiles(ctx, p.ShareID, page)
		if err != nil {
			return nil, fmt.Errorf("listing files: %w", err)
		}
		allFiles = append(allFiles, pg.Items...)
		if page >= pg.Pages {
			break
		}
	}
	if len(allFiles) == 0 {
		return nil, errors.New("no files in this transfer")
	}

	type decryptedFile struct {
		api.TransferFile
		name string
	}
	decFiles := make([]decryptedFile, 0, len(allFiles))
	for _, f := range allFiles {
		name, err := crypto.DecryptToString(f.NameEnc, sessionIdentity)
		if err != nil {
			name = f.ID
		}
		decFiles = append(decFiles, decryptedFile{f, name})
	}

	outputDir := p.OutputDir
	if outputDir == "" {
		outputDir = "transfer-" + RandomLetters(8)
	}

	names := make([]string, len(decFiles))
	for i, f := range decFiles {
		names[i] = f.name
	}
	if p.KeepTree {
		localNames := localTreeNames(names, platformTreeRules())
		files := make([]treeFile, len(decFiles))
		for i, f := range decFiles {
			files[i] = treeFile{f.TransferFile, localNames[i]}
		}
		if err := os.MkdirAll(outputDir, 0o700); err != nil {
			return nil, fmt.Errorf("creating output directory: %w", err)
		}
		if err := downloadTree(ctx, client, outputDir, files, sessionIdentity, progress); err != nil {
			return nil, err
		}

		return &DownloadTransferResult{OutputDir: outputDir, Files: localNames}, nil
	}
	localNames := localFileNames(names)

	if _, err := os.Stat(outputDir); err == nil {
		for _, local := range localNames {
			dest := filepath.Join(outputDir, local)
			if _, err := os.Stat(dest); err == nil {
				return nil, fmt.Errorf("file already exists: %s", dest)
			}
		}
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating output directory: %w", err)
	}

	var downloadedFiles []string
	for i, f := range decFiles {
		if err := DownloadChunks(ctx, outputDir, localNames[i], f.OriginalSize, f.ChunkCount, sessionIdentity, progress,
			func(ctx context.Context, chunkID int) ([]byte, error) {
				return client.DownloadChunk(ctx, f.ID, chunkID)
			}); err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		downloadedFiles = append(downloadedFiles, localNames[i])
	}

	return &DownloadTransferResult{
		OutputDir: outputDir,
		Files:     downloadedFiles,
	}, nil
}

// DisableTransfer soft-deletes a transfer by its ID.
func DisableTransfer(ctx context.Context, client *api.Client, shareID string) error {
	if err := client.DisableTransfer(ctx, shareID); err != nil {
		return fmt.Errorf("disabling transfer: %w", err)
	}

	return nil
}

// EnableTransfer re-enables a previously disabled transfer.
func EnableTransfer(ctx context.Context, client *api.Client, shareID string) error {
	if err := client.EnableTransfer(ctx, shareID); err != nil {
		return fmt.Errorf("enabling transfer: %w", err)
	}

	return nil
}

// transferSources returns the files of p, FilePaths first, each with the name
// it has in the transfer. Only the names chosen by the caller are checked: the
// base of a local path may hold a backslash on Unix.
func transferSources(p SendTransferParams) ([]TransferSource, error) {
	sources := make([]TransferSource, 0, len(p.FilePaths)+len(p.Sources))
	for _, path := range p.FilePaths {
		sources = append(sources, TransferSource{Path: path, Name: filepath.Base(path)})
	}
	for _, src := range p.Sources {
		if src.Name == "" {
			src.Name = filepath.Base(src.Path)
		} else if err := checkTransferName(src.Name); err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}

	return sources, nil
}

// checkTransferName refuses a name that is not a clean relative path with "/"
// separators on every platform, whichever one the recipient uses.
func checkTransferName(name string) error {
	if strings.Contains(name, `\`) {
		return fmt.Errorf("invalid file name %q: backslash not allowed", name)
	}
	if len(name) >= 2 && name[1] == ':' && ('a' <= name[0]|0x20 && name[0]|0x20 <= 'z') {
		return fmt.Errorf("invalid file name %q: drive letter not allowed", name)
	}
	for segment := range strings.SplitSeq(name, "/") {
		switch segment {
		case "", ".", "..":
			return fmt.Errorf("invalid file name %q: not a clean relative path", name)
		}
	}

	return nil
}

// uploadTransferFile encrypts and uploads a single file in chunks to shareID,
// under src.Name.
func uploadTransferFile(
	ctx context.Context, client *api.Client, shareID string, src TransferSource, sessionPubKey string,
	progress ProgressFn,
) error {
	f, err := os.Open(src.Path)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck

	info, err := f.Stat()
	if err != nil {
		return err
	}

	mimeType := mime.TypeByExtension(filepath.Ext(src.Name))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	nameEnc, err := crypto.EncryptStringForKeys(src.Name, []string{sessionPubKey})
	if err != nil {
		return fmt.Errorf("encrypting filename: %w", err)
	}
	typeEnc, err := crypto.EncryptStringForKeys(mimeType, []string{sessionPubKey})
	if err != nil {
		return fmt.Errorf("encrypting MIME type: %w", err)
	}

	fileModel, err := client.CreateFile(ctx, shareID, nameEnc, typeEnc, info.Size())
	if err != nil {
		return fmt.Errorf("registering file: %w", err)
	}

	return UploadChunks(ctx, f, info.Size(), src.Name, sessionPubKey, progress,
		func(ctx context.Context, chunkID int, data []byte) error {
			return client.UploadChunk(ctx, fileModel.ID, chunkID, data)
		})
}

// GenerateTransferPassphrase returns a random transfer passphrase in the format
// of the web app, such as "k7Qm-x2Ph-9tRw-c4Ns-Ha3e": 20 characters drawn
// uniformly out of 56 (about 116 bits), without those that look alike (0/O,
// 1/l/I) since the recipient may have to type it.
func GenerateTransferPassphrase() (string, error) {
	const (
		chars       = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
		groups      = 5
		groupLength = 4
	)
	bound := big.NewInt(int64(len(chars)))
	result := make([]byte, 0, groups*(groupLength+1)-1)

	for i := range groups * groupLength {
		if i > 0 && i%groupLength == 0 {
			result = append(result, '-')
		}
		n, err := cryptorand.Int(cryptorand.Reader, bound)
		if err != nil {
			return "", err
		}
		result = append(result, chars[n.Int64()])
	}

	return string(result), nil
}

// RandomLetters returns a string of n random lowercase ASCII letters.
// Uses crypto/rand.Int to avoid modular bias.
func RandomLetters(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	bound := big.NewInt(int64(len(letters)))
	b := make([]byte, n)

	for i := range b {
		idx, err := cryptorand.Int(cryptorand.Reader, bound)
		if err != nil {
			b[i] = 'a' // unreachable in practice

			continue
		}
		b[i] = letters[idx.Int64()]
	}

	return string(b)
}
