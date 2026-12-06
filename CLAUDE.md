# CLAUDE.md — retyc-cli

Go CLI for the RETYC platform. Modules: `github.com/retyc/retyc-cli` (the CLI, `.`) and
`github.com/retyc/retyc-cli/core` (`core/`, `replace`d by `./core` in the root `go.mod`).
Go 1.26.

This file is a map and a list of rules. Behaviour is documented for users in `doc/`
(`commands.md`, `configuration.md`, `webdav.md`, `retycfs.md`, `mcp.md`, `mcpb.md`,
`docker.md`, `ci-cd.md`) and for developers in the code comments: read them before
changing a subsystem, and update them with it. Do not copy their content here.

## Layout

```
main.go                  # → cmd.Execute()
cmd/                     # cobra commands, flag/viper binding, output; thin adapters
  root.go                #   root flags, initConfig, PersistentPreRunE, exitCode
  common.go output.go errorjson.go   # shared helpers, --json output, error kinds
  auth.go transfer.go dataroom.go admin*.go config.go version.go
  mcp*.go                #   mcp serve (stdio) + manifest for the MCPB bundle
  fs.go                  #   `fs` group: parent of `webdav serve` and `mount`
  webdav.go              #   `fs webdav serve` command over pkg/dav
  mount*.go              #   fs mount (mount_linux.go: runMount / serveMount)
  serve_common.go metastore.go observability.go   # shared by webdav serve and fs mount
core/                    # module github.com/retyc/retyc-cli/core: the core, imported by
                         #   other modules (desktop client, rclone backend); no stability
                         #   promise (v0). Own go.mod, see "Core module"
  api/                   # REST client: transport.go (only http.Transport), retry.go (429),
                         #   errorcodes.go, one file per API area
  auth/                  # OIDC device flow, refresh, GetValidToken, TokenStore,
                         #   Watch (login keepalive of the long-running servers)
  config/                # Config structs + defaults/bounds, env.go (env-only settings), envfile.go,
                         #   machine.go, TokenFileStore; no viper, no config dir
  crypto/                # AGE helpers (PQ only); cryptotest/ (weak scrypt, tests only)
  diag/                  # where the core writes warnings and progress (stderr default)
  errkind/               # error → stable kind (the `kind` of --json errors), Of(err, machine)
  keyring/               # Linux session keyring cache of the decrypted identity
  service/               # business logic shared by commands and MCP (sessions, uploads, …),
                         #   IdentityCache (keyring by default)
  vfs/                   # file-tree service shared by WebDAV and FUSE (caches, mutations, I/O)
    metastore/           #   MetaStore interface; memstore/ (default)
  metrics/               # measurement points of the core (stdlib interfaces, no-op until Install);
                         #   metricstest/ (in-memory, for core tests)
  telemetry/             # tracing instrumentation, OTel API only (Tracer, attrs, used spans);
                         #   telemetrytest/ (in-memory tracer, tests only)
  machinekey/ ui/        # machine account key, terminal spinner/prompts
pkg/                     # the CLI's own packages (module github.com/retyc/retyc-cli)
  cliconfig/             # viper binding (SetDefaults, Load + validation), config dir,
                         #   build defaults (paths_dev.go / paths_prod.go), token.json (TokenFile)
  dav/                   # WebDAV adapter over core/vfs (dav.New), no cobra/viper/config
  redisstore/            # shared MetaStore on Redis (cache.store: redis); vfs_shared_test.go
                         #   holds the vfs tests over it (two instances, one Redis)
  retycfs/               # FUSE driver (linux build tag), go-fuse v2 `fs` API
  prommetrics/           # Prometheus collectors behind core/metrics, all retycfs_*
  otelexport/            # OTel SDK + OTLP exporter of `fs mount`; env.go reads OTEL_*
packaging/               # files shipped as is in the .deb / .rpm (example systemd units)
scripts/                 # build-mcpb.sh, completions.sh + manpages.sh/genman (packages), benches,
                         #   start-jaeger.sh, start-redis.sh,
                         #   redis-cache-dump (diagnostic, not released)
```

## Build

| Command | Tag | Config dir | API default |
|---|---|---|---|
| `go build .` | `!prod` | `.retyc/` (CWD, gitignored) | `https://api.triplesfer.traefik.me` |
| `go build -tags prod .` | `prod` | `~/.config/retyc/` | `https://api.retyc.com` |

- `pkg/cliconfig/paths_dev.go` / `paths_prod.go` hold `configDir()`, `defaultAPIBaseURL` and the
  build-specific defaults. `RETYC_CONFIG_DIR` overrides the config dir.
- Version: `-ldflags "-X github.com/retyc/retyc-cli/cmd.Version=v1.2.3"` (default
  `dev`). The API answers **426** to a CLI below its minimum version, `dev` included:
  build with a version to test against it.
- `--insecure` / `-k` exists in dev builds only (`cmd/insecure_prod.go`: `const false`;
  a prod build has no `insecure` key at all).
- Docker: distroless static image (`gcr.io/distroless/static-debian13`), user 1000, built by goreleaser (`dockers_v2`, builds `retyc` and
  `retyc-dev`); the Dockerfile only copies `<os>/<arch>/retyc`. Images outside a release
  (`master`, `commit-<sha>`) use the same layout (`.github/actions/docker-context`). See
  `doc/docker.md`.
- MCPB bundle: `make mcpb`; see `doc/mcpb.md`.
- Linux packages: `nfpms` in `.goreleaser.yaml`, `.deb` + `.rpm` (amd64/arm64,
  completions from `scripts/completions.sh`, one man page per command generated from
  the cobra tree by `scripts/manpages.sh` (`scripts/genman`), `Recommends: fuse3`;
  paths that differ per family use `packager:`; examples in `/usr/share/doc/retyc/examples/`:
  `packaging/systemd/{system,user}/retyc-mount.service`, `retyc.env.example`,
  `config.example.yaml`). The `.deb` must stay lintian-clean.

## Conventions

- Code comments in English. No `vendor/`. No auto-commit.
- Run `make lint-fix` after editing code.
- `SilenceUsage` + `SilenceErrors` on root: errors are printed once, by `Execute()`.
- Exit codes (`exitCode`, `cmd/root.go`): 77 no/expired login (`auth.ErrNoToken`,
  `ErrNoRefreshToken`), 78 config (`config.ErrNoKeyPassphrase`,
  `service.ErrWrongKeyPassphrase`, `config.ErrEnvFile`), 75 writes lost at unmount,
  1 otherwise. Supervisors (`retyc-k8s-csi`) rely on 77/78: keep those errors wrapped
  with `%w` up to `RunE`.
- The backend says `share`, the CLI says `transfer`. Do not rename backend routes.
- The app and the CLI say `space`, the API and the code say `dataroom`. User-facing text
  (help, messages, logs, docs, MCP tools `space_*`) says "storage space" wherever the
  word stands alone (titles, descriptions, `Storage space %s created.`), "space" once the
  context is set (`retyc space ls`, `SPACE ID`, `space dr1, node n-3`); identifiers, API routes,
  JSON keys, error `kind`s, metrics, telemetry attributes, the xattr, Redis keys and the
  export layout keep `dataroom`. `dataroom` stays an alias of `space` / `admin space`; the
  WebDAV root folder is `/spaces` (no `/dataroom` alias).
- Say "organization key", never "master key".

## Core module (`core/`)

`core/` is imported by other modules (desktop client, rclone backend); the CLI's
behaviour must not depend on it being imported, nor the reverse.

- Own `go.mod` (`github.com/retyc/retyc-cli/core`, `go 1.26.0`, no toolchain line).
  Requirements are the **lowest versions that work, never above rclone's** (its
  `go.mod` on master: x/*, otel, testify…): an importer's MVS must not move. No
  requirement, even for tests, on viper / pflag / cobra / afero / fsnotify, prometheus,
  OTel exporters, grpc, go-fuse, go-redis, mcp-go nor the CLI's module
  (`TestCoreModuleRequirements`, `core/vfs/deps_test.go`); the OTel SDK is tolerated for
  `telemetrytest`. Tidy with `cd core && go mod tidy`.
- The core's packages never reach the CLI's (`cmd`, `pkg/…`). `vfs` is also checked
  transitively (`TestDependencyRule`). The core builds for plan9, linux/386 and
  linux/arm (`cd core && GOOS=plan9 GOARCH=amd64 go build ./...`).
- No `go.work`. The root `go.mod` requires the core at
  `v0.0.0-00010101000000-000000000000` with `replace … => ./core`: the CLI always builds
  from the repository with the core beside it (so `go install …@latest` is not
  supported). The core follows the CLI's version: `release.yml` (job `core-tag`) tags
  every `vX.Y.Z` commit `core/vX.Y.Z` too; never tag `core/v*` by hand. Build versions
  come from `v*` tags only. A v2 of the CLI means a `/v2` core module path.
- No package of the core or of `pkg/` imports `cmd` or cobra. `pkg/dav`, like `vfs`,
  imports neither viper, pflag nor `core/config` (`pkg/dav/deps_test.go`).
  `cliconfig`, `prommetrics`, `otelexport` are the CLI's side, imported by `cmd` only.
- No implicit environment: the API URL, the token store and the settings come from
  the caller. `cliconfig` (`Dir()`, `SetDefaults()`, `Load()`, the build defaults
  `paths_dev.go` / `paths_prod.go`) is for `cmd` only; nothing in the core reads the
  config dir or the CWD. A machine account reaches the core as `cfg.Machine`
  (`config.MachineIdentity`, built by `config.NewMachineIdentity` from bytes or
  `config.LoadMachineIdentity` from files; nil = user account), one per `Config`, so
  several can run in one process; the core never reads it from the environment.
  `config.MachineMode()` / `config.LoadMachine()` are for `cmd` only (`mustGetToken`
  sets `cfg.Machine`). `RETYC_TOKEN` (`config.Token()`) and those two are off until
  `config.SetEnvLogin(true)`, which `cmd/root.go` calls in `init()`; the tests of
  `config`, `auth` and `service` opt in the same way (`envlogin_test.go`,
  `tokenstore_cli_test.go`).
- The core never writes to `os.Stderr`: warnings and progress go
  through `diag.Writer()` / `diag.Printf` (stderr unless an importer calls
  `diag.SetOutput`); `vfs` keeps `Options.Logf`.
- Login token: read and written through `auth.Tokens()` only (`auth.TokenStore`). There
  is no store by default: `cmd/root.go` sets `cliconfig.TokenFile{}` (token.json) in
  `init()`; the tests of `auth` and `service` set an equivalent over
  `config.TokenFileStore` (`tokenstore_cli_test.go`).
- Decrypted identity: `service.SetIdentityCache` (`IdentityCache`); default
  `service.KeyringCache` (Linux session keyring).
- Builds without cgo for linux, windows and darwin (amd64/arm64). Cross-check with
  `GOOS=windows GOARCH=amd64 go vet ./...` (and darwin), in both modules, when touching
  platform code. `make test` / `vet` / `lint` / `lint-fix` run in both.

## Configuration — the single rule

`cliconfig.SetDefaults()` owns the binding; `core/config` holds only the structs,
defaults and env-only settings, without viper. Every viper key `a.b` is settable from
`RETYC_A_B` (prefix mandatory: security). Precedence: flag > env > env file > config
file > default.

- **Adding a key**: `viper.SetDefault` (mandatory, even for a zero value: a key
  without default is invisible to `config show` and to the doc test), a field in
  `Config`, a row in `doc/configuration.md`. Flags are bound to their key in a
  `resolve…` function called from `RunE`, never in `init()`.
- Secrets and pre-viper settings are **not** viper keys: they live in
  `core/config/env.go` (`RETYC_TOKEN`, `RETYC_KEY_PASSPHRASE`,
  `RETYC_WEBDAV_PASSWORD`, `RETYC_CONFIG_DIR`, `RETYC_ENV_FILE`), read through its
  accessors only. A new one needs its `Env…Name` constant there and a doc row.
- Enforced by tests: `TestRetycEnvReadOnlyHere` (no `os.Getenv("RETYC_…")` outside
  `core/config` and `pkg/cliconfig`), `TestEnvVarsDocumented` (every key — cliconfig —
  and env var — config — in `doc/configuration.md`).
- `OTEL_*` / `TRACEPARENT` / `TRACESTATE` are read only in `pkg/otelexport/env.go`.
- Tests touching viper isolate themselves: `resetViper` (cliconfig), `isolateConfig` (cmd).
- `cliconfig.Load` validates ranges and refuses removed keys (`removedKeys`, e.g. the
  former `webdav.cache.*`).
- Env file (`--env-file` / `RETYC_ENV_FILE`, `envfile.go`): `RETYC_*` names only, mode
  0600 required, real env wins, applied in `cobra.OnInitialize` before viper. Errors
  never quote a line (it may be the secret). Details in `doc/configuration.md`.
- `config show` masks `secretKeys` (the Redis URL among them).

## Output (`--json`)

stdout = results only, stderr = everything else (prompts, progress, warnings).

- Branch `if jsonOutput { return printJSON(v) }` where human formatting starts.
- Reuse tagged `api.*` structs; **never add `json` tags to `core/service` result
  structs** (the MCP server marshals them as they are): add a view type in
  `cmd/output.go`.
- Prompts go through `confirm()` (with `--json` and no `--yes`: `errJSONNeedsYes`).
- Empty lists are `[]`, never `null`.
- Errors: `{"error", "kind", …}` (`cmd/errorjson.go`); a `kind` is never renamed, the
  table is in `doc/commands.md`.

## HTTP

- `api.BaseTransport(insecure)` (`core/api/transport.go`) is the **only** place an
  `http.Transport` is built (proxy from env, `SSL_CERT_FILE` / `SSL_CERT_DIR` added to
  the system pool, TLS ≥ 1.2). The OIDC client (`newHTTPClient`) and `api.New` both use
  it; an importer may replace it with `api.WithBaseTransport`. HTTP/2 only, one multiplexed connection: concurrency settings bound backend load.
- `InitTLSRoots()` runs in `rootCmd.PersistentPreRunE`, skipped by `annotationOffline`
  commands. **Never add a `PersistentPreRun(E)` to a subcommand or group** (cobra would
  run it instead of the root's).
- No `--debug` flag, nor any trace of requests and responses: removed for good.
- Rate limit (`core/api/retry.go`): 429 is replayed (ingress limit, safe for every
  method) with a per-client `throttleGate`, bounded by `api.retry.max_wait` /
  `max_attempts`, then `*api.RateLimitError`. Request bodies must be rebuildable
  (`bytes.Reader`, `strings.Reader`…), never a stream. Tests never sleep (`fakeClock`).
  `webdav serve` answers 429 + `Retry-After` (`pkg/dav/webdav_ratelimit.go`), which
  requires API errors to stay wrapped through `vfs`.
- Errors: `api.HTTPError{Status, Body, Code}`. **Branch on `api.ErrorCode(err)`** (the
  `X-Error-Code` header, constants in `errorcodes.go`); read `detail` only as the
  fallback for an API that sends no code. `errors.Is` matches `ErrNotFound`,
  `ErrConflict`, `ErrGone`, `ErrRateLimited`…

## Auth

`auth.GetValidToken` is the single entry point (stored token → refresh → `ErrNoToken` /
`ErrNoRefreshToken`). Token through `auth.Tokens()`; the CLI store is `<configDir>/token.json`,
mode 0600 (`config.TokenFile`). OIDC settings are
fetched at runtime (`api.FetchOIDCConfig`), not defaults. Admin commands use an
organization API key as a static bearer token.

## Crypto — AGE post-quantum only

MLKEM768-X25519 hybrid only (`AGE-SECRET-KEY-PQ-1…`, `age1pq1…`), no X25519.

- The user's identity is the scrypt-encrypted `PrivateKeyEnc` of their active key,
  cached in the Linux session keyring (TTL `keyring.ttl`).
- Transfer: fresh session keypair per transfer, its private key encrypted for the user
  and, through an ephemeral key, for the transfer passphrase.
- Dataroom: one permanent session keypair; `session_private_key_enc` re-encrypted for
  all members on every member change (rekey). Names, types and chunks are encrypted for
  the session public key. `name_hash = SHA-256(nameSalt + name)`; a dataroom without
  name salt is refused (`service.ErrNoNameSalt`).
- Formats: chunks = raw binary AGE; metadata (names, types, keys) = armored AGE.
- Admin: the organization identity is a local file, never fetched, no passphrase.

## API behaviour that code must respect

- Node kinds: `IsFolder()` / `IsSymlink()` / `IsFile()` are the only tests (never test
  `TypeEnc`; `!IsFolder()` is not "file").
- MIME types: per-dataroom table; read through `sess.mimeTypeOf`, write through
  `sess.withMIME` (falls back to legacy `type_enc`).
- Legacy API detection: the first `GET /mime-types` of a session (404 without code →
  legacy for good). The CLI must keep working against an API that predates node types
  and lookup by name hash.
- Uploads: ≤ 8 MiB (`service.SmallUploadMaxSize`, one chunk) → one multipart request
  (`POST /dataroom/{id}/node/file`); above → node + version + 8 MiB chunks. Version
  creation declares `chunk_count_expected`; the API refuses extra chunks and never
  overwrites one. `api.unsafe_write` is always sent explicitly. Storage refusals:
  `api.IsStorageExceeded`, can happen at any chunk.
- `PUT /dataroom/node/{id}` is `exclude_unset` (`api.NodeUpdate`); `replace: true` only
  on a non-legacy API.
- `access_mode` `"0000"` is a mode, not an absence (`HasMode()`).
- **The chunk size is a property of the version** (8 MiB for this CLI, other values for
  the web app or a copy). Never compute `offset / UploadChunkSize` on the read side.
- Listings and lookups only show complete versions.

## Commands

Behaviour in `doc/commands.md`. Notes for code:

- Chunked transfer and dataroom I/O share `uploadChunks` / `downloadChunks`
  (`cmd/common.go`); concurrency from `service.Concurrency()` (`api.concurrency.*`).
- Dataroom paths use `retyc://<id>/path` with globs per component;
  `resolveDataroomSession` is the single entry point to session material.
- A failed upload discards what it created (`service.DiscardFailedUpload`).
- `space user add/rm` and `admin space user rm` chain a rekey.
- Admin commands: organization API (`<api.base_url>/v1`), scopes
  `organization|dataroom|transfer` × `read|write`.

## core/vfs

Service layer behind `webdav serve` and `fs mount`, addressed by dataroom ID and
absolute path. Package comments and `doc/webdav.md` / `doc/retycfs.md` describe the
behaviour; the rules:

- **Dependency rule** (`TestDependencyRule`, `deps_test.go`): no `net/http`,
  `x/net/webdav`, go-fuse, `spf13/*`, prometheus, the OTel SDK/exporters, grpc,
  go-redis, `core/config`, `cmd` nor `pkg/…` imported by `vfs` or its sub-packages.
  Settings arrive as plain values in `vfs.Options`; `vfs`
  never reads `service.Concurrency()`. `vfs.Default*` constants mirror `config`
  defaults (`TestVFSDefault…MatchesConfig`).
- Paths are cleaned by `listingKey` only.
- **Errors**: sentinels of `errors.go` are *added* to the original error (`kindError`),
  never substituted, so `errors.Is` still reaches API errors, auth sentinels and
  `ErrRateLimited` (which never gets a sentinel). `ErrNotExist` / `ErrExist` are the
  `os` ones; `dav` flattens them for x/net/webdav (`webdavErr`).
- **Locking**: the API is never called under `FS.mu`; store reads/writes are (a
  generation check and its write are one step). Sealed nodes are decrypted outside the
  mutex. `Options.Logf` is never called under `FS.mu` (`FS.unlock`).
- `vfs` never writes to stderr: operator messages go to `Options.Logf`.
- Every cache change goes through `editLocked` / `invalidateLocked` /
  `invalidateSubtreeLocked`, which bump generations and drop name entries: a fetch or
  lookup that started before a mutation never stores its answer.
- `FS.Create` reads its `io.Reader` only once the upload is accepted (WebDAV relies on
  it). Uploads take a slot of `UploadConcurrency` across files.
- Test seams: `Options.List`, `Session`, `ListDatarooms`, `ReadChunk`, `ChunkSizeOf`,
  `ChunkSize`, `MaxChunkSize`, `OpenHook`, `RevalidateAfter` (the last two for
  `pkg/redisstore/vfs_shared_test.go`, outside the module); `SeedSession`,
  `SeedDatarooms`. Production sets none.

### metastore / Redis (`cache.store: redis`)

- `vfs` imports `metastore`, never the reverse; `pkg/redisstore` (CLI module) imports
  `core/vfs/metastore`; `cmd` (`newMetaStore`) is the only caller of `redisstore.New`. `metastore` imports the standard library only.
- The Redis URL carries the password: never in an error, log, span or metric
  (`Store.fail` strips it).
- An absent key always means "invalid" (eviction-safe): values carry the tokens of
  their ancestors; a write is refused when its generation moved or is absent.
- Writes are Lua scripts (`lua/*.lua`), every key passed through `KEYS[]`, run with
  `EVALSHA`→`EVAL` (nothing loaded at startup). The dataroom list never goes to Redis.
- Wire format (`wire.go`): fields are only added at the end of their block; anything
  else is a new `wireVersion`. Malformed input reads as absent, never panics
  (`FuzzDecodeNode`). Update `describe.go` with any format change.
- High confidentiality stores the API's ciphertexts; nothing is encrypted for the store.
- Tests need `REDISSTORE_TEST_URL` (`scripts/start-redis.sh`); skipped without it,
  **failed when `CI` is set**. Each test uses a random prefix, never `FLUSHDB`.

## WebDAV (`retyc fs webdav serve`)

`pkg/dav` parses WebDAV, calls `vfs`, maps errors to statuses; `dav.New` is the handler
(mux, lock mirror, COPY), `cmd/webdav.go` only the cobra command (flags, Basic auth,
listen, drain, `auth.Watch`). Only the command path carries `fs`: keys stay
`webdav.*` / `cache.*`, env `RETYC_WEBDAV_*`. Tests build handlers with
`newWebdavHandler`, never a bare `webdav.Handler`. Symlinks are hidden
(`HideSymlinks`). `COPY`, `LOCK` mirroring and the executable property are custom
(`pkg/dav/webdav_copy.go`, `webdav_locks.go`, `webdav_chmod.go`).

## FUSE driver (`retyc fs mount`, `pkg/retycfs`)

Linux only: every file but `doc.go` has `//go:build linux`; `cmd/mount_other.go`
answers "Linux only". Imports `vfs`, go-fuse, and `api` / `auth` for sentinels only.
User doc: `doc/retycfs.md`. Rules:

- **State lives in `inodeTable`, never in the object a `Lookup` returns** (go-fuse
  keeps the first object of an inode). Inode numbers are never reused.
- **Paths never come from go-fuse's tree**: use `inodeState.at` via `dirNode.path()` /
  `withPath`.
- **Notifications are sent from the `notifier` goroutine**, never from a handler
  (deadlock), `contentNow` excepted.
- **Every handler starts with `defer c.end(&errno)`** (recover + access log + metrics)
  and **guards its context** (`call.guard`): only the kill of the caller or the end of
  the drain interrupts an operation.
- `toErrno` (`errno.go`) is the only error mapping; never `ENOSYS`.
- One `vfs.Spool` per inode while written; writes go through `Spool.Flush` on the flush
  of handles that send. No writeback cache. The tree is built with `MaxStale` zero.
- Access log, spans and logs carry identifiers only, never a name or path.
- Tests mount against `fakeAPI`; `requireFUSE` skips without `/dev/fuse` /
  `fusermount3` and **fails when `CI` is set**.

## Observability

`retyc fs mount` only: no other command (WebDAV, MCP, one-shot) exposes metrics,
probes or traces. Shared code (`vfs`, `service`, `api`) still observes and opens
spans: unregistered collectors and the no-op tracer cost nothing elsewhere.

- Metrics: one prefix, `retycfs_`. The core observes `core/metrics` points (small
  interfaces, no-op until `metrics.Install(Set)`); `pkg/prommetrics` holds the
  collectors and is installed in `cmd/root.go` `init()` (every command observes).
  Adding one: a `Set` field + variable in `core/metrics`, a collector in
  `pkg/prommetrics` (+ `all` and `Install`), a `metricstest` entry, observe at the
  event, document in `doc/retycfs.md`. Labels stay bounded (routes through
  `metrics.NormalizeRoute`, never an ID or path). Registered only by the observability
  listener of the mount (`--metrics-addr`, `cmd/observability.go`). Core tests read
  values through `metricstest` (`metricstest.Install()` in a test `init()`), CLI-side
  tests through the `prommetrics` collectors.
- Tracing: `core/telemetry` uses the OTel API only; `otelexport.Init` (SDK, exporter)
  is called by `runMount` only; off unless an OTLP endpoint is set. Attribute keys live in `attrs.go`, never spelled at
  call sites. One root span per FUSE operation that reaches the API
  (`StartUsedRoot`).
- **Privacy rule** (`cmd/tracing_privacy_test.go`, `telemetrytest.AssertNoLeak`): no
  span name, attribute, event, status or resource carries a path, file or folder name,
  dataroom title, command argument, HTTP body or header, error message or e-mail.
  Errors are `error.type` only. No `otelhttp` on the server, no
  `resource.WithProcess()`.

## CI

`main.yml` → `_ci.yml` (lint and race tests of both modules with `fuse3` installed and
a `redis:8.10.2` service, dev + prod builds, tidy and vet of both, the core's
cross builds incl. plan9/386/arm) → `_docker.yml` (`master` images, never a release's). `_package.yml` (goreleaser snapshot
linux/amd64, lintian, `.deb` / `.rpm` install) runs from `package-check.yml` when the
packaging files change, and before goreleaser in `release.yml`. `release.yml` on `v*`
tags (never `core/v*`, see "Core module"): `core/vX.Y.Z` tag, goreleaser (binaries, `.deb`, `.rpm`, images), MCPB
bundle, GitHub release. Keyless cosign (`sigstore/cosign-installer`): pushed images except
the dev one, checksum file (goreleaser `signs:`), MCPB bundle. See `doc/ci-cd.md`.
