# The binary is built by goreleaser (`.goreleaser.yaml`), never here: the build
# context holds it at <os>/<arch>/retyc (dockers_v2 layout). The release images
# come from `goreleaser release`; the other ones (master, commit-<sha>, dev)
# from `goreleaser build` laid out the same way by `_docker.yml`.

# The root filesystem around the binary, prepared on the build host's
# architecture: no emulation, nothing runs under the target one.
FROM --platform=$BUILDPLATFORM alpine:3.23 AS rootfs

RUN adduser -D -u 1000 retyc && \
    mkdir -p /home/retyc/.config/retyc && chown -R 1000:1000 /home/retyc

# The temporary directory of the final image: `fs mount` keeps the files being
# written there (mount.spool_dir) and scratch has none.
RUN mkdir -p /image-root/tmp && chmod 1777 /image-root/tmp

# ---

FROM scratch

ARG TARGETPLATFORM

COPY --from=rootfs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=rootfs /etc/passwd /etc/passwd
COPY --from=rootfs /etc/group /etc/group
COPY --from=rootfs --chown=1000:1000 /home/retyc /home/retyc
# The content of /image-root, so that /tmp keeps its mode (1777).
COPY --from=rootfs /image-root/ /
COPY $TARGETPLATFORM/retyc /retyc

# OCI image annotations. `source` links the GHCR package to this repository
# (it shows up under the repo's Packages and inherits its access settings).
# Dynamic ones (revision, created) are set by goreleaser or the workflow.
ARG VERSION=dev
LABEL org.opencontainers.image.title="retyc-cli" \
      org.opencontainers.image.description="Official command-line interface and MCP server for Retyc: send transfers and manage storage spaces from your terminal." \
      org.opencontainers.image.source="https://github.com/retyc/retyc-cli" \
      org.opencontainers.image.url="https://retyc.com" \
      org.opencontainers.image.documentation="https://github.com/retyc/retyc-cli#readme" \
      org.opencontainers.image.vendor="Retyc" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

USER 1000:1000
# Explicit so that a dev build (no `prod` tag, config in .retyc/ of the CWD) uses the volume too.
ENV RETYC_CONFIG_DIR=/home/retyc/.config/retyc \
    HOME=/home/retyc \
    XDG_CONFIG_HOME=/home/retyc/.config \
    XDG_CACHE_HOME=/home/retyc/.cache \
    XDG_DATA_HOME=/home/retyc/.local/share

VOLUME ["/home/retyc/.config/retyc"]

ENTRYPOINT ["/retyc"]
