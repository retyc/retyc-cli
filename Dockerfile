# The binary is built by goreleaser (`.goreleaser.yaml`), never here: the build
# context holds it at <os>/<arch>/retyc (dockers_v2 layout). The release images
# come from `goreleaser release`; the other ones (master, commit-<sha>, dev)
# from `goreleaser build` laid out the same way by `_docker.yml`.

# Distroless static: CA certificates, tzdata, /tmp (where `fs mount` keeps the
# files being written, mount.spool_dir), no shell nor package manager. Nothing
# runs at build time: no emulation for the other architecture.
FROM gcr.io/distroless/static-debian13

ARG TARGETPLATFORM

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

# Numeric, without a passwd entry: nothing looks the user up by name. 1000 is
# the owner of the existing config volumes.
USER 1000:1000
# RETYC_CONFIG_DIR: the volume, whatever the build (a dev one, without the
# `prod` tag, would use .retyc/ of the CWD). HOME: without a passwd entry the
# runtime would set it to /.
ENV RETYC_CONFIG_DIR=/home/retyc/.config/retyc \
    HOME=/home/retyc

# WORKDIR creates the missing directories as the current USER (1000), which a
# new named volume inherits; then back to / as the working directory.
WORKDIR /home/retyc/.config/retyc
WORKDIR /

VOLUME ["/home/retyc/.config/retyc"]

ENTRYPOINT ["/retyc"]
