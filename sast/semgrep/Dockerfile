# connector image (SDK + semgrep) — build context: repo root
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY sdk/go.mod sdk/go.sum sdk/
COPY sast/semgrep/go.mod sast/semgrep/go.sum sast/semgrep/
RUN cd sast/semgrep && GOWORK=off go mod download
COPY sdk/ sdk/
COPY sast/semgrep/ sast/semgrep/
RUN cd sast/semgrep && CGO_ENABLED=0 GOWORK=off go build -trimpath -o /out/connector .

# Official Semgrep CE image, pinned by tag: semgrep plus git, which
# sdk/gitrepo clones with.
FROM semgrep/semgrep:1.187.0 AS runtime
USER root
RUN apk update --no-cache && apk upgrade --no-cache \
 && (command -v git >/dev/null || apk add --no-cache git) \
 && adduser -D -H -u 10001 connector \
 && mkdir -p /var/lib/oasm-semgrep && chown connector:connector /var/lib/oasm-semgrep
COPY --from=builder /out/connector /usr/local/bin/connector
USER connector
# The worker mounts /tmp as a 256 MB tmpfs and the root filesystem read-only:
# large repositories do not fit in /tmp. Checkouts and reports go to this
# persisted volume (one per image, shared by its containers); each job uses
# its own temp dir under it and removes it when done.
LABEL oasm.persist="/var/lib/oasm-semgrep"
# HOME under /tmp: git and semgrep need a writable HOME (semgrep keeps its
# settings and rule cache there).
ENV HOME=/tmp \
    SEMGREP_WORKDIR=/var/lib/oasm-semgrep/work \
    SEMGREP_BIN=semgrep \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0
ENTRYPOINT ["/usr/local/bin/connector"]
