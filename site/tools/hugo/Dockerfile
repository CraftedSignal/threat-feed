# Dependabot updates this official Hugo release tag and immutable image digest.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.172.1@sha256:003ef30fef92d7b187a20218e9a3cd387b14a9c0d461e2d528a3cc524aef05e3 AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
