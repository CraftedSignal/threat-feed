# Dependabot updates this official Hugo release tag and immutable image digest.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.171.1@sha256:1c89f0304273b880e31c912a3bdadd2654d9cd2bbcb1de1b9c53381bb1c8034a AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
