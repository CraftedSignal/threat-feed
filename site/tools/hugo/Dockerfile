# Dependabot updates this official Hugo release tag and immutable image digest.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.170.1@sha256:4cc9f383086c0fba180efcf7132cf2f025969c462fedf5fcd2bf921915416797 AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
