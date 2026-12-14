# Dependabot updates this official Hugo release tag and immutable image digest.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.172.2@sha256:aa7978ae2fee64f9280de889c9a74ad79681e048c0ffdd0f55980375b4588275 AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
