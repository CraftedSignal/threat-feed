# Dependabot updates this official Hugo release tag and immutable image digest.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.171.0@sha256:e9236ddd7ab95f459dc967b81cfb4959ce95a96fd1752eed7ed47d13ce27e468 AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
