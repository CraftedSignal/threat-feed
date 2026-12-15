# Official Hugo release tag and immutable image digest.
# Held at v0.170.1: v0.171.1 and v0.172.1 crash this site's production build with
# "fatal error: all goroutines are asleep - deadlock!". Dependabot ignores newer
# Hugo releases (.github/dependabot.yml) until one is proven on full builds.
# Only the static Hugo binary is copied to the Actions runner; Node runs on the runner.
FROM ghcr.io/gohugoio/hugo:v0.170.1@sha256:4cc9f383086c0fba180efcf7132cf2f025969c462fedf5fcd2bf921915416797 AS upstream
FROM scratch
COPY --from=upstream /usr/bin/hugo /hugo
