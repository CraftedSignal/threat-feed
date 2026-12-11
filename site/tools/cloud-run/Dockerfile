FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY site/tools/cloud-run/go.mod site/tools/cloud-run/main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /static-site .

FROM scratch
COPY --from=build /static-site /static-site
COPY --chmod=0555 site/public/ /site/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/static-site"]
