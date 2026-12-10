FROM golang:1.27-alpine AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /inspectyn ./cmd/inspectyn

FROM scratch
COPY --from=build /inspectyn /inspectyn
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE THIRD_PARTY_NOTICES.md /
USER 65532:65532
WORKDIR /work
ENTRYPOINT ["/inspectyn"]
CMD ["--help"]
