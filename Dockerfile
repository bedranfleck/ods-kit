FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY engine-go/go.mod engine-go/go.sum ./
RUN go mod download
COPY engine-go/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/odskit ./cmd/odskit

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 odskit
USER odskit
COPY --from=builder /out/odskit /usr/local/bin/odskit
COPY examples/policy.yaml /etc/odskit/policy.yaml
EXPOSE 8081 9091
ENTRYPOINT ["/usr/local/bin/odskit"]
CMD ["serve", "--listen", ":8081", "--envoy-grpc", ":9091", "--policy", "/etc/odskit/policy.yaml"]
