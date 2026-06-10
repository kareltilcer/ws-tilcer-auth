# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src

# Cache go.mod separately so package downloads don't redo on source changes.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO is off because modernc.org/sqlite is pure-Go.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/auth ./cmd/auth

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata wget && \
    wget -qO /tmp/litestream.tar.gz https://github.com/benbjohnson/litestream/releases/download/v0.3.13/litestream-v0.3.13-linux-amd64.tar.gz && \
    tar -xzf /tmp/litestream.tar.gz -C /usr/local/bin litestream && \
    rm /tmp/litestream.tar.gz
WORKDIR /app
COPY --from=build /out/auth /app/auth
COPY litestream.yml /etc/litestream.yml
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
EXPOSE 8080
ENV AUTH_ADDR=":8080"
ENTRYPOINT ["/app/entrypoint.sh"]
