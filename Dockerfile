FROM golang:1.24.6-alpine3.22 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN set -eux; \
    go build -o /usr/local/bin/guard ./cmd/guard; \
    go build -o /usr/local/bin/guard-encrypt ./cmd/encrypt;

FROM alpine:3.22

COPY --from=build /usr/local/bin/guard /usr/local/bin/guard-encrypt /usr/local/bin/

EXPOSE 8000

CMD ["/usr/local/bin/guard"]