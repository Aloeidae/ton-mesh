FROM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=0.4.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.appVersion=${VERSION}" -o /out/ton-mesh ./cmd/ton-mesh

FROM alpine:3.21

RUN apk add --no-cache ca-certificates iproute2 \
    && addgroup -S -g 10001 tonmesh \
    && adduser -S -D -H -u 10001 -G tonmesh tonmesh \
    && mkdir -p /var/lib/ton-mesh /etc/ton-mesh \
    && chown -R tonmesh:tonmesh /var/lib/ton-mesh /etc/ton-mesh

COPY --from=builder /out/ton-mesh /usr/local/bin/ton-mesh

USER tonmesh:tonmesh
WORKDIR /var/lib/ton-mesh

EXPOSE 19443/tcp 19443/udp 19444/tcp 19445/tcp 19446/tcp

ENTRYPOINT ["/usr/local/bin/ton-mesh"]
CMD ["--help"]
