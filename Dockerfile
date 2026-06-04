# ---- build stage ----
FROM golang:1.24-alpine AS build

WORKDIR /src

ENV GOPROXY=https://goproxy.cn,https://goproxy.io,direct \
    GOSUMDB=sum.golang.google.cn

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

RUN go test ./...

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/mdnsmap .

# ---- runtime stage ----
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S mdnsmap && adduser -S -G mdnsmap mdnsmap

COPY --from=build /out/mdnsmap /usr/local/bin/mdnsmap

USER mdnsmap
ENTRYPOINT ["/usr/local/bin/mdnsmap"]
CMD ["--help"]
