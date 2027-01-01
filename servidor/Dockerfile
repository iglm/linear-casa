FROM golang:1.22-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /linear-casa main.go
FROM alpine:3.20
RUN adduser -D -u 10001 linear && mkdir -p /data && chown linear /data
USER linear
COPY --from=build /linear-casa /usr/local/bin/linear-casa
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/linear-casa"]
