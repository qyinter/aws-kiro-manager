FROM golang:1.23-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -ldflags="-s -w" -o /kiro-manager ./cmd/kiro-manager

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /kiro-manager .
# 数据卷与程序默认的 data/ 子目录一致（WORKDIR=/app → /app/data/data.db），
# 数据库、WAL 和 admin.key 都落在这里，挂走这一个目录即可完整备份。
VOLUME /app/data
EXPOSE 9090
ENTRYPOINT ["./kiro-manager"]
CMD ["-db", "/app/data/data.db", "-addr", ":9090"]
