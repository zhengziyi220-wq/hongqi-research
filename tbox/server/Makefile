GO ?= go
BIN ?= bin/tbox-tsp-server

.PHONY: build client test vet run docker-build docker-up docker-down

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o $(BIN) .

client:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o bin/tboxctl ./cmd/tboxctl

test:
	$(GO) test -v ./...

vet:
	$(GO) vet ./...

run:
	$(GO) run . --rootkey-file ./data/rootkey.conf --http-addr 127.0.0.1:8080

docker-build:
	docker build -t hq/tbox-tsp-server:0.1.0 .

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down
