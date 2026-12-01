.PHONY: test vet build-all build-control build-relay-linux build-client-windows build-web clean

BIN_DIR := bin

test:
	go test -v ./...

vet:
	go vet ./...

build-control:
	go build -o $(BIN_DIR)/control-server ./cmd/control-server

build-relay-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/relay-agent-linux-amd64 ./cmd/relay-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(BIN_DIR)/relay-agent-linux-arm64 ./cmd/relay-agent

build-client-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN_DIR)/host-client-windows-amd64.exe ./cmd/host-client

build-all: build-control build-relay-linux build-client-windows

build-web:
	cd web/portal && pnpm install && pnpm build

clean:
	rm -rf $(BIN_DIR)
