VERSION := 0.0.1
GO ?= go
GOFLAGS := -mod=readonly
ENV_PURE := CGO_ENABLED=0 GOPROXY=off GOSUMDB=off
DIST_DIR := dist

.PHONY: all vet test test-race build-linux build-linux-arm64 build-windows release clean

all: vet test build-linux build-linux-arm64 build-windows

vet:
	$(ENV_PURE) $(GO) vet $(GOFLAGS) ./...

test:
	$(ENV_PURE) $(GO) test -count=1 $(GOFLAGS) ./...

test-race:
	CGO_ENABLED=1 GOPROXY=off GOSUMDB=off $(GO) test -race -count=1 $(GOFLAGS) ./...

build-linux:
	mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 $(ENV_PURE) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w" -o $(DIST_DIR)/telesense-linux-amd64 ./cmd/telesense

build-linux-arm64:
	mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=arm64 $(ENV_PURE) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w" -o $(DIST_DIR)/telesense-linux-arm64 ./cmd/telesense

build-windows:
	mkdir -p $(DIST_DIR) cmd/telesense-setup/payload
	$(GO) run scripts/gen_winres.go
	GOOS=windows GOARCH=amd64 $(ENV_PURE) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w" -o $(DIST_DIR)/telesense-windows-amd64.exe ./cmd/telesense
	GOOS=windows GOARCH=amd64 $(ENV_PURE) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST_DIR)/telesense-app-windows-amd64.exe ./cmd/telesense-app
	cp $(DIST_DIR)/telesense-windows-amd64.exe cmd/telesense-setup/payload/telesense.exe
	cp $(DIST_DIR)/telesense-app-windows-amd64.exe cmd/telesense-setup/payload/telesense-app.exe
	GOOS=windows GOARCH=amd64 $(ENV_PURE) $(GO) build $(GOFLAGS) -tags embed_payload -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST_DIR)/TeleSense-Setup-v0.0.1-windows-amd64.exe ./cmd/telesense-setup
	rm -rf cmd/telesense-setup/payload

release: build-linux build-linux-arm64 build-windows
	cd $(DIST_DIR) && sha256sum telesense-linux-amd64 telesense-linux-arm64 TeleSense-Setup-v0.0.1-windows-amd64.exe > SHA256SUMS.txt

clean:
	rm -rf $(DIST_DIR)
