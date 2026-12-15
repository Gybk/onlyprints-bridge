GO ?= go
VERSION ?= dev
DIST_DIR ?= dist
PLATFORM_ROOTS ?=
RELEASE_ROOTS ?=
export PLATFORM_ROOTS RELEASE_ROOTS VERSION
export GOFLAGS := -mod=readonly
BRIDGE_TARGETS := darwin/arm64 darwin/amd64 windows/amd64 linux/amd64 linux/arm64

.PHONY: build test vet vet-windows build-all release-bridge
release-bridge: build-all

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=$$VERSION -X 'main.platformRoots=$$PLATFORM_ROOTS' -X 'main.releaseRoots=$${RELEASE_ROOTS:-$$PLATFORM_ROOTS}'" -o onlyprints-bridge ./cmd/bridge

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

vet-windows:
	GOOS=windows GOARCH=amd64 $(GO) vet ./cmd/bridge/... ./internal/bridge/... ./internal/platform/config/...

build-all:
	@set -eu; test -n "$$PLATFORM_ROOTS" || { echo 'PLATFORM_ROOTS is required' >&2; exit 1; }; \
	mkdir -p "$(DIST_DIR)"; set --; \
	for target in $(BRIDGE_TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; name=onlyprints-bridge-$$os-$$arch; \
		if [ "$$os" = windows ]; then name=$$name.exe; fi; \
		echo "Building $$name"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false \
			-ldflags "-s -w -buildid= -X main.version=$$VERSION -X 'main.platformRoots=$$PLATFORM_ROOTS' -X 'main.releaseRoots=$${RELEASE_ROOTS:-$$PLATFORM_ROOTS}'" -o "$(DIST_DIR)/$$name" ./cmd/bridge; \
		set -- "$$@" "$$name"; \
	done; \
	cd "$(DIST_DIR)"; \
	if command -v sha256sum >/dev/null; then sha256sum "$$@"; else shasum -a 256 "$$@"; fi > SHA256SUMS
