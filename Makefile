# HELP
# This will output the help for each task
# thanks to https://marmelab.com/blog/2016/02/29/auto-documented-makefile.html

.DEFAULT_GOAL := help

.PHONY: help all build examples fmt fmt-check lint lint-ci vet vuln test test-multicast coverage coverage-check cover bench fuzz fuzz-packages check clean coverpkg-check cross e2e interop interop-images interop-matrix docs-check captures-verify captures-fetch captures-extended captures-generate generate generate-check masterdata-fetch masterdata-update masterdata-check

help: ## This help
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# The parent otfabric/go.work does not list this module.
export GOWORK := off

# Format with the gofmt of the Go version in go.mod, as CI does.
# docsync release of docs-check (DOC-008).
DOCSYNC_VERSION := v0.4.0

GO_MOD_VERSION := $(shell sed -nE 's/^go ([0-9]+\.[0-9]+).*/\1/p' go.mod | head -n1)
GOFMT_CI = $(shell GOTOOLCHAIN=go$(GO_MOD_VERSION).0 go env GOROOT)/bin/gofmt

BIN_DIR := bin
TEST_PKGS := $(shell go list ./... | grep -v '/examples' | grep -v '/interop')
# Packages whose coverage counts (TESTING.md): not the examples, the
# end-to-end and interop suites or the test helpers (internal/capture reads
# the recorded traffic for the tests).
COVER_PKGS := $(shell go list ./... | grep -v '/examples' | grep -v '/e2e' | grep -v '/interop' | grep -v '/internal/fakeknx' | grep -v '/internal/leak' | grep -v '/internal/capture' | paste -sd, -)
COVER_MIN := 90
# Per-package floor (TEST-012); needs the -coverpkg coverage.out of `make coverage`.
COVER_PKG_MIN := 85

all: build ## Build the examples

build: ## Build the examples into ./bin
	@mkdir -p $(BIN_DIR)
	@for dir in examples/*/; do \
		[ -d "$$dir" ] || continue; name="$$(basename "$$dir")"; \
		go build -o "$(BIN_DIR)/example-$$name" "./$$dir"; \
	done

RUN_EXAMPLES := virtual-server dpt
examples: ## Run the self-contained examples (loopback only; each must exit successfully)
	@for e in $(RUN_EXAMPLES); do \
		echo "Running example $$e"; \
		go run ./examples/$$e >/dev/null || { echo "example $$e failed"; exit 1; }; \
	done

fmt: ## Format with the gofmt of the go.mod Go version
	@$(GOFMT_CI) -w .

fmt-check: ## Fail if gofmt (go.mod version or local) would change a file
	@ci="$$($(GOFMT_CI) -l .)"; loc="$$(gofmt -l .)"; \
	if [ -n "$$ci$$loc" ]; then echo "Not formatted:"; echo "$$ci $$loc"; exit 1; fi

lint: ## Run staticcheck (every platform of the socket code)
	@staticcheck ./...
	@GOOS=linux staticcheck ./...
	@GOOS=windows staticcheck ./...

lint-ci: ## Run golangci-lint
	@golangci-lint run ./...

vet: ## Run go vet for this platform, Linux (amd64, arm) and Windows
	@go vet ./...
	@GOOS=linux go vet ./...
	@GOOS=linux GOARCH=arm go vet ./...
	@GOOS=windows go vet ./...

vuln: ## Run govulncheck
	@govulncheck ./...

test: ## Run the tests with the race detector (multicast tests skip where multicast does not work)
	@go test -count=1 -race $(TEST_PKGS)

test-multicast: ## Run the tests, failing instead of skipping when multicast does not work (Linux CI)
	@KNX_REQUIRE_MULTICAST=1 go test -count=1 -race $(TEST_PKGS)

e2e: ## Run the end-to-end suite over loopback sockets
	@go test -count=1 -race ./e2e

coverage: ## Run the tests with coverage across the library packages (writes coverage.out)
	@go test -count=1 -race -covermode=atomic -coverpkg=$(COVER_PKGS) -coverprofile=coverage.out $(TEST_PKGS)
	@go tool cover -func=coverage.out | tail -1

coverage-check: coverage ## Fail when total coverage is below COVER_MIN
	@total=$$(go tool cover -func=coverage.out | tail -1 | awk '{print $$3}' | tr -d %); \
	echo "total $$total% (minimum $(COVER_MIN)%)"; \
	awk -v t=$$total -v m=$(COVER_MIN) 'BEGIN { exit (t+0 < m+0) }'

coverage-pkg-check: coverage ## Fail when a package is below COVER_PKG_MIN
	@awk -v m="$(COVER_PKG_MIN)" 'NR > 1 { n[$$1] = $$2; if ($$3 > 0) h[$$1] = 1 } \
	END { for (k in n) { p = k; sub(/\/[^\/]*$$/, "", p); s[p] += n[k]; if (k in h) c[p] += n[k] } \
	for (p in s) { v = 100 * c[p] / s[p]; if (v < m) { printf "%s: %.1f%% < %s%%\n", p, v, m; bad = 1 } } exit bad }' coverage.out

cover: coverage ## Open the coverage report in a browser
	@go tool cover -html=coverage.out

bench: ## Run the benchmarks
	@go test -count=1 -run='^$$' -bench=. -benchmem $(TEST_PKGS)

FUZZTIME ?= 30s
# FUZZ_PKGS narrows fuzz to some packages (the nightly job runs one each).
FUZZ_PKGS ?= $(TEST_PKGS)
fuzz: ## Run every fuzz target of FUZZ_PKGS (default all) for FUZZTIME (default 30s)
	@for pkg in $(FUZZ_PKGS); do \
		for f in $$(go test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
			echo "fuzz $$pkg $$f"; \
			go test -run='^$$' -fuzz="^$$f$$" -fuzztime=$(FUZZTIME) $$pkg || exit 1; \
		done; \
	done

fuzz-packages: ## Print the packages with fuzz targets as a JSON array (the nightly job's matrix)
	@for pkg in $(TEST_PKGS); do \
		go test -list '^Fuzz' $$pkg | grep -q '^Fuzz' && echo "$$pkg"; \
	done | sed 's|^github.com/otfabric/go-knx|.|' | awk 'BEGIN { printf "[" } { printf "%s\"%s\"", (NR > 1 ? "," : ""), $$0 } END { print "]" }'

coverpkg-check: ## Fail when CI's coverpkg (.github/workflows/ci.yml) is not COVER_PKGS
	@grep -qF -- "$(COVER_PKGS)" .github/workflows/ci.yml || { echo "coverpkg in .github/workflows/ci.yml must be: $(COVER_PKGS)"; exit 1; }

cross: ## Build every package for the release platforms
	@for t in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64; do \
		echo "build $$t"; GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build ./... || exit 1; done

# Independent implementations: otfabric/knx-interop v0.9.2. The published
# (MIT) images are pinned by digest in interop/harness_test.go; the images
# with GPL binaries are never published, so interop-images builds them from
# knx-interop's source at INTEROP_REF as :dev (KNX_INTEROP_IMAGE_<ADAPTER>
# overrides any image).
INTEROP_REF ?= v0.9.2
interop-images: ## Build the knx-interop images from source as :dev (needs Docker)
	@rm -rf $(BIN_DIR)/knx-interop && mkdir -p $(BIN_DIR)
	@git clone -q --depth 1 --branch $(INTEROP_REF) https://github.com/otfabric/knx-interop.git $(BIN_DIR)/knx-interop
	@$(MAKE) -C $(BIN_DIR)/knx-interop images VERSION=dev ADAPTERS="knxd calimero-server calimero-tools"

# The knx-interop matrix with go-knx: the node (interop/node, built from
# this repository's sources) implements knx-interop's container contract
# and joins the matrix as an external adapter; the run fails only on
# failures that involve go-knx.
NODE_IMAGE ?= knx-interop-goknx:local
ARCH := $(shell docker version --format '{{.Server.Arch}}' 2>/dev/null || uname -m)
interop-matrix: ## Run knx-interop's matrix with go-knx's node (Docker; writes bin/interop-matrix.{json,md})
	@rm -rf $(BIN_DIR)/knx-interop $(BIN_DIR)/node && mkdir -p $(BIN_DIR)/node
	@git clone -q --depth 1 --branch $(INTEROP_REF) https://github.com/otfabric/knx-interop.git $(BIN_DIR)/knx-interop
	@$(MAKE) -C $(BIN_DIR)/knx-interop images VERSION=dev
	@CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -o $(BIN_DIR)/node/node ./interop/node
	@docker build -q -f interop/node/Dockerfile -t $(NODE_IMAGE) $(BIN_DIR)/node >/dev/null
	@cd $(BIN_DIR)/knx-interop && python3 scripts/run-matrix.py --version dev --adapter goknx=$(NODE_IMAGE) --gate goknx --report goknx; \
		rc=$$?; cp reports/goknx.json ../interop-matrix.json; cp reports/goknx.md ../interop-matrix.md; exit $$rc

interop: ## Run the interop suite against the knx-interop images (Docker; writes bin/interop-report.json)
	@mkdir -p $(BIN_DIR)
	@KNX_REQUIRE_INTEROP=1 KNX_INTEROP_REPORT=$(CURDIR)/$(BIN_DIR)/interop-report.json \
		go test -tags=interop -count=1 -timeout=60m -v ./interop/...

# Recorded traffic (testdata/captures/README.md). The committed captures run
# in `make test`; the CSV exports of knx-datasets (over 50 MB) are fetched.
captures-verify: ## Check the committed captures against SHA256SUMS
	@cd testdata/captures && if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi

captures-fetch: ## Download the files over 50 MB (not committed) into the git-ignored cache and verify their SHA256
	@./scripts/fetch-captures.sh

captures-extended: captures-verify captures-fetch ## Compare every TP1 frame with the dataset authors' CSV exports
	@KNX_CAPTURE_EXTENDED=1 go test -count=1 -timeout 20m -run '^TestCorpus' ./internal/capture/

captures-generate: ## Rewrite the derived fields of manifest.json and SHA256SUMS (needs tshark; CSV counts from the cache)
	@KNX_CAPTURE_GENERATE=1 go test -count=1 -run '^TestGenerate$$' ./internal/capture/

check: fmt-check lint lint-ci vet vuln captures-verify coverpkg-check generate-check test coverage-check coverage-pkg-check examples cross docs-check ## Everything CI checks except the interop job

# The datapoint table generated from the KNX master data (dpt/masterdata_gen.go).
# dpt/masterdata.lock pins the XML (URL, schema, version, SHA-256); it is
# downloaded into .cache/ and never committed. Needs network: CI runs
# generate-check with the pinned file cached by the lock's hash.
generate: ## Regenerate dpt/masterdata_gen.go from the pinned KNX master data
	@scripts/masterdata.sh generate

generate-check: generate ## Fail if regenerating changes the committed dpt/masterdata_gen.go (CI drift check)
	@git diff --exit-code --stat -- dpt/masterdata_gen.go || { echo "dpt/masterdata_gen.go is out of date: run make generate and commit the result."; exit 1; }
	@untracked="$$(git ls-files --others --exclude-standard -- '*_gen.go')"; \
	if [ -n "$$untracked" ]; then echo "Generated files are not committed:"; echo "$$untracked"; exit 1; fi

masterdata-fetch: ## Download the pinned KNX master data into .cache/ and verify it
	@scripts/masterdata.sh fetch

masterdata-update: ## Pin the newest published KNX master data and regenerate
	@scripts/masterdata.sh update

masterdata-check: ## Report how the published KNX master data differs from the pin (exit 1)
	@scripts/masterdata.sh check

clean: ## Remove binaries and coverage files
	@rm -rf $(BIN_DIR) coverage.out coverage.html

# The documents against the code (DOC-008): docsync, as docs-check.yml runs it.
docs-check: ## Check that the documents agree with the code (docsync)
	@go run github.com/otfabric/docsync@$(DOCSYNC_VERSION) check .
