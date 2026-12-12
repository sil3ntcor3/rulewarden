# Run these inside the dev container so the host needs no Go toolchain:
#   scripts/dev.sh make test
#   scripts/integration.sh            (builds as you, runs as root in a throwaway netns)
# CI runs the same targets directly.

GO        ?= go
GOLANGCI  ?= $(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
GOVULN    ?= $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.10.0
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GATED     := internal/archive internal/backup internal/executor internal/rules internal/diff internal/lockout internal/drift internal/hooks internal/persist internal/syslog

.PHONY: all test cover lint vuln fmt build itest-build itest-run images

all: lint test build

test:
	$(GO) test -count=1 ./...

cover:
	$(GO) test -count=1 -covermode=atomic -coverprofile=coverage.out ./...
	sh scripts/coverage-gate.sh coverage.out 80 $(GATED)

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt -w"; exit 1; }
	$(GO) mod tidy -diff
	$(GO) vet ./...
	GOFLAGS= $(GOLANGCI) run ./...

vuln:
	GOFLAGS= $(GOVULN) ./...

fmt:
	gofmt -w .

build:
	$(GO) build -ldflags "-s -w -X main.version=$(VERSION)" -o bin/ ./cmd/...

# Integration tests touch a kernel ruleset: they must run as root in a throwaway network
# namespace (scripts/integration.sh or `sudo unshare --net`), never against a live host.
itest-build:
	for p in executor rules; do \
	  $(GO) test -c -tags integration -covermode=atomic -coverpkg=./internal/... -o bin/$$p.test ./internal/$$p || exit 1; \
	done

itest-run:
	cd internal/executor && ../../bin/executor.test -test.coverprofile=/tmp/executor.cover
	cd internal/rules && ../../bin/rules.test
	sh scripts/coverage-gate.sh /tmp/executor.cover 80 internal/executor

images:
	docker build --target executor -t sil3ntcor3/rulewarden-executor:dev --build-arg VERSION=$(VERSION) .
	docker build --target web -t sil3ntcor3/rulewarden:dev --build-arg VERSION=$(VERSION) .
