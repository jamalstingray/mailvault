.PHONY: build test test-full lint modules vuln vuln-source check release-snapshot \
	print-golangci-lint-version print-goreleaser-version migration/create

# The versions of the tools the targets below run. The CI workflow calls
# these targets and reads these versions, so what passes here passes there.
GOVULNCHECK_VERSION   := v1.11.0
GOLANGCI_LINT_VERSION := v2.16.0
GORELEASER_VERSION    := v2.13.3

# govulncheck is built at that version into build/tools, under a name that
# carries it, so changing the version above builds the new one.
TOOLS       := $(CURDIR)/build/tools
GOVULNCHECK := $(TOOLS)/govulncheck-$(GOVULNCHECK_VERSION)

build:
	go build -o build/mailvaultd ./cmd/mailvaultd
	go build -o build/mailvault ./cmd/mailvault

test:
	go test -short -race ./...

# Needs Docker: the repository tests run against a throwaway PostgreSQL.
# Leaves the profile in coverage.out and prints the total.
test-full:
	go test -race -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out | tail -n 1

# golangci-lint is installed from its releases, not built here, so this
# checks that the one on PATH is the version CI runs: a different version
# reports different findings.
lint:
	@found="v$$(golangci-lint version --short 2>/dev/null)"; \
	if [ "$$found" != "$(GOLANGCI_LINT_VERSION)" ]; then \
		echo "lint: golangci-lint $(GOLANGCI_LINT_VERSION) is required, found '$$found'" >&2; \
		exit 1; \
	fi
	golangci-lint run ./...

print-golangci-lint-version:
	@echo $(GOLANGCI_LINT_VERSION)

# The modules on disk are the ones go.sum names, and go.mod and go.sum are
# what `go mod tidy` would write.
modules:
	go mod verify
	go mod tidy -diff

$(GOVULNCHECK):
	GOBIN=$(TOOLS) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	mv $(TOOLS)/govulncheck $@

# The gate: both executables that ship, scanned as built. A binary scan
# reports only what was linked in, so a finding here is in production.
vuln: build $(GOVULNCHECK)
	$(GOVULNCHECK) -mode=binary build/mailvaultd
	$(GOVULNCHECK) -mode=binary build/mailvault

# The source scan also covers what only the tests import, which no binary
# carries. Its findings are reported and do not fail the target; anything
# else, a scan that could not run, does. govulncheck exits 3 for findings.
vuln-source: $(GOVULNCHECK)
	@$(GOVULNCHECK) ./...; rc=$$?; \
	if [ $$rc -eq 3 ]; then \
		echo "vuln-source: the findings above do not fail this target; read them" >&2; \
		if [ -n "$$GITHUB_ACTIONS" ]; then echo "::warning title=govulncheck::the source scan reported findings: read this step's log"; fi; \
		exit 0; \
	fi; \
	exit $$rc

# Everything CI checks, in one command.
check: modules lint test-full vuln vuln-source

# Everything a release is made of, built into dist/ from the working tree:
# both binaries for every platform, the archives, checksums.txt. It publishes
# nothing and needs no tag. goreleaser is installed from its releases, so,
# as with the linter, this checks it is the version the release workflow runs.
release-snapshot:
	@found="$$(goreleaser --version 2>/dev/null | awk '/^GitVersion:/ {print $$2}')"; \
	if [ "$$found" != "$(GORELEASER_VERSION)" ]; then \
		echo "release-snapshot: goreleaser $(GORELEASER_VERSION) is required, found '$$found'" >&2; \
		exit 1; \
	fi
	goreleaser check
	goreleaser release --snapshot --clean

print-goreleaser-version:
	@echo $(GORELEASER_VERSION)

migration/create:
	migrate create -ext sql -dir gateways/repository/pg/migrations -seq $(NAME)
