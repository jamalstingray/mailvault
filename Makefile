.PHONY: build test test-full bench-load bench-load-pg lint modules vuln vuln-source check consumer consumer-published demo \
	release-snapshot release-build release-verify release-tag-check goreleaser-version \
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

# How long each row of bench-load sends mail for. A count, such as 50x,
# sends that many messages in every row instead.
BENCHTIME := 2s

# Latency, throughput and memory of the SMTP half under concurrent sessions,
# by where the mail goes, how large it is and how many senders there are:
# BenchmarkSessions in app/daemon, read as docs/running.md says. It needs no
# Docker and nothing outside this machine, takes several minutes and, in its
# largest rows, about 2 GB of memory. It is a measurement, not a check: it
# is not part of `make check` and nothing fails on its numbers.
#
# BENCH names another of its benchmarks: BenchmarkSessionsUndeclaredSize is
# the same mail from senders that do not say how large a message is.
BENCH := BenchmarkSessions
bench-load:
	go test ./app/daemon/ -run '^$$' -bench '^$(BENCH)$$' -benchtime $(BENCHTIME) -timeout 60m

# The same with the recipient looked up, and inbox mail stored, in a real
# PostgreSQL: a throwaway container, as the tests use, so this one needs
# Docker. BenchmarkSessionsPostgres says what it adds and what it leaves out.
bench-load-pg:
	go test ./app/daemon/ -run '^$$' -bench '^BenchmarkSessionsPostgres$$' -benchtime $(BENCHTIME) -timeout 60m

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

# How .goreleaser.yaml builds the executables of a release: without the
# symbol table. Keep the two in step.
RELEASE_BUILD := CGO_ENABLED=0 go build -trimpath -ldflags '-s -w'

# The gate: both executables that ship, scanned twice. Any finding fails.
#
# As `make build` builds them, govulncheck reads the symbol table and
# reports a vulnerability only when the function that has it was linked in:
# a finding there is code that runs.
#
# As a release builds them there is no symbol table, and govulncheck
# reports every known vulnerability of every module in the binary, called
# or not. That is the result anybody gets who scans a downloaded release,
# so it has to be clean too: a module is upgraded even when the first scan
# says its fault is out of reach.
vuln: build $(GOVULNCHECK)
	$(GOVULNCHECK) -mode=binary build/mailvaultd
	$(GOVULNCHECK) -mode=binary build/mailvault
	$(RELEASE_BUILD) -o build/release/mailvaultd ./cmd/mailvaultd
	$(RELEASE_BUILD) -o build/release/mailvault ./cmd/mailvault
	$(GOVULNCHECK) -mode=binary build/release/mailvaultd
	$(GOVULNCHECK) -mode=binary build/release/mailvault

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

# The Go client and both executables, got the way somebody outside this
# repository gets them: `go get` and `go install` in a new module with a
# module cache of its own, no replace directive and no path into this
# checkout. It checks this tree, packed as a module proxy would serve it, so
# it needs no network and no commit has to be published first.
consumer:
	scripts/consumer-check.sh candidate

# The same against what proxy.golang.org serves for VERSION: a tag, a
# branch, a commit or `latest`. It needs the network, and it is the check of
# a release after its tag is pushed, not of a change: nothing in `make
# check` or in CI depends on what is published.
#
# VERSION reaches the script through the environment, and TAG below does
# too: written into the recipe as $(VERSION) it would be shell text, and a
# branch or a tag can be named `$(anything)`.
consumer-published: export VERSION ?= main
consumer-published:
	scripts/consumer-check.sh published "$$VERSION"

# The walkthrough of examples/local/README.md, run from start to finish and
# then removed: containers, a server, an account, a verified domain, one
# message forwarded and one kept in an inbox. It needs Docker with Compose,
# and fails if any step of what a new user is told to do stops working.
demo: build
	examples/local/demo.sh

# Everything CI checks, in one command.
check: modules lint test-full vuln vuln-source consumer demo

# Everything a release is made of, built into dist/ from the working tree,
# and then checked: both binaries for every platform, the archives,
# checksums.txt. It publishes nothing and needs no tag. goreleaser is
# installed from its releases, so, as with the linter, the recipe checks it
# is the version the release workflow runs.
release-snapshot: goreleaser-version
	goreleaser check
	goreleaser release --snapshot --clean
	$(MAKE) release-verify

# The same for the tag HEAD is at, as the release workflow runs it: the
# files of that version and its release notes (dist/CHANGELOG.md), built
# once and then checked. It publishes nothing either. The workflow uploads
# the files this leaves in dist/, and builds nothing after it.
release-build: goreleaser-version
	goreleaser check
	goreleaser release --clean --skip=publish --release-footer-tmpl=.github/release-footer.md
	$(MAKE) release-verify

# Checks the archives and checksums.txt that are in dist/, the files that
# get uploaded: scripts/release-verify.sh says what it looks for.
release-verify: $(GOVULNCHECK)
	scripts/release-verify.sh dist $(GOVULNCHECK)

# Says whether TAG may be pushed, or was rightly pushed: it is a version, it
# is on main, and the module proxy does not already serve that version from
# another commit. Run it before pushing a tag, which cannot be taken back.
release-tag-check:
	scripts/release-tag-check.sh "$$TAG"

# A goreleaser from its releases, as the workflow installs, says 2.13.3, and
# one built by "go install" says v2.13.3: the two are compared without the v.
goreleaser-version:
	@found="$$(goreleaser --version 2>/dev/null | awk '/^GitVersion:/ {print $$2}')"; \
	if [ "$${found#v}" != "$(GORELEASER_VERSION:v%=%)" ]; then \
		echo "goreleaser $(GORELEASER_VERSION) is required, found '$$found'" >&2; \
		exit 1; \
	fi

print-goreleaser-version:
	@echo $(GORELEASER_VERSION)

migration/create:
	migrate create -ext sql -dir gateways/repository/pg/migrations -seq $(NAME)
