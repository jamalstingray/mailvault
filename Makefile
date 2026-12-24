.PHONY: build test test-full lint vuln migration/create

build:
	go build -o build/mailvaultd ./cmd/mailvaultd
	go build -o build/mailvault ./cmd/mailvault

test:
	go test -short -race ./...

test-full:
	go test -race -coverprofile=coverage.out ./...

lint:
	golangci-lint run ./...

# Mirrors the CI vuln job: the binary scan is the gate, the module scan is
# informational. internal/testpg pulls github.com/docker/docker via
# ory/dockertest; its two findings have no upstream fix and are imported only
# from _test.go files, so they never reach the binary.
vuln: build
	govulncheck -mode=binary build/mailvaultd
	govulncheck -mode=binary build/mailvault
	-govulncheck ./...

migration/create:
	migrate create -ext sql -dir gateways/repository/pg/migrations -seq $(NAME)
