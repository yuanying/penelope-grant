.DEFAULT_GOAL := help

.PHONY: help fmt fmt-check vet lint test test-openssh test-node tidy vuln build clean
help: ## List development commands
	@awk -F ':.*## ' '/^[a-z-]+:.*## / {printf "%-16s %s\n", $$1, $$2}' Makefile
fmt: ## Format Go files
	go fmt ./...
fmt-check: ## Reject unformatted Go files
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
vet: ## Check Go packages
	go vet ./...
# Keep tool dependencies out of the signing binary's module graph.
lint: ## Run golangci-lint
	go tool -modfile=tools/go.mod golangci-lint run ./...
vuln: ## Check reachable vulnerabilities
	go tool -modfile=tools/go.mod govulncheck ./...
tidy: ## Tidy both modules
	go mod tidy
	cd tools && go mod tidy
test: ## Run local unit tests
	go test ./...
	python3 -B -m unittest discover -s internal/node
test-openssh: ## Exercise ssh-keygen with a disposable software test key
	go test -tags=openssh ./internal/cert
test-node: ## Exercise real sshd/systemd (disposable GitHub runner only)
	bash internal/node/test-node.sh
# Refuse to lose VCS metadata. No release binaries: build a reviewed checkout.
build: ## Build for this computer
	go build -buildvcs=true -trimpath -o bin/penelope-grant ./cmd/penelope-grant
clean: ## Remove local binaries
	rm -rf bin
