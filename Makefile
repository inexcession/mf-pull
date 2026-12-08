.PHONY: vet test race lint check build live-login live-refresh

BIN := bin/mf-pull

vet:
	go vet ./...

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

lint:
	golangci-lint run ./...

check: vet race lint

build:
	@mkdir -p bin
	go build -o $(BIN) ./cmd/mf-pull

live-login:
	MF_LIVE_TEST=1 go test -v -count=1 -run '^TestLiveSignInFeasibility$$' ./internal/runner

live-refresh:
	MF_LIVE_TEST=1 MF_LIVE_REFRESH=1 go test -v -count=1 -run '^TestLiveBulkRefreshAndDuplicateSkip$$' ./internal/runner
