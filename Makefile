.PHONY: build test run fmt vet release clean

VERSION ?= $(shell sed -n 's/^var Version = "\(.*\)"/\1/p' internal/version/version.go)
LDFLAGS := -s -w -X kbgo/internal/version.Version=$(VERSION)

build:
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/kb ./cmd/kb

test:
	go test ./...

run: build
	./bin/kb serve

fmt:
	gofmt -w .

vet:
	go vet ./...

release:
	rm -rf dist
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/kb-$(VERSION)-darwin-arm64 ./cmd/kb
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/kb-$(VERSION)-linux-amd64 ./cmd/kb
	shasum -a 256 dist/kb-* | sed 's|dist/||' > dist/SHA256SUMS
	cat dist/SHA256SUMS

clean:
	rm -rf bin dist
