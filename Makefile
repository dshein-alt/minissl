# minissl — a tiny local CA.
#
#   make            build ./minissl
#   make test       go test -race ./...
#   make e2e        the end-to-end script (CLI + API + openssl cross-checks)
#   make check      fmt, vet, test
#   make run        build and serve from ./state
#   make install    install the binary into $(PREFIX)/bin (default /usr/local)

BINARY  ?= minissl
PREFIX  ?= /usr/local
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X minissl/internal/cli.Version=$(VERSION)
GO      ?= go

.PHONY: all build test race vet fmt fmt-check check e2e run install clean

all: build

build:
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/minissl

test:
	$(GO) test -race -count=1 ./...

race: test

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "not gofmt-clean:"; echo "$$out"; exit 1; fi

check: fmt-check vet test

e2e: build
	./scripts/e2e.sh

run: build
	./$(BINARY) serve

install: build
	install -D -m 0755 $(BINARY) $(DESTDIR)$(PREFIX)/bin/$(BINARY)

clean:
	rm -f $(BINARY)
	rm -rf state
