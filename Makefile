# minissl — a tiny local CA.
#
#   make            build ./minissl
#   make test       go test -race ./...
#   make e2e        the end-to-end script (CLI + API + openssl cross-checks)
#   make check      fmt, vet, test
#   make run        build and serve from ./state
#   make install    install the binary into $(PREFIX)/bin (default /usr/local)
#   make user-unit  install the binary and the unit into your account, no root

BINARY  ?= minissl
PREFIX  ?= /usr/local
DOC_DIR  ?= $(PREFIX)/share/doc/minissl
# Where the user service lands: your account, no privileges involved.
USER_BIN  ?= $(HOME)/.local/bin
USER_UNIT ?= $(HOME)/.config/systemd/user
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X minissl/internal/cli.Version=$(VERSION)
GO      ?= go
# A static binary: no libc, no dynamic loader. The unit sandboxes the service
# (PrivateTmp, PrivateDevices, seccomp), and a binary that depends on
# /lib64/ld-linux-x86-64.so.2 has one more thing to fail on in there. Static
# also shrinks the seccomp surface.
CGO     ?= 0

.PHONY: all build test race vet fmt fmt-check check e2e run install user-unit doc clean

all: build

build:
	CGO_ENABLED=$(CGO) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/minissl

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
	install -D -m 0644 README.md $(DESTDIR)$(DOC_DIR)/README.md
	install -D -m 0644 LICENSE $(DESTDIR)$(DOC_DIR)/LICENSE
	install -D -m 0644 config.json.example $(DESTDIR)$(DOC_DIR)/config.json.example

# The systemd unit and its settings file. The unit reads the state directory
# from the env file, so the CA can be moved without editing the unit.
# The user service: the binary in ~/.local/bin, the unit in
# ~/.config/systemd/user, and the user manager told to look again. No root, and
# nothing outside your home directory.
user-unit: build
	install -D -m 0755 $(BINARY) $(USER_BIN)/$(BINARY)
	install -D -m 0644 packaging/systemd/minissl.service $(USER_UNIT)/$(BINARY).service
	systemctl --user daemon-reload
	@echo
	@echo "installed:"
	@echo "  $(USER_BIN)/$(BINARY)"
	@echo "  $(USER_UNIT)/$(BINARY).service"
	@echo "next:  $(USER_BIN)/$(BINARY) --state $$HOME/.local/share/$(BINARY) ca init --public-url https://host:19443 --server-san dns:host"
	@echo "       systemctl --user enable --now $(BINARY)      # loginctl enable-linger $$USER to survive logout"

doc:
	@out=$$(systemd-analyze --user verify $(USER_UNIT)/$(BINARY).service 2>&1); \
	  if [ -n "$$out" ]; then echo "systemd-analyze verify:"; echo "$$out"; fi

clean:
	rm -f $(BINARY)
	rm -rf state
