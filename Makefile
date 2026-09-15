# redbg
#
# `make install` is the whole story: build a release and put it on the path.
#
#   make install                 install to /usr/local/bin
#   make install PREFIX=~/.local install somewhere that needs no sudo
#   make uninstall               take it back out

PREFIX  ?= /usr/local
BINDIR  := $(PREFIX)/bin
BIN     := redbg
TARGET  := target/release/$(BIN)

# Installing into /usr/local needs root; installing into a home directory does not. Decide
# by trying to write, rather than by assuming which prefix the user chose.
SUDO := $(shell test -w $(BINDIR) 2>/dev/null || test ! -e $(BINDIR) -a -w $(dir $(BINDIR)) 2>/dev/null || echo sudo)

.PHONY: all build install uninstall test check fmt clean help

all: build

build: ## Build the release binary
	cargo build --release --locked

install: build ## Build and install into PREFIX/bin
	@echo "▸ installing $(BIN) to $(BINDIR)"
	@$(SUDO) mkdir -p $(BINDIR)
	@$(SUDO) install -m 0755 $(TARGET) $(BINDIR)/$(BIN)
	@echo
	@echo "  $(BIN) $$($(BINDIR)/$(BIN) --version | awk '{print $$2}') → $(BINDIR)/$(BIN)"
	@echo "  point an agent at it with: $(BIN) --agents-read-this"
	@echo

# Sessions are left alone: they are the user's work, not ours to delete.
uninstall: ## Remove the binary
	@$(SUDO) rm -f $(BINDIR)/$(BIN)
	@echo "▸ removed $(BINDIR)/$(BIN)"
	@echo "  sessions in ~/.redbg/sessions were left alone"

test: ## Run the test suite
	cargo test --workspace

check: ## Everything CI runs: format, lints, tests, dependency direction
	cargo xtask ci

fmt: ## Format every crate
	cargo fmt --all

clean: ## Remove the build directory
	cargo clean

help: ## This list
	@grep -hE '^[a-z][a-z-]*:.*## ' $(MAKEFILE_LIST) \
		| sed -e 's/:[^#]*## /\t/' \
		| awk -F'\t' '{printf "  \033[1m%-11s\033[0m %s\n", $$1, $$2}'
