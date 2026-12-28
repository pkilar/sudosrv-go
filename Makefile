# Makefile for the Go Sudo I/O Log Server

# RPM package version
# The single source of truth for the version. Every packaging format derives
# its version field from this file; none of them restates it.
PKG_VERSION=$(shell tr -d "[:space:]" < VERSION)

# Go variables
GOCMD=go
GOBUILD=$(GOCMD) build
GOTEST=$(GOCMD) test
GOCLEAN=$(GOCMD) clean
GOMOD=$(GOCMD) mod

# Protoc variables
PROTOC=protoc
# The protoc-gen-go plugin is pinned by the `tool` directive in go.mod (Go 1.24+)
# rather than taken from PATH, so the generator version always matches the
# google.golang.org/protobuf runtime this module compiles against. Resolved
# lazily (=, not :=) so non-proto targets never pay for building the plugin.
PROTOC_GEN_GO=$(shell $(GOCMD) tool -n protoc-gen-go)
PROTO_SRC_DIR=pkg/sudosrv_proto
PROTO_SRC_FILE=$(PROTO_SRC_DIR)/sudo_logsrv.proto
PROTO_GO_OUT_DIR=$(PROTO_SRC_DIR)/

# Binary variables
BINARY_NAME=sudosrv
CMD_PATH=./cmd/sudosrv

# logsh, the recording login shell. Built with CGO_ENABLED=0 ALWAYS, not just
# for release: logsh is set as an account's shell in /etc/passwd, so a dynamic
# linker that cannot resolve it does not degrade the login, it prevents the login
# entirely. A static binary removes that whole failure mode. The cost is that
# os/user can no longer consult NSS, which is why record_users accepts numeric
# uids -- see Config.ShouldRecord.
LOGSH_BINARY_NAME=logsh
LOGSH_CMD_PATH=./cmd/logsh
LOGSH_ENV=CGO_ENABLED=0

# wiredump, the journal/cache decoder. A debugging tool, so it is not part of
# `build` and the packages do not ship it -- but it is the only way to read a
# parked journal, which is by definition the sole copy of a session that never
# reached a server.
WIREDUMP_BINARY_NAME=wiredump
WIREDUMP_CMD_PATH=./cmd/wiredump

# The version stamped into both binaries, from the one place it is written.
# Without it `-version` reports "dev", which is the point: an uninjected build
# should be recognisable rather than claim a release it is not.
VERSION_X = -X main.appVersion=$(PKG_VERSION)

# Build flags. The stripped variant carries the version too -- a release binary
# is the one that most needs to be able to say which release it is.
# Release builds, and logsh always, also pass -trimpath, which keeps the build
# directory out of the binary: reproducible output, and no reference to the
# build machine.
LDFLAGS_VERSION = -ldflags="$(VERSION_X)"
LDFLAGS_STRIP = -ldflags="-s -w $(VERSION_X)"

# Default target executed when you just run `make`
.DEFAULT_GOAL := help

# Phony targets do not represent files
.PHONY: lint lint-packaging lint-packages targets all build build-logsh build-wiredump install-logsh build-release build-linux-amd64 build-linux-arm64 release-all build-static-linux-amd64 build-static-linux-arm64 release-static-all proto test deps run clean help rpm deb arch

# Build the application for local architecture
all: build

build: proto deps build-logsh
	@echo "Building the application for local architecture..."
	$(GOBUILD) $(LDFLAGS_VERSION) -o $(BINARY_NAME) $(CMD_PATH)
	@echo "Build complete: ./$(BINARY_NAME)"

# Build logsh, the recording login shell. See LOGSH_ENV for why this is always
# a static build.
build-logsh:
	@echo "Building logsh (static) for local architecture..."
	$(LOGSH_ENV) $(GOBUILD) -trimpath $(LDFLAGS_VERSION) -o $(LOGSH_BINARY_NAME) $(LOGSH_CMD_PATH)
	@echo "Build complete: ./$(LOGSH_BINARY_NAME)"

# Build wiredump, the wire-format decoder for journals and relay cache files.
# Deliberately not a dependency of `build`: it is a debugging tool, not part of
# what a host runs.
build-wiredump:
	@echo "Building wiredump for local architecture..."
	$(GOBUILD) -o $(WIREDUMP_BINARY_NAME) $(WIREDUMP_CMD_PATH)
	@echo "Build complete: ./$(WIREDUMP_BINARY_NAME)"

# Install logsh on THIS host: binary, symlinks, /etc/shells, then verify.
# Switches no account -- see docs/logsh-deployment.md for the rollout sequence
# and the mandatory break-glass drill.
install-logsh: build-logsh
	install -D -m 0755 $(LOGSH_BINARY_NAME) $(DESTDIR)/usr/sbin/$(LOGSH_BINARY_NAME)
	install -d -m 0755 $(DESTDIR)/etc/logsh
	@if [ ! -f $(DESTDIR)/etc/logsh/logsh.yaml ]; then \
		install -m 0644 examples/logsh.yaml $(DESTDIR)/etc/logsh/logsh.yaml; \
		echo "Installed a starter config at /etc/logsh/logsh.yaml -- review it before enabling."; \
	fi
	ROOT=$(DESTDIR) ./packaging/logsh/logsh-install.sh install
	@echo
	@echo "Installed. NO account has been switched."
	@echo "Next: logsh-install.sh verify, then read docs/logsh-deployment.md."

# Build a stripped release binary for the local architecture
build-release: proto deps
	@echo "Building stripped release binary for local architecture..."
	$(GOBUILD) -trimpath $(LDFLAGS_STRIP) -o $(BINARY_NAME) $(CMD_PATH)
	@echo "Stripped build complete: ./$(BINARY_NAME)"

# Build stripped release binaries for specific architectures
build-linux-amd64: proto deps
	@echo "Building for Linux (x86_64)..."
	GOOS=linux GOARCH=amd64 $(GOBUILD) -trimpath $(LDFLAGS_STRIP) -o $(BINARY_NAME)-linux-amd64 $(CMD_PATH)
	@echo "Build complete: ./$(BINARY_NAME)-linux-amd64"

build-linux-arm64: proto deps
	@echo "Building for Linux (ARM64)..."
	GOOS=linux GOARCH=arm64 $(GOBUILD) -trimpath $(LDFLAGS_STRIP) -o $(BINARY_NAME)-linux-arm64 $(CMD_PATH)
	@echo "Build complete: ./$(BINARY_NAME)-linux-arm64"

# Build all release binaries
release-all: build-linux-amd64 build-linux-arm64
	@echo "All release binaries built."

# Build stripped, statically linked release binaries for specific architectures
build-static-linux-amd64: proto deps
	@echo "Building statically linked binary for Linux (x86_64)..."
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GOBUILD) -trimpath $(LDFLAGS_STRIP) -o $(BINARY_NAME)-linux-amd64-static $(CMD_PATH)
	@echo "Build complete: ./$(BINARY_NAME)-linux-amd64-static"

build-static-linux-arm64: proto deps
	@echo "Building statically linked binary for Linux (ARM64)..."
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GOBUILD) -trimpath $(LDFLAGS_STRIP) -o $(BINARY_NAME)-linux-arm64-static $(CMD_PATH)
	@echo "Build complete: ./$(BINARY_NAME)-linux-arm64-static"

# Build all static release binaries
release-static-all: build-static-linux-amd64 build-static-linux-arm64
	@echo "All static release binaries built."


# Generate Go code from the .proto file
proto:
	@echo "Generating protobuf Go code from $(PROTO_SRC_FILE)..."
	$(PROTOC) --plugin=protoc-gen-go=$(PROTOC_GEN_GO) --proto_path=$(PROTO_SRC_DIR) --go_out=$(PROTO_GO_OUT_DIR) --go_opt=paths=source_relative $(PROTO_SRC_FILE)

# Run all unit tests verbosely with race detection
test:
	@echo "Running tests..."
	$(GOTEST) -race -timeout 600s -v ./...

# Run the linter. This is the ONLY place the version is pinned: the CI lint job
# runs `make lint` rather than the golangci-lint action, so there is no second
# copy of the version to drift out of step with this one.
# `go run pkg@version` resolves in an isolated module, so the version is pinned
# WITHOUT adding golangci-lint's dependency graph to go.mod/go.sum -- a tool
# directive here would add ~900 lines of go.sum for a binary that never ships.
GOLANGCI_LINT_VERSION = v2.15.0

lint:
	@echo "Running golangci-lint $(GOLANGCI_LINT_VERSION)..."
	$(GOCMD) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

# Build each package format in a clean container and lint the BUILT package.
# Linting the recipe only proves it parses; linting the artefact is what catches
# a dependency nothing declares or a scriptlet naming a build-time path.
# Lints COMMITTED state -- the build stages from `git archive HEAD`.
# Build one target's packages in a clean container. `make targets` lists them.
# The container supplies the distribution; this machine supplies the
# architecture, so a target is buildable only on hardware it declares.
build-package-%:
	./packaging/build-in-container.sh $*

lint-package-%:
	./packaging/build-in-container.sh $* --lint

targets:
	@./packaging/targets.sh list

# Every target this machine's architecture can build.
lint-packages:
	@for t in $$(./packaging/targets.sh list); do \
		if ./packaging/targets.sh supports $$t $$(uname -m | sed -e s/x86_64/amd64/ -e s/aarch64/arm64/); then \
			./packaging/build-in-container.sh $$t --lint || exit 1; \
		else \
			echo ":: skipping $$t (not buildable on this architecture)"; \
		fi; \
	done

# Shorthand kept for muscle memory: one default target per format. These are
# aliases, not the interface -- a format can have several targets now.
lint-packaging-rpm:  lint-package-fedora
lint-packaging-deb:  lint-package-debian-stable
lint-packaging-arch: lint-package-arch
lint-packaging: lint-packages

# Tidy Go module dependencies
deps:
	@echo "Tidying module dependencies..."
	$(GOMOD) tidy

# Build and run the application with a default config file path
# Example: make run CONFIG=./config.yaml
CONFIG ?= config.yaml
run: build
	@echo "Running the server with config: $(CONFIG)..."
	./$(BINARY_NAME) -config=$(CONFIG)

# Clean up all build artifacts
clean:
	@echo "Cleaning up..."
	rm -f $(BINARY_NAME) $(BINARY_NAME)-linux-amd64 $(BINARY_NAME)-linux-arm64 $(BINARY_NAME)-linux-amd64-static $(BINARY_NAME)-linux-arm64-static
#	rm -rf deb/
	$(GOCLEAN)

# Packaging. Each format has one entry point of the same shape under
# packaging/<format>/; they stage a source snapshot into a gitignored build tree
# and inject $(PKG_VERSION) into that format's version field.
rpm:
	./packaging/rpm/build-rpm.sh

deb:
	./packaging/debian/build-deb.sh

arch:
	./packaging/arch/build-arch.sh

# Display help information
help:
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  all                      Build the application binary for the local architecture (default)."
	@echo "  build                    Compile the application for the local architecture."
	@echo "  build-release            Build a smaller, stripped binary for the local architecture."
	@echo "  build-linux-amd64        Cross-compile a stripped binary for Linux (x86_64)."
	@echo "  build-linux-arm64        Cross-compile a stripped binary for Linux (ARM64)."
	@echo "  release-all              Build all release binaries (linux-amd64, linux-arm64)."
	@echo "  build-static-linux-amd64 Cross-compile a statically linked binary for Linux (x86_64)."
	@echo "  build-static-linux-arm64 Cross-compile a statically linked binary for Linux (ARM64)."
	@echo "  release-static-all       Build all static release binaries."
	@echo "  proto                    Generate Go code from the protobuf definition."
	@echo "  test                     Run all unit tests."
	@echo "  lint                     Run golangci-lint (version pinned in go.mod)."
	@echo "  targets                  List the distributions that can be built."
	@echo "  build-package-<target>   Build one target in a clean container (e.g. build-package-rhel9)."
	@echo "  lint-package-<target>    Build one target and lint the result."
	@echo "  lint-packages            Build and lint every target this machine's arch supports."
	@echo "  deps                     Ensure all Go module dependencies are correct."
	@echo "  run                      Build and run the server. Use 'make run CONFIG=path/to/config.yaml' to specify a config file."
	@echo "  clean                    Remove all compiled binaries and build cache."
	@echo "  rpm                      Build RPM package for distribution."
	@echo "  deb                      Build Debian package for distribution."
	@echo "  arch                     Build Arch Linux package for distribution."
	@echo "  help                     Display this help message."
