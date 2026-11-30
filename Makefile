# StrataBox Developer & Operations Makefile
#
# Quick start:
#   make build           # Build release stratabox, stratabox-daemon, and static musl stratabox-agent
#   make check           # Fast workspace typecheck across all targets
#   make doctor          # Run 1-second non-destructive host diagnostics
#   make install-harbor  # Editable install of sibling Python SDK + Harbor plugin
#   make test            # Run full Rust workspace test suite

.DEFAULT_GOAL := build

SHELL := /bin/bash
CARGO ?= cargo
MUSL_TARGET ?= x86_64-unknown-linux-musl
DETECTED_MUSL_CC := $(shell command -v x86_64-linux-musl-gcc 2>/dev/null || command -v musl-gcc 2>/dev/null || echo gcc)
CC_x86_64_unknown_linux_musl ?= $(DETECTED_MUSL_CC)

CLI_BIN := target/release/stratabox
DAEMON_BIN := target/release/stratabox-daemon
AGENT_BIN := target/$(MUSL_TARGET)/release/stratabox-agent

.PHONY: help build build-daemon build-agent check fmt-check doctor test clippy install-harbor clean-orphans

help: ## Show available Make targets
	@echo "StrataBox Makefile targets:"
	@echo "  make build           Build release stratabox + stratabox-daemon AND 100% static musl stratabox-agent (default)"
	@echo "  make build-daemon    Build release stratabox + stratabox-daemon binaries"
	@echo "  make build-agent     Build 100% static musl stratabox-agent binary (Alpine / scratch compatible)"
	@echo "  make check           Run fast cargo check across all workspace targets"
	@echo "  make fmt-check       Check Rust formatting across the workspace (rustfmt)"
	@echo "  make clippy          Run strict clippy lints across the Rust workspace (-D warnings)"
	@echo "  make doctor          Run fast (< 1s) non-destructive host diagnostics (stratabox doctor)"
	@echo "  make test            Run Rust workspace unit & kernel integration tests (cargo test --locked --workspace)"
	@echo "  make install-harbor  Install sibling Python SDK + Harbor plugin via uv pip editable install"
	@echo "  make clean-orphans   Safely remove stale/empty orphan StrataBox ext4/fncall/fc-workdir/jailer dirs and empty cgroups"
	@echo "  make help            Show this help message"

build: build-daemon build-agent ## Build release daemon/CLI and 100% static musl agent with ELF check
	@echo ""
	@echo "=== StrataBox Build Artifacts ==="
	@ls -lh "$(CLI_BIN)" "$(DAEMON_BIN)" "$(AGENT_BIN)"
	@echo ""
	@echo "=== Static ELF Verification ($(AGENT_BIN)) ==="
	@if command -v readelf >/dev/null 2>&1; then \
		if readelf -l "$(AGENT_BIN)" | grep -q "INTERP"; then \
			echo "ERROR: $(AGENT_BIN) has a PT_INTERP dynamic loader segment (not static)!" >&2; \
			exit 1; \
		fi; \
		if readelf -d "$(AGENT_BIN)" 2>/dev/null | grep -q "(NEEDED)"; then \
			echo "ERROR: $(AGENT_BIN) has DT_NEEDED shared library dependencies!" >&2; \
			exit 1; \
		fi; \
		echo "PASS: $(AGENT_BIN) is 100% statically linked (0 PT_INTERP, 0 DT_NEEDED)"; \
	elif command -v file >/dev/null 2>&1; then \
		file "$(AGENT_BIN)"; \
	else \
		echo "WARN: neither readelf nor file found; run ./$(CLI_BIN) doctor to verify static ELF linkage"; \
	fi

build-daemon: ## Build release stratabox and stratabox-daemon binaries
	$(CARGO) build --locked --release -p stratabox-daemon
	chmod 0755 "$(CLI_BIN)" "$(DAEMON_BIN)"

build-agent: ## Build 100% static musl stratabox-agent binary
	CC_x86_64_unknown_linux_musl=$(CC_x86_64_unknown_linux_musl) $(CARGO) build --locked --release --target $(MUSL_TARGET) -p stratabox-agent
	chmod 0755 "$(AGENT_BIN)"

check: ## Fast compile check across all workspace targets
	$(CARGO) check --locked --workspace --all-targets

fmt-check: ## Verify Rust formatting across the workspace
	$(CARGO) fmt --all -- --check

doctor: ## Run fast (< 1s) host health diagnostics
	@if [ ! -x "$(CLI_BIN)" ]; then $(MAKE) build-daemon; fi
	./$(CLI_BIN) doctor

test: ## Run Rust workspace tests
	$(CARGO) test --locked --workspace

clippy: ## Run strict clippy across all targets
	$(CARGO) clippy --locked --workspace --all-targets -- -D warnings

install-harbor: ## Editable install sibling Python SDK and Harbor integration
	@if [ ! -d "../stratabox-sdk-python" ]; then \
		echo "ERROR: sibling ../stratabox-sdk-python directory not found." >&2; \
		echo "Clone it next to this repo: git clone https://github.com/stratabox/stratabox-sdk-python.git ../stratabox-sdk-python" >&2; \
		exit 1; \
	fi
	uv pip install -e ../stratabox-sdk-python -e ./integrations/harbor

clean-orphans: ## Safely clean stale/empty orphan StrataBox temp dirs and empty cgroups
	@echo "Scanning for stale/empty orphan StrataBox host resources..."
	@removed_ext4=0; \
	for d in /var/tmp/stratabox-storage-ext4-*; do \
		[ -e "$$d" ] || continue; \
		if grep -Fq "$$d" /proc/self/mountinfo 2>/dev/null; then \
			echo "  skip mounted: $$d"; \
		elif [ -f "$$d/.owner.lock" ] && command -v flock >/dev/null 2>&1 && ! flock -n "$$d/.owner.lock" true 2>/dev/null; then \
			echo "  skip active locked: $$d"; \
		else \
			rm -rf "$$d" && removed_ext4=$$((removed_ext4 + 1)); \
		fi; \
	done; \
	removed_fncall=0; \
	for d in /tmp/stratabox-fncall-pool-*; do \
		[ -e "$$d" ] || continue; \
		if grep -Fq "$$d" /proc/self/mountinfo 2>/dev/null; then \
			echo "  skip mounted fncall pool: $$d"; \
		elif [ -f "$$d/.owner.lock" ] && command -v flock >/dev/null 2>&1 && ! flock -n "$$d/.owner.lock" true 2>/dev/null; then \
			echo "  skip active locked fncall pool: $$d"; \
		else \
			rm -rf "$$d" && removed_fncall=$$((removed_fncall + 1)); \
		fi; \
	done; \
	removed_fc=0; \
	for d in /tmp/stratabox-fc-*; do \
		[ -d "$$d" ] && [ ! -L "$$d" ] || continue; \
		fc_live=0; \
		for p in /proc/[0-9]*; do \
			[ -r "$$p/cmdline" ] || continue; \
			cmd=$$(tr '\0' ' ' < "$$p/cmdline" 2>/dev/null || true); \
			case "$$cmd" in \
				firecracker\ *|*/firecracker\ *) \
					case "$$cmd" in *"$$d/"*|*"$$d "|*"$$d") fc_live=1; break ;; esac ;; \
			esac; \
		done; \
		if grep -Fq "$$d" /proc/self/mountinfo 2>/dev/null; then \
			echo "  skip mounted fc workdir: $$d"; \
		elif [ -f "$$d/.owner.lock" ] && command -v flock >/dev/null 2>&1 && ! flock -n "$$d/.owner.lock" true 2>/dev/null; then \
			echo "  skip active locked fc workdir: $$d"; \
		elif [ "$$fc_live" -eq 1 ]; then \
			echo "  skip live firecracker workdir: $$d"; \
		else \
			rm -rf "$$d" && removed_fc=$$((removed_fc + 1)); \
		fi; \
	done; \
	removed_cache=0; \
	for f in /var/tmp/stratabox-bootstrap-base-cache-*.erofs* /tmp/stratabox-bootstrap-base-cache-*.erofs*; do \
		[ -e "$$f" ] || continue; \
		base_f=$$(basename "$$f"); \
		cache_pid=$${base_f#stratabox-bootstrap-base-cache-}; \
		cache_pid=$${cache_pid%%.erofs*}; \
		if [[ "$$cache_pid" =~ ^[0-9]+$$ ]] && [ -d "/proc/$$cache_pid" ]; then \
			echo "  skip live bootstrap cache (pid $$cache_pid): $$f"; \
		else \
			rm -f "$$f" && removed_cache=$$((removed_cache + 1)); \
		fi; \
	done; \
	removed_jailer=0; \
	for d in /var/tmp/stratabox-jailer/firecracker/*; do \
		[ -e "$$d" ] || continue; \
		jail_id=$$(basename "$$d"); \
		jail_live=0; \
		for p in /proc/[0-9]*; do \
			[ -r "$$p/cmdline" ] || continue; \
			cmd=$$(tr '\0' ' ' < "$$p/cmdline" 2>/dev/null || true); \
			case "$$cmd" in \
				jailer\ *|*/jailer\ *|firecracker\ *|*/firecracker\ *) \
					case "$$cmd" in *"--id $$jail_id "*|*"--id $$jail_id"|*"--id=$$jail_id "*|*"--id=$$jail_id") jail_live=1; break ;; esac ;; \
			esac; \
		done; \
		if grep -Fq "$$d" /proc/self/mountinfo 2>/dev/null; then \
			echo "  skip mounted jail: $$d"; \
		elif [ "$$jail_live" -eq 1 ]; then \
			echo "  skip live jailed firecracker: $$d"; \
		else \
			rm -rf "$$d" && removed_jailer=$$((removed_jailer + 1)); \
		fi; \
	done; \
	removed_cg=0; \
	for cg in /sys/fs/cgroup/stratabox-*; do \
		[ -d "$$cg" ] || continue; \
		cg_lock="/var/tmp/stratabox-cgroup-locks/$$(basename "$$cg").lock"; \
		if [ -f "$$cg_lock" ] && command -v flock >/dev/null 2>&1 && ! flock -n "$$cg_lock" true 2>/dev/null; then \
			echo "  skip active locked cgroup: $$cg"; \
			continue; \
		fi; \
		if [ -f "$$cg/cgroup.events" ] && ! grep -q "populated 0" "$$cg/cgroup.events" 2>/dev/null; then \
			echo "  skip populated cgroup: $$cg"; \
			continue; \
		fi; \
		if [ -f "$$cg/cgroup.procs" ] && [ -s "$$cg/cgroup.procs" ]; then \
			echo "  skip active cgroup: $$cg"; \
			continue; \
		fi; \
		find "$$cg" -depth -type d -exec rmdir {} + 2>/dev/null && removed_cg=$$((removed_cg + 1)) || true; \
	done; \
	echo "Cleaned: ext4=$$removed_ext4, fncall_pool=$$removed_fncall, fc_workdir=$$removed_fc, bootstrap_cache=$$removed_cache, jailer=$$removed_jailer, empty_cgroups=$$removed_cg"
