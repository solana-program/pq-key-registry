# Targets invoked by the reusable workflow in solana-program/actions. Package
# names are the directory names: interface, program, keygen, cli.

RUST_TOOLCHAIN_NIGHTLY = $(shell toml get ./Cargo.toml workspace.metadata.toolchains.nightly)
SOLANA_CLI_VERSION = $(shell toml get ./Cargo.toml workspace.metadata.cli.solana)

nightly = +${RUST_TOOLCHAIN_NIGHTLY}

rust-toolchain-nightly:
	@echo ${RUST_TOOLCHAIN_NIGHTLY}

solana-cli-version:
	@echo ${SOLANA_CLI_VERSION}

audit:
	cargo audit $(ARGS)

spellcheck:
	cargo spellcheck --code 1 $(ARGS)

format-check-%:
	cargo $(nightly) fmt --check --manifest-path $*/Cargo.toml $(ARGS)

clippy-%:
	cargo $(nightly) clippy --manifest-path $*/Cargo.toml \
		--all-targets \
		--all-features \
		--release \
		-- \
		--deny=warnings \
		--deny=clippy::default_trait_access \
		--deny=clippy::arithmetic_side_effects \
		--deny=clippy::manual_let_else \
		--deny=clippy::used_underscore_binding $(ARGS)

build-doc-%:
	RUSTDOCFLAGS="-D warnings" cargo $(nightly) doc --no-deps --manifest-path $*/Cargo.toml $(ARGS)

powerset-%:
	cargo $(nightly) hack check --feature-powerset --all-targets --manifest-path $*/Cargo.toml $(ARGS)

build-sbf-%:
	cargo build-sbf --manifest-path $*/Cargo.toml $(ARGS)

test-%:
	cargo test --release --manifest-path $*/Cargo.toml $(ARGS)

# The program tests also load a test program that calls the registry through CPI.
build-sbf-program:
	cargo build-sbf --manifest-path program/Cargo.toml $(ARGS)
	cargo build-sbf --manifest-path program/tests/fixtures/cpi-caller/Cargo.toml $(ARGS)

# The known-answer tests, run through the CLI binary.
test-cli:
	cargo test --release --manifest-path cli/Cargo.toml $(ARGS)
	cargo run --release -p solana-pq-key-registry -- kat
