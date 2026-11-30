# SPDX-License-Identifier: GPL-3.0-only
# `make test` runs everything: the Rust tests with and without the token
# feature, clippy, and a C program built against include/nfse.h.
CC ?= cc
TARGET ?= target/debug

.PHONY: test rust-test c-test lint header server-lib

test: rust-test lint c-test

rust-test:
	cargo test --workspace
	cargo test -p nfse -p nfse-ffi --no-default-features

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy -p nfse -p nfse-ffi --all-targets --no-default-features -- -D warnings
	cargo fmt --all --check

c-test:
	cargo build -p nfse-ffi
	$(CC) -Wall -Wextra -Werror -std=c11 -Infse-ffi/include nfse-ffi/tests/c/smoke.c \
		-L$(TARGET) -lnfse -o $(TARGET)/c-smoke
	LD_LIBRARY_PATH=$(TARGET) DYLD_LIBRARY_PATH=$(TARGET) $(TARGET)/c-smoke

# Rewrites nfse-ffi/include/nfse.h after a change to the C API.
header:
	NFSE_BLESS=1 cargo test -p nfse-ffi --test header

# The library the Ruby server loads: no token, no TLS, so no OpenSSL.
server-lib:
	cargo build -p nfse-ffi --no-default-features --release --target-dir target/server
