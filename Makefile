.PHONY: all build ebpf userspace test integration bench clean run ingest fmt clippy demo preflight triggers

all: build

build: userspace

ebpf userspace:
	cargo build --release -p sentinel --bin sentinel --bin grpc-ingest

test:
	cargo test --release -p sentinel --lib --bins
	cargo test --release -p sentinel-common

integration:
	cargo test --release -p sentinel --test integration
	sudo sysctl -w kernel.perf_event_paranoid=1 2>/dev/null || true
	BIN=$$(cargo test --release -p sentinel --test integration --no-run --message-format=json \
		| python3 -c 'import json,sys; [print(m["executable"]) for l in sys.stdin if l.startswith("{") for m in [json.loads(l)] if m.get("executable") and m.get("target",{}).get("name")=="integration"]' | tail -n 1); \
	test -n "$$BIN" && test -f "$$BIN"; \
	sudo "$$BIN" ebpf_probe_loader_attaches --ignored --exact --test-threads=1 --nocapture

bench:
	cargo bench -p sentinel --bench perf

clean:
	cargo clean

fmt:
	cargo +stable fmt --all

clippy:
	cargo clippy --all-targets -- -D warnings

run:
	sudo -E ./target/release/sentinel --config config/sentinel.yaml

ingest:
	./target/release/grpc-ingest

demo:
	./examples/demo-detection.sh

preflight:
	./examples/scripts/preflight.sh

triggers:
	./examples/triggers/all-bundled.sh
