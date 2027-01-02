# Rust integration runner: the repo is mounted read-only at /src; the target
# directory and cargo registry live in named volumes.
FROM rust:1.101-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libdbus-1-dev build-essential python3 \
 && rm -rf /var/lib/apt/lists/*

ENV CARGO_TERM_COLOR=always
WORKDIR /src
CMD ["cargo", "test", "--locked", "-p", "yaet-integration-tests", "--test", "ssh_integration", "--", "--test-threads=1"]
