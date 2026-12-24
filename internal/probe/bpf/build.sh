#!/bin/sh
# Compile probe.bpf.c into internal/probe/probe.bpf.o in a container.
# Only needed after changing the .c file: the compiled file is in the repo.
set -eu
cd "$(dirname "$0")"
podman build -q -t localhost/mini-ids-clang -f Containerfile . >/dev/null
podman run --rm --network=none -v "$PWD/..:/src" -w /src/bpf localhost/mini-ids-clang sh -c '
  clang -O2 -g -Wall -Werror -target bpfel -mcpu=v3 -ffile-prefix-map=/src/bpf=. -c probe.bpf.c -o ../probe.bpf.o &&
  llvm-strip -g ../probe.bpf.o'
