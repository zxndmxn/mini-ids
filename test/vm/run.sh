#!/bin/sh
# Live test: boot a kernel in a throwaway VM, run mini-ids there as root, do
# known things and check the lines. The host needs qemu and busybox, not root.
#   test/vm/run.sh path/to/vmlinuz
set -eu
kernel=$(realpath "$1")
cd "$(dirname "$0")/../.."
work=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/mini-ids-vm.XXXXXX")
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$root/etc" "$root/proc" "$root/sys" "$root/dev" "$root/tmp" "$root/home"
mkdir "$work/build"
export CGO_ENABLED=0 GOTMPDIR="$work/build" TMPDIR="$work/build"
go build -trimpath -o "$root/bin/mini-ids" .
go build -trimpath -o "$root/init" ./test/vm/guest
cp "$(command -v busybox)" "$root/bin/busybox"
if [ -x /bin/bash ]; then # a real bash, for /dev/tcp
	for f in /bin/bash $(ldd /bin/bash | grep -o '/[^ ]*'); do
		mkdir -p "$root$(dirname "$f")" && cp -L "$f" "$root$f"
	done
fi
(cd "$root" && find . | busybox cpio -o -H newc 2>/dev/null | gzip -1) >"$work/initrd"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	set -- -accel kvm -cpu host
else
	set -- -accel tcg -cpu max
fi
timeout 90 qemu-system-x86_64 "$@" -smp 4 -m 1024 -nographic -no-reboot -nic none \
	-kernel "$kernel" -initrd "$work/initrd" -append "console=ttyS0 quiet panic=-1 ${GUEST_ARGS:-}" </dev/null >"$work/log" 2>&1 || true
if grep -q 'GUEST PASS' "$work/log"; then
	grep -E 'GUEST START|loaded in|root is gone|Stopped\.|GUEST PASS' "$work/log"
else
	tail -100 "$work/log"
	exit 1
fi
