#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

release=$(realpath "${1:?usage: tun-vm.sh /path/to/unpacked-linux-amd64}")
[[ -x $release/hust-connect && -x $release/hust-connect-tun ]]
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# mktemp protects the build directory. Its guest subdirectories must
# still be traversable by the unprivileged test account.
umask 022
root=$tmp/root
kernel=${KERNEL_RELEASE:-$(uname -r)}
[[ -r /boot/vmlinuz-$kernel ]] || { echo "Unreadable /boot/vmlinuz-$kernel" >&2; exit 1; }
mkdir -p "$root"/{bin,dev,etc,proc,run,sys,tmp,usr/libexec}
install -m 755 scripts/e2e/tun-init "$root/init"
install -m 755 /usr/bin/busybox "$root/bin/busybox"
ln -s busybox "$root/bin/sh"
ln -s usr/lib "$root/lib"
install -m 755 "$release/hust-connect" "$root/cli"
install -m 755 "$release/hust-connect-tun" "$root/usr/libexec/"
CGO_ENABLED=0 go test -c -tags=e2e,tunvm -o "$root/driver" ./tests/e2e
for module in tun veth; do
  path="/lib/modules/$kernel/kernel/drivers/net/$module.ko"
  if [[ -r $path ]]; then
    cp "$path" "$root/$module.ko"
  elif [[ -r $path.xz ]]; then
    xz -dc "$path.xz" > "$root/$module.ko"
  elif [[ -r $path.zst ]]; then
    zstd -dc "$path.zst" > "$root/$module.ko"
  else
    echo "Missing module ${path}[.xz|.zst]" >&2
    exit 1
  fi
done

# Only import the binaries required by the guest and their shared objects.
copy_tool() {
  local src=${2:-$1}
  install -D -m 755 "$src" "$root$1"
  LC_ALL=C ldd "$src" | awk '/not found/ {exit 1} {for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' >> "$tmp/libs"
}
for tool in /usr/bin/{setpriv,dbus-daemon,dbus-send,pkexec}; do
  copy_tool "$tool"
done
copy_tool /usr/sbin/ip "$(command -v ip)"
polkit=/usr/lib/polkit-1/polkitd
[[ -x $polkit ]] || polkit=/usr/libexec/polkitd
copy_tool /usr/lib/polkit-1/polkitd "$polkit"
copy_tool /usr/lib/x86_64-linux-gnu/security/pam_permit.so
copy_tool /usr/bin/resolvectl "${RESOLVED_ROOT:-}/usr/bin/resolvectl"
copy_tool /usr/lib/systemd/systemd-resolved "${RESOLVED_ROOT:-}/usr/lib/systemd/systemd-resolved"
sort -u "$tmp/libs" | while read -r lib; do
  install -D -m 755 "$lib" "$root$lib"
done
(cd "$root" && find . -print0 | cpio --quiet -0 -o -H newc --owner=0:0) > "$tmp/initrd"

case ${TUN_VM_ACCEL:-auto} in
  auto) accel=tcg; [[ ! -r /dev/kvm || ! -w /dev/kvm ]] || accel=kvm ;;
  kvm|tcg) accel=$TUN_VM_ACCEL ;;
  *) echo 'TUN_VM_ACCEL must be auto, kvm or tcg' >&2; exit 2 ;;
esac
echo "Linux TUN VM ($kernel, $accel)"
timeout --kill-after=10 240 qemu-system-x86_64 \
  -accel "$accel" -m 1024 -smp 2 -nodefaults -no-reboot -nic none \
  -display none -serial stdio -monitor none -kernel "/boot/vmlinuz-$kernel" \
  -initrd "$tmp/initrd" -append 'console=ttyS0 quiet panic=1 hust_tun_test=1' </dev/null |
  tr -d '\r' | tee "$tmp/console"
grep -q "^--- PASS: TestTUNPeer " "$tmp/console"
grep -q "^--- PASS: TestCLITUN " "$tmp/console"
grep -qx 'TUN-VM PASS' "$tmp/console"
