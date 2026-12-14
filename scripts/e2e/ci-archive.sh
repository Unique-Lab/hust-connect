#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

# Ubuntu hosted runners only. Never relax the host-wide userns policy.
set -euo pipefail
cd "$(dirname "$0")/../.."
probe() {
  # Chrome needs another user namespace inside the non-root sandbox.
  "$1/unshare" -Urn bash -ec '
    ip link set lo up
    exec "$1/bwrap" --unshare-all --share-net --uid 1000 --gid 1000 \
      --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
      --proc /proc -- /usr/bin/unshare -Ur /usr/bin/true
  ' -- "$1"
}

bwrap --version
if ! probe /usr/bin; then
  policy=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
  if [[ ! -r $policy || $(cat "$policy") != 1 ]]; then
    echo "Cannot create a private network with unshare; AppArmor userns restriction not detected" >&2
    exit 1
  fi
  echo "AppArmor restricts user namespaces; probing dedicated namespace tools"
  # Some runners deny execution under /run. Keep the tools in a root-owned
  # directory outside the /usr tree mounted into the test sandbox.
  dir=$(sudo mktemp -d /opt/hust-e2e.XXXXXXXX)
  export HUST_CONNECT_E2E_TOOLS=$dir
  profile() {
    printf 'abi <abi/4.0>,\n%s/{unshare,bwrap} flags=(unconfined) {\n  userns,\n}\n' "$dir"
  }
  cleanup() {
    profile | sudo apparmor_parser -R || true
    sudo unlink "$dir/unshare"
    sudo unlink "$dir/bwrap"
    sudo rmdir "$dir"
  }
  sudo install -m 755 /usr/bin/unshare /usr/bin/bwrap "$dir/"
  trap cleanup EXIT
  profile | sudo apparmor_parser -a
  sudo chmod 755 "$dir"
  probe "$dir" || {
    status=$?
    findmnt -T "$dir" -no TARGET,VFS-OPTIONS >&2 || true
    exit "$status"
  }
fi
bash scripts/e2e/run-archive.sh "$@"
