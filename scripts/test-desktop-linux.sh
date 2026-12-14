#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 hc authors
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

# Only use the extracted release, private settings and virtual displays.
tmp=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
tar -xzf "${1:?Linux desktop tarball required}" --strip-components=1 -C "$tmp"
cd "$tmp"
export HOME=$tmp XDG_RUNTIME_DIR=$tmp XDG_CONFIG_HOME=$tmp/config XDG_STATE_HOME=$tmp/state XDG_DATA_HOME=$tmp/data XDG_CACHE_HOME=$tmp/cache
export DBUS_SESSION_BUS_ADDRESS="unix:path=$tmp/no-session" LIBGL_ALWAYS_SOFTWARE=1
unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET GDK_BACKEND XDG_SESSION_TYPE
./hust-connect --version
./hust-connect-tun --protocol-version
Xvfb -displayfd 1 -screen 0 1280x960x24 -nolisten tcp >display 2>xvfb.log &
pids+=("$!")
for i in {1..100}; do [[ -s display ]] && break; sleep .1; done
[[ -s display ]] || { cat xvfb.log; exit 1; }
# Weston needs a virtual input seat for interactive input. Only the compositor sees Xvfb here.
renderer=--use-pixman
if [[ $(weston --help) == *--renderer=* ]]; then renderer=--renderer=pixman; fi
DISPLAY=":$(cat display)" weston "$renderer" --no-config --backend=x11-backend.so --shell=kiosk-shell.so --socket=wl-test >weston.log 2>&1 &
pids+=("$!")
for i in {1..100}; do
  if [[ -S wl-test ]]; then break; fi
  sleep .1
done
if [[ ! -S wl-test ]]; then cat weston.log xvfb.log; exit 1; fi

check_window() {
  local expected=$1 pid found=false
  shift
  env "$@" WAYLAND_DEBUG=client ./hust-connect-gui >gui.log 2>&1 &
  pid=$!
  pids+=("$pid")
  for i in {1..120}; do
    kill -0 "$pid" 2>/dev/null || break
    if [[ $expected == wayland ]]; then
      if grep -q 'set_title("HUST Connect")' gui.log && grep -q 'ack_configure(' gui.log && grep -q 'wl_surface.*attach(.*wl_buffer' gui.log; then found=true; break; fi
    elif xwininfo -root -tree | grep '"HUST Connect"' >/dev/null; then
      found=true; break
    fi
    sleep .1
  done
  if [[ $found == false ]] || ! kill -0 "$pid" 2>/dev/null; then tail -40 weston.log; head -100 gui.log; exit 1; fi
  kill "$pid"
  wait "$pid" || true
  unset 'pids[-1]'
  echo "PASS $expected DISPLAY=${DISPLAY:-unset} $*"
}
check_window wayland WAYLAND_DISPLAY=wl-test
export DISPLAY=":$(cat display)"
check_window wayland WAYLAND_DISPLAY=wl-test
check_window x11 WAYLAND_DISPLAY=wl-test GDK_BACKEND=x11
# The compositor socket is deliberately not named wayland-0.
check_window x11
