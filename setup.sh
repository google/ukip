#!/bin/bash
# Copyright 2019 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Replace those variables to fit your needs.
NEW_KEYSTROKE_WINDOW=5
NEW_ABNORMAL_TYPING=50000
# Set either MONITOR or HARDENING.
RUN_MODE=MONITOR

# For systemd it's important to know which Linux flavor.
DEBIAN=true

# Path to virtual environment (.ukip/ in the user's home).
VENV_PATH=$HOME'/.ukip/'

# --- dev/test toggles (safe defaults for containers) ---
DRY_RUN="${DRY_RUN:-0}"        # if 1, only print actions
NO_SYSTEMD="${NO_SYSTEMD:-1}"  # if 1, skip systemctl (default in containers)
OSTREE_FORCE="${OSTREE_FORCE:-0}"  # if 1, pretend we're on Silverblue

# echo + run helper
run() {
  printf '+ '
  printf '%q ' "$@"
  printf '\n'
  [ "$DRY_RUN" = "1" ] || "$@"
}


# --- detect ostree/immutable (Silverblue) ---
OSTREE=0
if [ "$OSTREE_FORCE" = "1" ]; then
  OSTREE=1
elif [ -f /run/ostree-booted ]; then
  OSTREE=1
else
  # try writing to /usr; immutable hosts will fail
  if ! touch /usr/.ukip-perm-test 2>/dev/null; then
    OSTREE=1
  else
    rm -f /usr/.ukip-perm-test || true
  fi
fi

# --- compute install paths ---
# default (mutable distros)
PREFIX="/usr"
SERVICE_DIR="/usr/lib/systemd/system"
[ "${DEBIAN:-false}" = "true" ] && SERVICE_DIR="/lib/systemd/system"

# immutable: install to /usr/local, unit to /etc/systemd/system, state under /var/usrlocal
if [ "$OSTREE" = "1" ]; then
  PREFIX="/usr/local"
  SERVICE_DIR="/etc/systemd/system"
fi

BIN_DIR="$PREFIX/bin"      # use bin instead of sbin for user-invokable CLI
ETC_DIR="/etc/ukip"
STATE_ROOT="/var/lib/ukip"
[ "$OSTREE" = "1" ] && STATE_ROOT="/var/usrlocal/ukip"

# if we’re doing a system install, prefer venv under STATE_ROOT
# (keep your original default for old per-user installs if desired)
VENV_PATH="${VENV_PATH:-$HOME/.ukip/}"
VENV_PATH="$STATE_ROOT/.venv/"

echo "Install summary:"
echo "  OSTREE=$OSTREE  DRY_RUN=$DRY_RUN  NO_SYSTEMD=$NO_SYSTEMD  DEBIAN=${DEBIAN}"
echo "  PREFIX=$PREFIX"
echo "  BIN_DIR=$BIN_DIR"
echo "  SERVICE_DIR=$SERVICE_DIR"
echo "  ETC_DIR=$ETC_DIR"
echo "  STATE_ROOT=$STATE_ROOT"
echo "  VENV_PATH=$VENV_PATH"

# add near your other toggles at the top
INSTALL_PY_DEPS="${INSTALL_PY_DEPS:-1}"   # set 0 to skip pip requirements during dev

# --- sudo helper: no sudo if running as root ---
if [ "$(id -u)" = "0" ]; then
  SUDO=""     # already root in container/host
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  SUDO=""     # fallback (commands will fail if not root)
fi

run_sudo() {
  if [ -n "$SUDO" ]; then
    run "$SUDO" "$@"
  else
    run "$@"
  fi
}

function install_virtual_env() {
  # Replace the shebang line to point to the venv python
  sed -i 's@#!/usr/bin/env python3@#\!'"$VENV_PATH"'bin/python3@g' src/ukip.py

  run /usr/bin/env python3 -m venv "$VENV_PATH"

  # Only run pip when not in DRY_RUN and INSTALL_PY_DEPS=1
  if [ "$DRY_RUN" = "0" ] && [ "$INSTALL_PY_DEPS" = "1" ]; then
    # shellcheck disable=SC1090
    source "${VENV_PATH}bin/activate"
    run /usr/bin/env pip3 install --upgrade pip wheel
    run /usr/bin/env pip3 install -r requirements.txt
  else
    echo "(skipping pip installs: DRY_RUN=$DRY_RUN, INSTALL_PY_DEPS=$INSTALL_PY_DEPS)"
  fi

  success "Successfully prepared and installed the virtual environment."
}


function info() {
  echo -e "[\e[94m*\e[0m]" "$@"
}

function error() {
  echo -e "[\e[91m!\e[0m]" "$@"
}

function success() {
  echo -e "[\e[92m+\e[0m]" "$@"
}

function fatal() {
  error "$@"
  exit 1
}

# function install_virtual_env() {
#   # Replace the shebang line.
#   sed -i 's@#!/usr/bin/env python3@#!'$VENV_PATH'bin/python3@g' src/ukip.py

#   # Install the needed virtual environemt.
#   run /usr/bin/env python3 -m venv $VENV_PATH

#   # Activate the venv.
#   source $VENV_PATH'bin/activate'

#   # Install wheel before requirements.
#   run /usr/bin/env pip3 -q install wheel

#   # Install the required packages.
#   run /usr/bin/env pip3 -q install -r requirements.txt

#   success "Successfully prepared and installed the virtual environment."
# }

function replace_variables() {
  sed -i 's/ABNORMAL_TYPING = [^0-9]*\([0-9]\+\)/ABNORMAL_TYPING = '$NEW_ABNORMAL_TYPING'/g' src/ukip.py
  sed -i 's/KEYSTROKE_WINDOW = [^0-9]*\([0-9]\+\)/KEYSTROKE_WINDOW = '$NEW_KEYSTROKE_WINDOW'/g' src/ukip.py
  sed -i 's/_UKIP_RUN_MODE = UKIP_AVAILABLE_MODES\.\(MONITOR\|HARDENING\)/_UKIP_RUN_MODE = UKIP_AVAILABLE_MODES\.'$RUN_MODE'/g' src/ukip.py


  success "Successfully replaced abnormal typing and keystroke window variables in UKIP."
  success "Successfully set the run mode for UKIP."
}

function prepare_metadata() {
  ALLOWLIST_FILE="$ETC_DIR/allowlist"
  KEYCODES_FILE="$ETC_DIR/keycodes"

  run_sudo install -d -m 0755 "$ETC_DIR"

  run_sudo install -m 0644 data/allowlist "$ALLOWLIST_FILE"
  run_sudo chown root:root "$ALLOWLIST_FILE"

  run_sudo install -m 0644 data/keycodes  "$KEYCODES_FILE"
  run_sudo chown root:root "$KEYCODES_FILE"

  success "Installed the allowlist and the keycodes file in $ETC_DIR."
}


function install_ukip() {
  UKIP_BINARY="$BIN_DIR/ukip"

  run_sudo install -d -m 0755 "$BIN_DIR"
  run_sudo install -m 0755 src/ukip.py "$UKIP_BINARY"
  run_sudo chown root:root "$UKIP_BINARY"

  success "Installed UKIP in $BIN_DIR/."
}

function install_systemd_service() {
  SYSTEMD_PATH="$SERVICE_DIR/ukip.service"

  run_sudo install -d -m 0755 "$SERVICE_DIR"
  run_sudo install -m 0644 data/ukip.service "$SYSTEMD_PATH"
  run_sudo chown root:root "$SYSTEMD_PATH"

  # Ensure the ExecStart points at our installed binary path
  run_sudo sed -i -e "s|^ExecStart=.*|ExecStart=$BIN_DIR/ukip|g" "$SYSTEMD_PATH"

  if [ "$NO_SYSTEMD" != "1" ]; then
    run_sudo systemctl start ukip.service
    sleep 1
    run_sudo systemctl enable ukip.service
    success "Installed and started systemd service."
  else
    info "NO_SYSTEMD=1 set; skipped systemctl operations (container-safe)."
  fi
}


info "Preparing and installing the virtual environment..."
install_virtual_env

info "Replacing keystroke window, abnormal typing speed and run mode..."
replace_variables

info "Preparing UKIP metadata..."
prepare_metadata

info "Installing UKIP..."
install_ukip

info "Installing and starting systemd service..."
install_systemd_service

success "UKIP is now installed and enabled on startup!"
