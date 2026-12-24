#!/usr/bin/env bash
# Everything an update needs besides "git pull": Python packages, the root
# helper's copy and the systemd units. The ptpwatchdog service runs this as root
# before every start, so an update is:
#   git pull && sudo systemctl restart ptpwatchdog
# install.sh runs it too (--install: it starts the services itself).
#
# Root runs this file, and the helper it copies, straight from the checkout, so
# the web app must not be able to write there: see ReadOnlyPaths and ProtectHome
# below.
set -euo pipefail

APP_NAME="ptpwatchdog"
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${APP_DIR}/.env"
HELPER_DIR="/usr/local/lib/${APP_NAME}"
HELPER="${HELPER_DIR}/ptpwatchdog_netd.py"
UNIT_DIR="/etc/systemd/system"
INSTALLING=0; [[ "${1:-}" != --install ]] || INSTALLING=1

info() { echo "[INFO]  $*"; }
warn() { echo "[WARN]  $*" >&2; }

[[ "$EUID" -eq 0 ]] || { echo "[ERROR] Only the service starts update.sh, as root." >&2; exit 1; }
RUN_USER="$(stat -c %U "$ENV_FILE")"
RUN_GROUP="$(id -gn "$RUN_USER")"
[[ "$RUN_USER" != root ]] || { echo "[ERROR] ${ENV_FILE} belongs to root." >&2; exit 1; }
as_user() { runuser -u "$RUN_USER" -- env HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)" "$@"; }

# ---- Python packages: only when requirements.txt changed, so a restart needs no internet ---
packages() {
  local venv="${APP_DIR}/venv" want
  want="$(sha256sum < "${APP_DIR}/requirements.txt" | cut -d' ' -f1)"
  # Not just "is it there": after a Debian upgrade the old one no longer works.
  if ! as_user "${venv}/bin/python" -c "import pip" 2>/dev/null; then
    info "Creating venv/ (as ${RUN_USER})"
    as_user python3 -m venv --clear "$venv" || return 1
  fi
  [[ "$(cat "${venv}/.requirements" 2>/dev/null || true)" != "$want" ]] || return 0
  info "Installing Python packages"
  as_user "${venv}/bin/pip" install --quiet --no-input --disable-pip-version-check \
    -r "${APP_DIR}/requirements.txt" || return 1
  as_user sh -c 'echo "$1" > "$2"' sh "$want" "${venv}/.requirements"
}
if ! packages; then
  (( ! INSTALLING )) || exit 1
  warn "The update of the Python packages was not successful. Make sure that this machine has internet. PTPWatchdog starts with the installed packages."
fi

# ---- the root network helper: a copy only root can change ----------------------------------
HELPER_NEW=0
if ! cmp -s "${APP_DIR}/netd/ptpwatchdog_netd.py" "$HELPER"; then
  if python3 -I -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), "netd", "exec")' \
       "${APP_DIR}/netd/ptpwatchdog_netd.py"; then
    info "Installing the network helper"
    install -d -o root -g root -m 0755 "$HELPER_DIR"
    install -o root -g root -m 0755 "${APP_DIR}/netd/ptpwatchdog_netd.py" "${HELPER}.new"
    mv -f "${HELPER}.new" "$HELPER"
    HELPER_NEW=1
  else
    warn "netd/ptpwatchdog_netd.py has an error. The installed network helper continues."
  fi
fi

# ---- systemd units ---------------------------------------------------------------------------
UNITS_NEW=0
unit() {                                         # unit FILE < text
  local text; text="$(cat)"
  [[ "$(cat "${UNIT_DIR}/$1" 2>/dev/null || true)" != "$text" ]] || return 0
  printf '%s\n' "$text" > "${UNIT_DIR}/$1.new"
  mv -f "${UNIT_DIR}/$1.new" "${UNIT_DIR}/$1"
  UNITS_NEW=1
}

unit "${APP_NAME}-netd.service" <<UNIT
[Unit]
Description=PTPWatchdog network helper (VLANs, management address, UFW)
After=network.target ufw.service systemd-udevd.service
Before=${APP_NAME}.service
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I ${HELPER} serve
RuntimeDirectory=${APP_NAME}
# ifup can start a DHCP client from here; it must outlive a restart of the helper.
KillMode=process
Restart=always
RestartSec=5s
ProtectHome=yes
PrivateTmp=yes
SyslogIdentifier=${APP_NAME}-netd

[Install]
WantedBy=multi-user.target
UNIT

unit "${APP_NAME}.service" <<UNIT
[Unit]
Description=PTPWatchdog PTP clock monitor
After=network-online.target ${APP_NAME}-netd.service
Wants=network-online.target ${APP_NAME}-netd.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
StateDirectory=${APP_NAME}
StateDirectoryMode=0700
# Not root. Just two rights: ports 319/320, and tying sockets to an interface.
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW
# "+" = as root, outside the restrictions below: brings packages, the network
# helper and these units up to date after a "git pull". "-" = start anyway.
ExecStartPre=-+/bin/bash ${APP_DIR}/update.sh
TimeoutStartSec=300
ExecStart=${APP_DIR}/venv/bin/gunicorn -c ${APP_DIR}/gunicorn.conf.py run:app
# Root runs update.sh from the checkout, so the web app can't write to it, nor
# to anything else in a home folder, nor reach the user's own login session.
ReadOnlyPaths=${APP_DIR}
ProtectHome=read-only
InaccessiblePaths=-/run/user
SystemCallFilter=~@debug
SystemCallErrorNumber=EPERM
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
Restart=always
RestartSec=5s
SyslogIdentifier=${APP_NAME}

[Install]
WantedBy=multi-user.target
UNIT

if (( UNITS_NEW )); then
  info "Updated the systemd units"
  systemctl daemon-reload
fi
# Without waiting: this runs inside the start of ptpwatchdog itself. VLANs and
# firewall rules stay as they are while the helper restarts.
if (( ! INSTALLING && (HELPER_NEW || UNITS_NEW) )); then
  systemctl restart --no-block "${APP_NAME}-netd"
fi
