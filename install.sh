#!/usr/bin/env bash
# Install / update PTPWatchdog on Debian: packages, Python venv, .env, the root
# network helper, UFW, the first admin account and both systemd services.
#   sudo bash install.sh
# Run from the PTPWatchdog checkout, with sudo from your own account. Safe to
# run again (and needed after an update that changes netd/): an existing .env,
# database and VLANs are kept.
#
#   --force-firewall   switch UFW on even though an SSH session is connected to
#                      another interface than the management one (it is cut off)
set -euo pipefail

APP_NAME="ptpwatchdog"
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${APP_DIR}/.env"
STATE_DIR="/var/lib/${APP_NAME}"
HELPER_DIR="/usr/local/lib/${APP_NAME}"
HELPER="${HELPER_DIR}/ptpwatchdog_netd.py"
UNIT_DIR="/etc/systemd/system"

info()  { echo "[INFO]  $*"; }
warn()  { echo "[WARN]  $*" >&2; }
error() { echo "[ERROR] $*" >&2; exit 1; }

FORCE_FW=()
for arg in "$@"; do
  case "$arg" in
    --force-firewall) FORCE_FW=(--force) ;;
    *) error "Unknown option: $arg" ;;
  esac
done

[[ "$EUID" -eq 0 ]] || error "Run with sudo: sudo bash install.sh"
RUN_USER="${SUDO_USER:-}"
[[ -n "$RUN_USER" && "$RUN_USER" != root ]] \
  || error "Run it with sudo from your own account, not as root: the web app must not run as root."
id "$RUN_USER" &>/dev/null || error "User '$RUN_USER' does not exist."
RUN_GROUP="$(id -gn "$RUN_USER")"
as_user() { sudo -u "$RUN_USER" -H "$@"; }
have_tty() { [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; }

[[ -f "${APP_DIR}/run.py" && -f "${APP_DIR}/netd/ptpwatchdog_netd.py" ]] \
  || error "Run install.sh from the PTPWatchdog directory."
as_user test -r "${APP_DIR}/run.py" || error "${RUN_USER} can't read ${APP_DIR}."

# ---- packages ------------------------------------------------------------------
NEED=()
python3 -c "import ensurepip, venv" 2>/dev/null || NEED+=(python3 python3-venv)
command -v ufw >/dev/null || NEED+=(ufw)
command -v ip  >/dev/null || NEED+=(iproute2)
if (( ${#NEED[@]} )); then
  info "Installing packages: ${NEED[*]}"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${NEED[@]}" >/dev/null
fi

# ---- Python virtualenv -----------------------------------------------------------
# Not just "is it there": after a Debian upgrade the old one no longer works.
if ! as_user "${APP_DIR}/venv/bin/python" -c "import pip" 2>/dev/null; then
  info "Creating venv/ (as ${RUN_USER})"
  as_user python3 -m venv --clear "${APP_DIR}/venv"
fi
info "Installing Python packages"
as_user "${APP_DIR}/venv/bin/pip" install --quiet --disable-pip-version-check -r "${APP_DIR}/requirements.txt"

# ---- .env --------------------------------------------------------------------------
port_ok() { [[ "$1" =~ ^[1-9][0-9]{3,4}$ ]] && (( $1 >= 1024 && $1 <= 65535 )); }
env_get() { { grep -E "^[[:space:]]*$1=" "$ENV_FILE" || true; } | tail -n1 | cut -d= -f2- | tr -d "\"' [:space:]"; }

if [[ ! -f "$ENV_FILE" ]]; then
  MGMT="$(ip -4 route show default | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
  PORT=5080
  if have_tty; then
    echo
    info "Interfaces on this machine:"
    ip -br -4 addr show | grep -v '^lo ' | sed 's/^/          /' || true
    read -r -p "  Management interface (untagged, for the web UI and syslog) [${MGMT}]: " ans </dev/tty
    MGMT="${ans:-$MGMT}"
    read -r -p "  Web UI port [${PORT}]: " ans </dev/tty
    PORT="${ans:-$PORT}"
  fi
  [[ -n "$MGMT" ]] || error "No management interface: there is no default route to take it from. Copy .env.example to .env and set MGMT_INTERFACE."
  # Checked before they are written into .env
  [[ "$MGMT" =~ ^[A-Za-z0-9_.-]{1,15}$ && -e "/sys/class/net/${MGMT}" ]] || error "There is no interface '${MGMT}'."
  port_ok "$PORT" || error "The port must be 1024 to 65535, not '${PORT}'."
  sed -e "s/^MGMT_INTERFACE=.*/MGMT_INTERFACE=${MGMT}/" \
      -e "s/^PTPWATCHDOG_PORT=.*/PTPWATCHDOG_PORT=${PORT}/" "${APP_DIR}/.env.example" > "$ENV_FILE"
  info "Wrote ${ENV_FILE}"
fi
chown "$RUN_USER:$RUN_GROUP" "$ENV_FILE"; chmod 600 "$ENV_FILE"

MGMT="$(env_get MGMT_INTERFACE)"; PORT="$(env_get PTPWATCHDOG_PORT)"; PORT="${PORT:-5080}"
[[ -n "$MGMT" && -e "/sys/class/net/${MGMT}" ]] || error "MGMT_INTERFACE '${MGMT}' in .env does not exist."
port_ok "$PORT" || error "PTPWATCHDOG_PORT in ${ENV_FILE} must be 1024 to 65535."
grep -q '^DEVTYPE=vlan' "/sys/class/net/${MGMT}/uevent" \
  && warn "${MGMT} is a tagged VLAN. The management interface is meant to be the untagged port."

install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0700 "$STATE_DIR"

# ---- the root network helper ----------------------------------------------------------
# Copied out of the checkout so that only root can change what runs as root.
info "Installing the network helper"
install -d -o root -g root -m 0755 "$HELPER_DIR"
install -o root -g root -m 0755 "${APP_DIR}/netd/ptpwatchdog_netd.py" "$HELPER"
echo 8021q > "/etc/modules-load.d/${APP_NAME}.conf"
modprobe 8021q || warn "Can't load the 8021q kernel module, so VLANs may not work."

SSH_PORTS=()
if command -v sshd >/dev/null || [[ -x /usr/sbin/sshd ]]; then
  while read -r p; do SSH_PORTS+=(--ssh-port "$p"); done \
    < <(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="port" {print $2}')
fi
# A running helper still has the old settings and would put the old rules back.
WAS_RUNNING=0
if systemctl is-active --quiet "${APP_NAME}-netd"; then
  WAS_RUNNING=1
  systemctl stop "${APP_NAME}-netd"
fi
helper_back() { if (( WAS_RUNNING )); then systemctl start "${APP_NAME}-netd" || true; fi; }
trap helper_back EXIT
python3 "$HELPER" configure --mgmt "$MGMT" --client-user "$RUN_USER" --ui-port "$PORT" "${SSH_PORTS[@]}"

cat > "${UNIT_DIR}/${APP_NAME}-netd.service" <<UNIT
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

cat > "${UNIT_DIR}/${APP_NAME}.service" <<UNIT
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
# Install requirements.txt on every start, so "git pull" + "systemctl restart"
# picks up new packages. The leading "-": without internet it starts with what it has.
ExecStartPre=-${APP_DIR}/venv/bin/pip install --quiet --no-input --disable-pip-version-check -r ${APP_DIR}/requirements.txt
TimeoutStartSec=300
ExecStart=${APP_DIR}/venv/bin/gunicorn -c ${APP_DIR}/gunicorn.conf.py run:app
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
Restart=always
RestartSec=5s
SyslogIdentifier=${APP_NAME}

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload

# ---- firewall ------------------------------------------------------------------------
info "Setting up UFW (SSH and port ${PORT} on ${MGMT} only)"
python3 "$HELPER" firewall-enable "${FORCE_FW[@]}" \
  || error "The firewall was not set up, see above. The install stopped here."
systemctl enable --quiet "${APP_NAME}-netd" "${APP_NAME}"

# ---- first admin -----------------------------------------------------------------------
manage() { ( cd "$APP_DIR" && as_user "${APP_DIR}/venv/bin/python" manage.py "$@" ); }
if ! manage has-users; then
  if have_tty; then
    echo
    info "Make the first admin account for the web UI."
    read -r -p "  Username [admin]: " ADMIN </dev/tty
    until manage create-admin "${ADMIN:-admin}" </dev/tty; do
      read -r -p "  Try again. Username [admin]: " ADMIN </dev/tty
    done
  else
    warn "No terminal to ask on. Make the first admin with:"
    warn "  cd ${APP_DIR} && venv/bin/python manage.py create-admin admin"
  fi
fi

info "Starting the services"
systemctl restart "${APP_NAME}-netd"
systemctl restart "${APP_NAME}"
sleep 3
systemctl --no-pager --lines=5 status "${APP_NAME}-netd" "${APP_NAME}" || true
ADDR="$(ip -4 -br addr show dev "$MGMT" | awk '{print $3}' | cut -d/ -f1)"
echo
info "Done. Open http://${ADDR:-<this machine>}:${PORT} and add your VLANs on the Network page."
info "Logs: sudo journalctl -u ${APP_NAME} -u ${APP_NAME}-netd -f"
