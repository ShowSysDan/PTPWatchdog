#!/usr/bin/env bash
# Install / update PTPWatchdog on Debian: packages, Python venv, .env, the root
# network helper, UFW and both systemd services. Asks for the PostgreSQL database.
#   sudo bash install.sh
# Run from the PTPWatchdog checkout, with sudo from your own account. Needed once,
# and after changing the interface or port in .env. Updates don't need it:
#   git pull && sudo systemctl restart ptpwatchdog
# Safe to run again: an existing .env and the VLANs are kept. Data of version 1.0.0 (SQLite) is moved to PostgreSQL.
#
#   --force-firewall   switch UFW on even though an SSH session is connected to
#                      another interface than the management one (it is cut off)
set -euo pipefail

APP_NAME="ptpwatchdog"
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${APP_DIR}/.env"
STATE_DIR="/var/lib/${APP_NAME}"
HELPER="/usr/local/lib/${APP_NAME}/ptpwatchdog_netd.py"
UNIT_DIR="/etc/systemd/system"

info()  { echo "[INFO]  $*"; }
warn()  { echo "[WARN]  $*" >&2; }
error() { echo "[ERROR] $*" >&2; exit 1; }

FORCE_FW=()
for arg in "$@"; do
  case "$arg" in
    --force-firewall) FORCE_FW=(--force) ;;
    *) error "This option is not known: $arg" ;;
  esac
done

[[ "$EUID" -eq 0 ]] || error "Use sudo: sudo bash install.sh"
RUN_USER="${SUDO_USER:-}"
[[ -n "$RUN_USER" && "$RUN_USER" != root ]] \
  || error "Use sudo from your usual account, not the root account. The web application must not operate as root."
id "$RUN_USER" &>/dev/null || error "There is no user '$RUN_USER'."
RUN_GROUP="$(id -gn "$RUN_USER")"
as_user() { sudo -u "$RUN_USER" -H "$@"; }
have_tty() { [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; }

[[ -f "${APP_DIR}/run.py" && -f "${APP_DIR}/netd/ptpwatchdog_netd.py" ]] \
  || error "Start install.sh from the PTPWatchdog folder."
as_user test -r "${APP_DIR}/run.py" || error "${RUN_USER} cannot read ${APP_DIR}."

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
  [[ -n "$MGMT" ]] || error "There is no default route, thus the management interface is not known. Copy .env.example to .env and set MGMT_INTERFACE."
  # Checked before they are written into .env
  [[ "$MGMT" =~ ^[A-Za-z0-9_.-]{1,15}$ && -e "/sys/class/net/${MGMT}" ]] || error "There is no interface '${MGMT}'."
  port_ok "$PORT" || error "The port must be 1024 to 65535, not '${PORT}'."
  sed -e "s/^MGMT_INTERFACE=.*/MGMT_INTERFACE=${MGMT}/" \
      -e "s/^PTPWATCHDOG_PORT=.*/PTPWATCHDOG_PORT=${PORT}/" "${APP_DIR}/.env.example" > "$ENV_FILE"
  info "Wrote ${ENV_FILE}"
fi
chown "$RUN_USER:$RUN_GROUP" "$ENV_FILE"; chmod 600 "$ENV_FILE"

MGMT="$(env_get MGMT_INTERFACE)"; PORT="$(env_get PTPWATCHDOG_PORT)"; PORT="${PORT:-5080}"
[[ -n "$MGMT" && -e "/sys/class/net/${MGMT}" ]] || error "There is no interface '${MGMT}' (MGMT_INTERFACE in .env)."
port_ok "$PORT" || error "PTPWATCHDOG_PORT in ${ENV_FILE} must be 1024 to 65535."
grep -q '^DEVTYPE=vlan' "/sys/class/net/${MGMT}/uevent" \
  && warn "${MGMT} is a tagged VLAN. The management interface must be the untagged port."

install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0700 "$STATE_DIR"

# ---- Python packages, the root helper's copy, systemd units ----------------------------
bash "${APP_DIR}/update.sh" --install

# ---- database ------------------------------------------------------------------------
manage() { ( cd "$APP_DIR" && as_user "${APP_DIR}/venv/bin/python" manage.py "$@" ); }
# ask VAR "Question" [secret]: reads from the terminal; Enter keeps VAR as it is.
ask() {
  local __ans=""
  if [[ "${3:-}" == secret ]]; then
    IFS= read -r -s -p "  $2: " __ans </dev/tty; echo >/dev/tty
  else
    read -r -p "  $2${!1:+ [${!1}]}: " __ans </dev/tty
  fi
  [[ -z "$__ans" ]] || printf -v "$1" '%s' "$__ans"
}
# Values travel in the environment, never on a command line, and Python writes
# them, so a password needs no escaping. An empty host empties DATABASE_URL.
write_database_url() {
  DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_NAME="$DB_NAME" DB_USER="$DB_USER" DB_PASSWORD="$DB_PASSWORD" \
  DB_AUTH="$DB_AUTH" DB_SCHEMA="$DB_SCHEMA" python3 - "$ENV_FILE" <<'PY'
import os, re, sys
from urllib.parse import quote
e = lambda k: os.environ[k].strip() if k != "DB_PASSWORD" else os.environ[k]
url = ""
if e("DB_HOST"):
    url = "postgresql://%s:%s@%s:%s/%s" % (quote(e("DB_USER"), safe=""), quote(e("DB_PASSWORD"), safe=""),
                                           e("DB_HOST"), e("DB_PORT"), quote(e("DB_NAME"), safe=""))
new = {"DATABASE_URL": url, "AUTH_DB_SCHEMA": e("DB_AUTH"), "DATABASE_SCHEMA": e("DB_SCHEMA")}
if any(re.search(r"[\s'\"\\#$]", v) for v in new.values()):
    sys.exit("[ERROR] The host, the port or the schema is not correct.")
with open(sys.argv[1], encoding="utf-8") as fh:
    lines = fh.read().splitlines()
for key, value in new.items():
    at = [i for i, l in enumerate(lines) if re.match(r"\s*%s=" % key, l)]
    if at:
        lines[at[-1]] = "%s=%s" % (key, value)
    else:
        lines.append("%s=%s" % (key, value))
with open(sys.argv[1], "w", encoding="utf-8") as fh:      # same file: keeps owner and mode
    fh.write("\n".join(lines) + "\n")
PY
}
DB_HOST="" DB_PORT=5432 DB_NAME="" DB_USER=ptpwatchdog DB_PASSWORD=""
DB_AUTH="$(env_get AUTH_DB_SCHEMA)"; DB_AUTH="${DB_AUTH:-shared}"
DB_SCHEMA="$(env_get DATABASE_SCHEMA)"; DB_SCHEMA="${DB_SCHEMA:-${APP_NAME}}"
OLD_DB="$(env_get DATABASE_PATH)"; OLD_DB="${OLD_DB:-${STATE_DIR}/ptpwatchdog.db}"       # version 1.0.0
NO_DB="Set DATABASE_URL in ${ENV_FILE} (refer to .env.example). Then start the installer again."
if [[ -z "$(env_get DATABASE_URL)" ]]; then
  have_tty || error "There is no database in .env. ${NO_DB}"
  echo
  info "Give the PostgreSQL database of 321Theater. Refer to \"Database role\" in the README."
  while true; do
    ask DB_HOST "Database host"; ask DB_PORT "Port"; ask DB_NAME "Database name"; ask DB_USER "User"
    ask DB_PASSWORD "Password (not shown)" secret
    ask DB_AUTH "Schema with the shared accounts"
    ask DB_SCHEMA "Schema for this machine (use a different schema for each PTPWatchdog)"
    write_database_url || continue
    rc=0; manage check || rc=$?
    (( rc == 2 )) || break                       # 2 = can't connect: ask again
    # Not left behind, or the next run would not ask.
    ( DB_HOST=""; write_database_url )
    warn "Try again. To stop, press Ctrl+C."
  done
  (( rc == 0 )) || error "Correct the problem above. Then start the installer again."
else
  rc=0; manage check || rc=$?
  (( rc != 3 )) || error "Correct the problem above. Then start the installer again."
  if (( rc != 0 )) && [[ -f "$OLD_DB" ]]; then
    error "The installer cannot move the data of version 1.0.0 at this time. The installed version continues. When the database answers, start the installer again."
  fi
  (( rc == 0 )) || warn "The installer continues. The monitoring operates without the database, but you cannot sign in or make changes."
fi

# ---- the root network helper ----------------------------------------------------------
echo 8021q > "/etc/modules-load.d/${APP_NAME}.conf"
modprobe 8021q || warn "The installer cannot load the 8021q kernel module. It is possible that VLANs do not operate."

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

# ---- firewall ------------------------------------------------------------------------
info "Setting UFW to on (SSH and port ${PORT} on ${MGMT} only)"
python3 "$HELPER" firewall-enable "${FORCE_FW[@]}" \
  || error "The firewall is not set. Refer to the message above. The installer stops here."
systemctl enable --quiet "${APP_NAME}-netd" "${APP_NAME}"

# ---- data of version 1.0.0 --------------------------------------------------------------
if [[ -f "$OLD_DB" ]]; then
  info "Moving the listeners, settings and events of version 1.0.0 to PostgreSQL"
  systemctl stop "$APP_NAME" 2>/dev/null || true          # it may still be writing to the file
  if manage import "$OLD_DB"; then
    info "The SQLite file also contains the previous password hashes. After you make sure that all data is correct, delete it:"
    info "  sudo rm ${OLD_DB}.imported"
  else
    warn "The data is not moved. It stays in ${OLD_DB}."
    warn "At this time, PTPWatchdog monitors no networks. Start the installer again, or add the listeners in the web UI."
  fi
fi

# The original ptp_watch.py script, if it ran here as a service (its INI file).
OLD_UNIT="${UNIT_DIR}/ptp-watch.service"
if [[ -f "$OLD_UNIT" ]]; then
  OLD_INI="$(sed -nE 's/^ExecStart=.*(--config|-c)[ =]([^ ]+).*/\2/p' "$OLD_UNIT" | tail -n1)"
  if [[ -f "$OLD_INI" ]]; then
    info "Moving the settings in ${OLD_INI} to PostgreSQL (only if the database has no listeners)"
    install -o "$RUN_USER" -g "$RUN_GROUP" -m 0600 "$OLD_INI" "${STATE_DIR}/ptp_watch.ini"
    manage import-if-empty "${STATE_DIR}/ptp_watch.ini" || warn "The settings are not moved. Add the listeners in the web UI."
    rm -f "${STATE_DIR}/ptp_watch.ini"
  fi
  warn "The ptp-watch service is also installed. When PTPWatchdog operates correctly, remove ptp-watch."
  warn "If you do not, the two send to syslog and Uptime Kuma:  sudo systemctl disable --now ptp-watch && sudo rm ${OLD_UNIT}"
fi

info "Starting the services"
systemctl restart "${APP_NAME}-netd"
systemctl restart "${APP_NAME}"
sleep 3
systemctl --no-pager --lines=5 status "${APP_NAME}-netd" "${APP_NAME}" || true
ADDR="$(ip -4 -br addr show dev "$MGMT" | awk '{print $3}' | cut -d/ -f1)"
echo
info "The installation is completed. Open http://${ADDR:-<this machine>}:${PORT} and sign in with your 321Theater"
info "account. Then add your VLANs on the Network page (for this, you must be an admin of PTPWatchdog)."
info "To update PTPWatchdog: cd ${APP_DIR} && git pull && sudo systemctl restart ${APP_NAME}"
info "Logs: sudo journalctl -u ${APP_NAME} -u ${APP_NAME}-netd -f"
