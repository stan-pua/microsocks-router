#!/bin/sh
# /data/on_boot.d/10-microsocks.sh - run by udm-boot (unifi-common) at every boot.
# Runs microsocks as its own systemd service, unprivileged and sandboxed.
#
# Run it again after changing the settings or the binary; it restarts the service.
# "10-microsocks.sh uninstall" stops the service and removes what this script created.
# See README.md in the same directory of the repository.
set -eu

# Defaults. Don't change them here: put your own values in $SETTINGS, which survives
# updates of this script.
SETTINGS=/data/microsocks/settings
LAN_IP=                 # required: the gateway's address on the network that may use the proxy
PORT=1080               # TCP port
UDP_PORTS=40000-40999   # UDP ports that clients on that network send to
PROTECT=-L              # -L: block the gateway itself, -N: also block the LAN and other VLANs
IDLE_TIMEOUT=3600       # seconds
DNS=                    # resolver for proxied DNS, default: LAN_IP
LOG_TO=journal          # journal, or file (= /data/microsocks/logs, rotated daily)
EXTRA=                  # more microsocks options
RUN_AS=proxy            # an existing unprivileged user

SRC=/data/microsocks/microsocks
BIN=/usr/local/bin/microsocks     # root-owned copy: the service can run it, not change it
UNIT=/run/systemd/system/microsocks.service
LOGDIR=/data/microsocks/logs
ROTATE=/etc/logrotate.d/microsocks

die() {
    echo "microsocks: $*" >&2
    exit 1
}

if [ "${1:-}" = uninstall ]; then
    systemctl stop microsocks 2>/dev/null || true
    rm -f "$UNIT" "$BIN" "$ROTATE"
    systemctl daemon-reload
    echo "microsocks: service removed. Delete this script too, or it comes back at the next boot."
    exit 0
fi

# shellcheck source=/dev/null
[ ! -f "$SETTINGS" ] || . "$SETTINGS"

# Check everything before touching a running service.
[ -n "$LAN_IP" ] || die "set LAN_IP in $SETTINGS, for example LAN_IP=192.168.1.1"
case "$PROTECT" in -L | -N) ;; *) die "PROTECT must be -L or -N" ;; esac
case "$LOG_TO" in journal | file) ;; *) die "LOG_TO must be journal or file" ;; esac
[ -f "$SRC" ] || die "$SRC is missing"
id "$RUN_AS" >/dev/null 2>&1 || die "user $RUN_AS does not exist"

mkdir -p "$(dirname "$BIN")" "$(dirname "$UNIT")"
install -o root -g root -m 0755 "$SRC" "$BIN"

if [ "$LOG_TO" = file ]; then
    mkdir -p "$LOGDIR"
    OUTPUT="append:$LOGDIR/microsocks.log"
    # copytruncate: microsocks can't reopen its log file.
    cat > "$ROTATE" <<EOF
# Written at every boot by /data/on_boot.d/10-microsocks.sh. Change it there.
$LOGDIR/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    dateext
    dateformat -%Y%m%d
}
EOF
    chmod 644 "$ROTATE"
else
    OUTPUT=journal
    rm -f "$ROTATE"
fi

cat > "$UNIT" <<EOF
[Unit]
Description=microsocks SOCKS5 proxy
StartLimitIntervalSec=0

[Service]
User=$RUN_AS
Group=$RUN_AS
ExecStart=$BIN $PROTECT -i $LAN_IP -p $PORT -U $UDP_PORTS -t $IDLE_TIMEOUT -D ${DNS:-$LAN_IP} $EXTRA
# Also covers boot, when the VLAN address may not exist yet
Restart=always
RestartSec=5
StandardOutput=$OUTPUT
StandardError=$OUTPUT
LimitNOFILE=4096
MemoryMax=256M
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
# AF_NETLINK: -L and -N use it to look up the gateway's own addresses
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK
SystemCallFilter=@system-service
SystemCallArchitectures=native
EOF

systemctl daemon-reload
systemctl restart microsocks
