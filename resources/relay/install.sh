#!/usr/bin/env bash
# Run from the verified installed package on the Gateway host.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$root"
[[ -f artisan && -f resources/relay/go.sum && -d storage/app/private ]] || exit 1
service=mcp-gateway-config-relays.service
binary=$root/storage/app/private/gateway-relay
unit=/etc/systemd/system/$service

build() {
    [[ $EUID != 0 ]] || { echo 'Build as the Gateway service user.' >&2; exit 1; }
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    export HOME=$work GOPATH=$work/modules GOCACHE=$work/cache GOTOOLCHAIN=local
    export GOFLAGS=-mod=readonly GOMAXPROCS=2 CGO_ENABLED=0 GOWORK=off
    cd resources/relay
    case "$(uname -m)" in
        x86_64) arch=amd64; checksum=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
        aarch64|arm64) arch=arm64; checksum=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
        *) arch= ;;
    esac
    if [[ -n "$arch" ]]; then
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "https://go.dev/dl/go1.27.5.linux-$arch.tar.gz" -o "$work/go.tgz"
        echo "$checksum  $work/go.tgz" | sha256sum -c -
        tar -xzf "$work/go.tgz" -C "$work"
        export PATH="$work/go/bin:$PATH"
    fi
    go build -modcacherw -trimpath -buildvcs=false -ldflags='-s -w' -o "$work/gateway-relay" .
    go mod verify
    staged=$(mktemp "$root/storage/app/private/relay.XXXXXXXX")
    install -m 0700 "$work/gateway-relay" "$staged"
    mv -fT "$staged" "$binary"
}
if [[ ${1:-} == --build ]]; then build; exit 0; fi

user=${1:-$(stat -c %U storage/framework/views)}
php=${2:-$(command -v php)}
[[ $root =~ ^/[a-zA-Z0-9_./-]+$ && $php =~ ^/[a-zA-Z0-9_./-]+$ && -x $php ]] || {
    echo 'Use absolute installation and PHP CLI paths without shell or systemd metacharacters.' >&2; exit 1;
}
[[ $user =~ ^[a-zA-Z_][a-zA-Z_0-9.-]*$ ]] && uid=$(id -u "$user") && [[ $uid -ne 0 ]] || {
    echo 'Supply the non-root PHP worker username as the first argument.' >&2; exit 1;
}
marker="# Managed by MCP Gateway config Relays $root"
render() {
    cat <<EOF
$marker
[Unit]
Description=MCP Gateway configuration Relays
After=network-online.target
Wants=network-online.target

[Service]
User=$user
WorkingDirectory=$root
ExecStart=$binary $php
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ReadWritePaths=$root/storage $root/bootstrap/cache
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF
}
if [[ ${3:-} == --print-unit ]]; then render; exit 0; fi
[[ $EUID == 0 && -d /run/systemd/system ]] || { echo 'Run the installer with sudo on a systemd host.' >&2; exit 1; }
existing=$(systemctl show "$service" -p FragmentPath --value)
if [[ -L $unit || ( -n $existing && $existing != "$unit" ) ]] ||
   [[ -e $unit && $(head -n1 "$unit") != "$marker" ]]; then
    echo 'Another installation owns the service. No changes made.' >&2; exit 1
fi
runuser -u "$user" -- "$php" artisan --version
runuser -u "$user" -- bash resources/relay/install.sh --build
tmp=$(mktemp /etc/systemd/system/.gateway-relay.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
render >"$tmp"
chmod 0644 "$tmp"
mv -fT "$tmp" "$unit"
systemctl daemon-reload
systemctl enable "$service"
systemctl restart "$service"
for delay in 1 1 2 3 5; do
    sleep "$delay"
    if systemctl is-active --quiet "$service" && runuser -u "$user" -- "$php" artisan gateway:relay-sync; then exit 0; fi
done
echo "Check systemctl status $service and the selected PHP worker account." >&2
exit 1
