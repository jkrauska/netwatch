#!/usr/bin/env bash
# One-time setup on a Debian host or LXC. Run as root (see `make deploy-install`).
# Creates the service user, allows it to open ICMP ping sockets, and installs
# the unit. It does not install the binary or start anything; `make deploy`
# does that.
set -euo pipefail

id netwatch >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/netwatch --shell /usr/sbin/nologin netwatch

# The ping sweep uses unprivileged ICMP datagram sockets, which the kernel only
# grants to groups inside net.ipv4.ping_group_range. Most distros open that to
# everyone, but the setting is per network namespace and starts out closed, and
# in an unprivileged container systemd's default (0..2147483647) cannot be
# applied because that GID is not mapped. Open it for the netwatch group only.
gid=$(id -g netwatch)
echo "net.ipv4.ping_group_range = $gid $gid" > /etc/sysctl.d/60-netwatch-ping.conf
sysctl -q -p /etc/sysctl.d/60-netwatch-ping.conf
echo "ping_group_range: $(sysctl -n net.ipv4.ping_group_range)"

command -v ip >/dev/null || { echo "iproute2 is required (ip neigh)" >&2; exit 1; }

install -m 644 /tmp/netwatch-deploy/netwatch.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable netwatch.service
