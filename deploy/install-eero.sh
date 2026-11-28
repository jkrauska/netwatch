#!/usr/bin/env bash
# Optional: let netwatch read DHCP names and reservations from an eero network.
# Run as root on the netwatch host (see `make deploy-eero`), after
# install.sh. Installs eeroctl into /opt/eeroctl, links it as
# /usr/local/bin/eero, and turns the feature on in /etc/default/netwatch.
#
# The eero session itself is not created here: eeroctl needs an interactive
# one-time-code login. `make deploy-eero` copies an existing session from the
# machine running make; alternatively run, as root on this host,
#   sudo -u netwatch EEROCTL_CONFIG_DIR=/var/lib/netwatch/eeroctl eero auth login --no-keyring
set -euo pipefail

EEROCTL_VERSION=${EEROCTL_VERSION:-3.6.0}
EERO_NETWORK=${EERO_NETWORK:-}

if ! python3 -c 'import venv, ensurepip' 2>/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
fi
if [ ! -x /opt/eeroctl/bin/eero ] || ! /opt/eeroctl/bin/pip show eeroctl 2>/dev/null | grep -qx "Version: $EEROCTL_VERSION"; then
  python3 -m venv /opt/eeroctl
  /opt/eeroctl/bin/pip install -q --disable-pip-version-check "eeroctl==$EEROCTL_VERSION"
fi
ln -sf /opt/eeroctl/bin/eero /usr/local/bin/eero
echo "eeroctl: $(/opt/eeroctl/bin/pip show eeroctl | awk '/^Version/{print $2}')"

# Session lives with the service's state, readable only by netwatch.
install -d -o netwatch -g netwatch -m 700 /var/lib/netwatch/eeroctl
for f in config.json cookies.json; do
  if [ -f "/tmp/netwatch-deploy/eeroctl/$f" ]; then
    install -o netwatch -g netwatch -m 600 "/tmp/netwatch-deploy/eeroctl/$f" /var/lib/netwatch/eeroctl/
  fi
done

args="-eero /usr/local/bin/eero"
[ -n "$EERO_NETWORK" ] && args="$args -eero-network $EERO_NETWORK"
echo "NETWATCH_ARGS=\"$args\"" > /etc/default/netwatch
echo "/etc/default/netwatch: $(cat /etc/default/netwatch)"

if runuser -u netwatch -- env EEROCTL_CONFIG_DIR=/var/lib/netwatch/eeroctl HOME=/var/lib/netwatch \
     /usr/local/bin/eero -o json ${EERO_NETWORK:+-n "$EERO_NETWORK"} network dhcp reservations >/dev/null 2>&1; then
  echo "eero session: OK"
else
  echo "eero session: NOT WORKING — log in as described at the top of this script" >&2
fi
