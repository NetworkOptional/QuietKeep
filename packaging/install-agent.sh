#!/bin/sh
# Installs quietkeep-agent on this host. Run as root with the binary beside this script:
#   sudo sh install-agent.sh
# Installs: system user, binary, exact-command sudoers rule, systemd unit. Then prints the
# fingerprint and one-time enrollment token to pair from the QuietKeep app.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
bin="$here/quietkeep-agent"
[ -f "$bin" ] || { echo "error: put the quietkeep-agent binary beside this script" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "error: run as root (sudo sh install-agent.sh)" >&2; exit 1; }

if ! id quietkeep >/dev/null 2>&1; then
    useradd --system --user-group --shell /usr/sbin/nologin --home-dir /var/lib/quietkeep --create-home --comment "QuietKeep agent" quietkeep 2>/dev/null \
        || useradd --system --user-group --shell /sbin/nologin --home-dir /var/lib/quietkeep --create-home --comment "QuietKeep agent" quietkeep
fi

install -m 0755 -o root -g root "$bin" /usr/local/bin/quietkeep-agent

# Docker hosts: the agent needs the docker group to inspect and update containers.
if getent group docker >/dev/null 2>&1; then
    usermod -aG docker quietkeep
fi

mkdir -p /etc/quietkeep-agent
chown quietkeep:quietkeep /etc/quietkeep-agent
chmod 0750 /etc/quietkeep-agent

# The agent itself prints the exact sudoers rule for this distro, so there is one source of truth.
/usr/local/bin/quietkeep-agent --print-sudoers > /etc/sudoers.d/quietkeep-agent.tmp
chmod 0440 /etc/sudoers.d/quietkeep-agent.tmp
if command -v visudo >/dev/null 2>&1; then
    visudo -cf /etc/sudoers.d/quietkeep-agent.tmp >/dev/null || { echo "error: sudoers rule failed validation" >&2; rm -f /etc/sudoers.d/quietkeep-agent.tmp; exit 1; }
fi
mv /etc/sudoers.d/quietkeep-agent.tmp /etc/sudoers.d/quietkeep-agent
chown root:root /etc/sudoers.d/quietkeep-agent

install -m 0644 -o root -g root "$here/quietkeep-agent.service" /etc/systemd/system/quietkeep-agent.service
systemctl daemon-reload
systemctl enable quietkeep-agent.service
# restart picks up a replaced binary on upgrades; start covers fresh installs
if systemctl is-active --quiet quietkeep-agent.service; then
    systemctl restart quietkeep-agent.service
else
    systemctl start quietkeep-agent.service
fi
sleep 1

# When ufw is active the agent port must be allowed or nothing can reach it. The rule is
# scoped to the installing machine's address when we can see it from the ssh connection.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "^Status: active"; then
    # drop rules from earlier installs so upgrades tighten rather than pile up
    ufw delete allow 9844/tcp >/dev/null 2>&1 || true
    client_ip="${QK_AGENT_CLIENT:-$(echo "${SSH_CONNECTION:-}" | awk '{print $1}')}"
    if [ -n "$client_ip" ]; then
        ufw delete allow from "$client_ip" to any port 9844 proto tcp >/dev/null 2>&1 || true
        ufw allow from "$client_ip" to any port 9844 proto tcp comment "quietkeep-agent" >/dev/null 2>&1 || true
    else
        echo "warning: no client address visible, opening 9844 to all sources; scope it with: ufw allow from <scanner-ip> to any port 9844 proto tcp" >&2
        ufw allow 9844/tcp comment "quietkeep-agent" >/dev/null 2>&1 || true
    fi
fi

echo ""
echo "quietkeep-agent installed and running."
echo ""
echo "  fingerprint:      $(cat /etc/quietkeep-agent/fingerprint 2>/dev/null || echo '(not ready yet)')"
echo "  enrollment token: $(cat /etc/quietkeep-agent/enrollment-token 2>/dev/null || echo '(not ready yet, try: sudo cat /etc/quietkeep-agent/enrollment-token)')"
echo ""
echo "In QuietKeep, add this host with connection type Agent, verify the fingerprint"
echo "matches and enter the enrollment token."
