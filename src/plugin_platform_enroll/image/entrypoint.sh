#!/bin/sh
# The enrollment endpoint's start: its host key made once (kept on its volume, so the key the Droplets pinned stays
# the same across restarts and rebuilds), the broker's address and token handed to enroll-gate in a file only its
# group reads (sshd gives its sessions a clean environment), then sshd in the foreground.
set -eu
umask 077
key=/etc/ssh/keys/ssh_host_ed25519_key
if [ ! -s "$key" ]; then
    ssh-keygen -q -t ed25519 -N '' -C enroll-endpoint -f "$key"
fi
chmod 0600 "$key"
chmod 0644 "$key.pub"
echo "host key: $(ssh-keygen -l -f "$key.pub")"

: "${ENROLL_BROKER_URL:?the broker's address is not set}"
: "${ENROLL_BROKER_TOKEN:?the broker's token is not set}"
chown root:enrollgate /run/enroll
chmod 0750 /run/enroll
printf '%s\n%s\n' "$ENROLL_BROKER_URL" "$ENROLL_BROKER_TOKEN" > /run/enroll/broker
chown root:enrollgate /run/enroll/broker
chmod 0640 /run/enroll/broker
unset ENROLL_BROKER_TOKEN

exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
