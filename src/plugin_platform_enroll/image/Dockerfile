# syntax=docker/dockerfile:1
# The enrollment endpoint of plugin-platform-enroll: an sshd that a Droplet reaches once, with a one-time password, to
# register its own SSH public key, and later with that key alone, to send its WireGuard public key. Nothing here keeps
# a decision: every check is the plugin's, asked through the broker (enroll-gate). Built and run only through the
# container plugin the user picks, each step approved on that plugin's page; port 22 is published (as 2222 on the host)
# only when the user allows it.
#
# BASE is set by the plugin to the Alpine image pinned by its digest (ENROLL_BASE_DIGEST, read through the login): a
# tag alone is never built.
ARG BASE=docker.io/library/alpine:3.22
FROM ${BASE}

# enroll: no password (sshd's "none" method, allowed for it alone), its one command the enrollment's;
# channel: no password (locked with *), its keys only from the broker, its one command the channel's;
# enrollkeys: the AuthorizedKeysCommandUser, no login at all. None has a shell of its own to reach: every session is
# a ForceCommand, with no TTY and no forwarding of any kind (sshd_config).
RUN apk add --no-cache openssh-server python3 \
 && addgroup -S enrollgate \
 && adduser -D -s /bin/sh -G enrollgate enroll \
 && adduser -D -s /bin/sh -G enrollgate channel \
 && adduser -S -D -H -s /sbin/nologin -G enrollgate enrollkeys \
 && sed -i -e 's/^enroll:[^:]*:/enroll::/' -e 's/^channel:[^:]*:/channel:*:/' /etc/shadow \
 && rm -f /etc/ssh/ssh_host_* /etc/motd \
 && mkdir -p /etc/ssh/keys /run/enroll

COPY sshd_config /etc/ssh/sshd_config
COPY enroll_gate.py /usr/local/bin/enroll-gate
COPY entrypoint.sh /usr/local/sbin/enroll-entrypoint
RUN chown root:root /etc/ssh/sshd_config /usr/local/bin/enroll-gate /usr/local/sbin/enroll-entrypoint \
 && chmod 0644 /etc/ssh/sshd_config \
 && chmod 0755 /usr/local/bin/enroll-gate /usr/local/sbin/enroll-entrypoint

# the host key, made on the first start and kept across every later one: the key the Droplets pin
VOLUME /etc/ssh/keys
EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/enroll-entrypoint"]
