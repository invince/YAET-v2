#!/bin/sh
set -eu
DATA_DIR="${YAET_IT_FTP_DATA:-/data/ftp}"
PASSIVE_MIN="${YAET_IT_FTP_PASSIVE_MIN:-30000}"
PASSIVE_MAX="${YAET_IT_FTP_PASSIVE_MAX:-30010}"
mkdir -p "$DATA_DIR" /run/proftpd /var/log/proftpd
if ! id tester >/dev/null 2>&1; then
  adduser --disabled-password --gecos "" --home "$DATA_DIR" tester
  printf 'tester\ntester\n' | passwd tester
fi
chown -R tester:tester "$DATA_DIR"
cat > /etc/proftpd/proftpd.conf <<CONF
ServerName "yaet-integration-ftp"
ServerType standalone
DefaultServer on
Port 21
UseIPv6 off
User nobody
Group nogroup
Umask 022
MaxInstances 30
DefaultRoot ~
PassivePorts ${PASSIVE_MIN} ${PASSIVE_MAX}
AllowOverwrite on
RequireValidShell off
AuthOrder mod_auth_unix.c
<Limit SITE_CHMOD>
  DenyAll
</Limit>
CONF
exec /usr/sbin/proftpd --nodaemon -c /etc/proftpd/proftpd.conf
