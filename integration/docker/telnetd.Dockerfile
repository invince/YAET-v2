# Real telnetd for YAET v2 integration tests (busybox telnetd + /bin/login).
FROM alpine:3.20

RUN apk add --no-cache busybox-extras shadow \
 && adduser -D -s /bin/sh tester \
 && printf 'tester\ntester\n' | passwd tester

COPY telnetd-entrypoint.sh /usr/local/bin/telnetd-entrypoint.sh
RUN chmod +x /usr/local/bin/telnetd-entrypoint.sh

EXPOSE 23
ENTRYPOINT ["/usr/local/bin/telnetd-entrypoint.sh"]
