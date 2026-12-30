# Real FTP server for YAET v2 file-explorer integration tests.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends proftpd-core \
 && rm -rf /var/lib/apt/lists/*
COPY ftp-entrypoint.sh /usr/local/bin/ftp-entrypoint.sh
RUN chmod +x /usr/local/bin/ftp-entrypoint.sh
EXPOSE 21 30000-30010
ENTRYPOINT ["/usr/local/bin/ftp-entrypoint.sh"]
