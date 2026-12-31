# Minimal WebDAV server for the plugin runtime integration test.
# python3 + wsgidav is lighter than Apache/nginx mod_dav and exposes PROPFIND,
# GET, PUT, DELETE, MOVE with Basic auth.
FROM python:3.12-slim

RUN pip install --no-cache-dir wsgidav cheroot

RUN mkdir -p /data && \
    useradd -m -u 1000 tester && \
    echo "tester:tester" | chpasswd && \
    chown -R tester:tester /data

COPY webdav-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
