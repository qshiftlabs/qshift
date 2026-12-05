#HAProxy from Debian 13 (linked to OpenSSL 3.5), hybrid group set explicitly in the config
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends haproxy openssl \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/haproxy/tls && cd /etc/haproxy/tls && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -days 3650 -subj "/CN=haproxy.test" -keyout key.pem -out cert.pem && \
    cat cert.pem key.pem > site.pem && haproxy -vv | grep -i -E "^HAProxy version|OpenSSL"
COPY haproxy.cfg /etc/haproxy/haproxy.cfg
EXPOSE 443
CMD ["haproxy", "-f", "/etc/haproxy/haproxy.cfg", "-db"]
