#nginx from the Debian base given by BASE (bookworm = OpenSSL 3.0, trixie = OpenSSL 3.5)
#KEYALG: rsa | ec-p384 | ML-DSA-87, CONF: one of the files in conf/
ARG BASE=debian:trixie-slim
FROM ${BASE}
ARG KEYALG=rsa
ARG CONF=classic
ARG CN=target.test
RUN apt-get update && apt-get install -y --no-install-recommends nginx openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* && rm -f /etc/nginx/sites-enabled/default
RUN mkdir -p /etc/nginx/tls && cd /etc/nginx/tls && \
    case "${KEYALG}" in \
      ec-p384) NEWKEY="-newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384" ;; \
      ML-DSA-87) NEWKEY="-newkey ML-DSA-87" ;; \
      *) NEWKEY="-newkey rsa:2048 -sha256" ;; \
    esac && \
    openssl req -x509 $NEWKEY -nodes -days 3650 -subj "/CN=${CN}" -keyout key.pem -out cert.pem && \
    openssl version && openssl x509 -in cert.pem -noout -text | grep -E "Signature Algorithm|Public Key Algorithm" | head -2
COPY conf/${CONF}.conf /etc/nginx/conf.d/site.conf
EXPOSE 443
CMD ["nginx", "-g", "daemon off;"]
