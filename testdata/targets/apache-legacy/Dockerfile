#Apache 2.4 on Debian 10 (OpenSSL 1.1.1): TLS 1.0/1.1 on, SHA-1 RSA-1024 cert, weak ciphers
FROM debian:buster-slim
RUN printf 'deb http://archive.debian.org/debian buster main\ndeb http://archive.debian.org/debian-security buster/updates main\n' > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends apache2 openssl \
    && rm -rf /var/lib/apt/lists/*
#Debian pins MinProtocol TLSv1.2 / SECLEVEL 2 system wide, open it up for this target only
RUN sed -i 's/^MinProtocol.*/MinProtocol = TLSv1/; s/^CipherString.*/CipherString = DEFAULT@SECLEVEL=0/' /etc/ssl/openssl.cnf
RUN mkdir -p /etc/apache2/tls && cd /etc/apache2/tls && \
    openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 3650 -subj "/CN=legacy.test" -keyout key.pem -out cert.pem
COPY legacy.conf /etc/apache2/sites-available/legacy.conf
RUN a2enmod ssl && a2dissite 000-default && a2ensite legacy && echo "Listen 443" > /etc/apache2/ports.conf
EXPOSE 443
CMD ["apachectl", "-D", "FOREGROUND"]
