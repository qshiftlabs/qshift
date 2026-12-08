#OpenSSH built from the release tarball, so each target runs an exact version
#OPENSSH_VERSION e.g. 8.9p1 (no PQ kex), 9.6p1 (sntrup761x25519 default), 10.0p1 (mlkem768x25519 default)
#HOSTKEY: rsa | ed25519 | ecdsa
#BASE/LIBSSL: OpenSSH before 10 refuses OpenSSL 3.5, those build on Debian 12 (OpenSSL 3.0, LIBSSL=libssl3)
ARG BASE=debian:trixie-slim
FROM ${BASE} AS build
ARG OPENSSH_VERSION=10.0p1
RUN apt-get update && apt-get install -y --no-install-recommends build-essential curl ca-certificates zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" | tar xz -C /tmp \
    && cd /tmp/openssh-${OPENSSH_VERSION} \
    && ./configure --prefix=/opt/openssh --sysconfdir=/opt/openssh/etc --with-privsep-path=/var/empty --without-pam \
    && make -j"$(nproc)" && make install-nokeys

FROM ${BASE}
ARG HOSTKEY=ed25519
ARG LIBSSL=libssl3t64
#KEX: optional KexAlgorithms line, empty = the version's defaults
ARG KEX=
RUN apt-get update && apt-get install -y --no-install-recommends zlib1g ${LIBSSL} \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/empty && useradd -r -d /var/empty -s /usr/sbin/nologin sshd
COPY --from=build /opt/openssh /opt/openssh
RUN /opt/openssh/bin/ssh-keygen -q -t ${HOSTKEY} -N "" -f /opt/openssh/etc/ssh_host_${HOSTKEY}_key \
    && printf 'HostKey /opt/openssh/etc/ssh_host_%s_key\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' "${HOSTKEY}" > /opt/openssh/etc/sshd_config \
    && if [ -n "${KEX}" ]; then echo "KexAlgorithms ${KEX}" >> /opt/openssh/etc/sshd_config; fi \
    && (/opt/openssh/sbin/sshd -V 2>&1 || true)
EXPOSE 22
CMD ["/opt/openssh/sbin/sshd", "-D", "-e"]
