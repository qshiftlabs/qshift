# Probe targets

Live TLS and SSH servers with known crypto setups, for testing `qshift probe`. Each runs as a container; build and start all of them with:

```
docker compose up -d --build
./check.sh            # reference results from openssl s_client and ssh-audit
```

| Port | Target | Stack | Expected |
|---|---|---|---|
| 8443 | tls-classic | nginx, Debian 12, OpenSSL 3.0, RSA-2048 cert | classic groups only (X25519), Critical |
| 8444 | tls-hybrid | nginx, Debian 13, OpenSSL 3.5 defaults, ECDSA P-384 cert | X25519MLKEM768 negotiated, Info (hybrid), cert Critical |
| 8445 | tls-cnsa2 | nginx, Debian 13, TLS 1.3 only, group MLKEM1024, ML-DSA-87 cert | CNSA 2.0 key establishment and cert, OK |
| 8446 | tls-legacy | Apache 2.4, Debian 10, OpenSSL 1.1.1, TLS 1.0/1.1 on, SHA-1 RSA-1024 cert | High findings, grade F |
| 8447 | tls-haproxy | HAProxy, Debian 13, explicit `X25519MLKEM768:X25519:P-256` | hybrid, Info |
| 8448 | tls-pq-off | nginx, Debian 13, OpenSSL 3.5 but `ssl_ecdh_curve X25519:prime256v1` | PQ switched off by config, Critical (the config rule should catch it too) |
| 2201 | ssh-8 | OpenSSH 8.9p1 (Debian 12 base), RSA host key | offers sntrup761x25519 (since 8.5) but prefers curve25519; a PQ client still gets hybrid |
| 2202 | ssh-9 | OpenSSH 9.6p1 (Debian 12 base), ECDSA host key | sntrup761x25519 hybrid kex first, Info |
| 2203 | ssh-10 | OpenSSH 10.0 (Debian 13 base), Ed25519 host key | mlkem768x25519 hybrid kex first, Info; host key Critical |
| 2204 | ssh-nopq | OpenSSH 8.9p1 with `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256` | no PQ kex at all, Critical |

Verified 2026-12-03 with `check.sh` (client OpenSSL 3.5.5, ssh-audit 3.3.0): every row behaves as listed. Notes:

- 8445 (MLKEM1024 only) refuses a default OpenSSL 3.5 client: MLKEM1024 is not in the client's default group list. Real CNSA 2.0 only servers will look "down" to ordinary clients, so the probe must offer MLKEM1024 itself and report "CNSA 2.0 only" rather than "unreachable".
- 8448 refuses a client offering only X25519MLKEM768: config overrides OpenSSL 3.5 defaults.
- OpenSSH before 10 does not build against OpenSSL 3.5 (configure refuses the version), so 8.9 and 9.6 use a Debian 12 base.

Certificates are self-signed and made at image build time. These servers are for tests only and must never be exposed outside the dev VM.
