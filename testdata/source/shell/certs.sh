#!/bin/sh
# openssl genrsa -out commented.pem 2048
openssl genrsa -out ca.key 4096
openssl req -x509 -newkey rsa:1024 -nodes -keyout old.key -out old.crt -days 365
openssl ecparam -name prime256v1 -genkey -noout -out ec.key
openssl genpkey -algorithm ed25519 -out ed.key
openssl dhparam -out dh.pem 2048
openssl genpkey -algorithm ML-DSA-65 -out low.key
openssl genpkey -algorithm ML-DSA-87 -out pq.key
ssh-keygen -t rsa -b 2048 -f id_rsa -N ""
ssh-keygen -t dsa -f id_dsa -N ""
gpg --batch --quick-generate-key "Build <build@example.com>" rsa3072 sign 1y
openssl x509 -in ca.crt -noout -text
