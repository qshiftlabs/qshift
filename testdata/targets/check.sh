#!/bin/bash
#reference check of the running targets with openssl s_client and ssh-audit (what qshift probe must match)
H=${1:-127.0.0.1}

tls() {
    local port=$1; shift
    local out
    out=$(echo | timeout 10 openssl s_client -connect "$H:$port" "$@" 2>&1)
    printf '%-6s %-28s proto=%-8s group=%-16s peer-sig=%s\n' "$port" "$*" \
        "$(grep -m1 -oP 'Protocol\s*:\s*\K\S+|New, \K\S+(?=, Cipher)' <<<"$out")" \
        "$(grep -m1 -oP 'Negotiated TLS1.3 group: \K\S+|(Server|Peer) Temp Key: \K[^,]+' <<<"$out")" \
        "$(grep -m1 -oP 'Peer signature type: \K\S+' <<<"$out")"
}

echo "== TLS (client: $(openssl version))"
for p in 8443 8444 8445 8446 8447 8448; do tls $p; done
echo "-- forced groups"
tls 8445 -groups MLKEM1024
tls 8444 -groups X25519MLKEM768
tls 8448 -groups X25519MLKEM768
echo "-- old protocols"
tls 8446 -tls1 -cipher 'ALL:@SECLEVEL=0'
tls 8443 -tls1

echo "== SSH"
for p in 2201 2202 2203 2204; do
    echo "-- $p: $(timeout 5 bash -c "exec 3<>/dev/tcp/$H/$p; head -c 64 <&3" | head -1)"
    if command -v ssh-audit >/dev/null; then ssh-audit -p "$p" "$H" 2>/dev/null | grep -E '\(kex\)|\(key\)' | head -8; fi
done
