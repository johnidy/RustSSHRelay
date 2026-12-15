#!/usr/bin/env bash
# Generate a private root CA and a server TLS certificate bound to a VPS public
# IP address (SAN = IP:<VPS_IP>), strictly compliant with RFC 5280 / rustls-webpki.
#
# Usage:
#   ./deploy/gen-ip-cert.sh <VPS_IP> [OUTPUT_DIR] [DAYS]
#
# Example:
#   ./deploy/gen-ip-cert.sh 203.0.113.10 /etc/sshrelay-wss 3650
#
# Outputs:
#   <OUTPUT_DIR>/ca.pem      - Root CA public cert (copy to every machine A; /etc/sshrelay-wss/ca.pem)
#   <OUTPUT_DIR>/server.pem  - Server cert signed by CA (keep on VPS; --tls-cert)
#   <OUTPUT_DIR>/server.key  - Server private key (keep on VPS, chmod 600; LoadCredential tls_key)
#   (The temporary CA private key is deleted automatically so it cannot be leaked.)

set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
    echo "Usage: $0 <VPS_IP> [OUTPUT_DIR] [DAYS]" >&2
    exit 1
fi

VPS_IP="$1"
OUT_DIR="${2:-./certs}"
DAYS="${3:-3650}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: openssl is required" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Generate private Root CA (ECDSA P-256, BasicConstraints CA:TRUE)
cat >"$TMP_DIR/ca.ext" <<'EOF'
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$TMP_DIR/ca.key"
openssl req -new -x509 -sha256 -days "$DAYS" \
    -key "$TMP_DIR/ca.key" \
    -subj "/CN=RustSSHRelay Root CA" \
    -extensions v3_ca -config <(cat /etc/ssl/openssl.cnf "$TMP_DIR/ca.ext" 2>/dev/null || printf '[req]\ndistinguished_name=dn\n[dn]\n\n%s\n' "$(cat "$TMP_DIR/ca.ext")") \
    -out "$OUT_DIR/ca.pem"

# 2. Generate server key + CSR + leaf cert with SAN = IP:<VPS_IP>
cat >"$TMP_DIR/server.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = IP:${VPS_IP}
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT_DIR/server.key"
chmod 600 "$OUT_DIR/server.key"

openssl req -new -sha256 \
    -key "$OUT_DIR/server.key" \
    -subj "/CN=${VPS_IP}" \
    -out "$TMP_DIR/server.csr"

openssl x509 -req -sha256 -days "$DAYS" \
    -in "$TMP_DIR/server.csr" \
    -CA "$OUT_DIR/ca.pem" \
    -CAkey "$TMP_DIR/ca.key" \
    -CAcreateserial -CAserial "$TMP_DIR/ca.srl" \
    -extfile "$TMP_DIR/server.ext" \
    -out "$OUT_DIR/server.pem"

chmod 644 "$OUT_DIR/ca.pem" "$OUT_DIR/server.pem"

echo "Generated certificates for IP ${VPS_IP} in ${OUT_DIR}:"
echo "  VPS:       ${OUT_DIR}/server.pem + ${OUT_DIR}/server.key (chmod 600)"
echo "  Machine A: ${OUT_DIR}/ca.pem (copy to /etc/sshrelay-wss/ca.pem)"
echo ""
echo "Verify SAN extension:"
openssl x509 -in "$OUT_DIR/server.pem" -noout -subject -dates -ext subjectAltName
