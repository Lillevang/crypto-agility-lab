#!/usr/bin/env bash
# Generate the disposable baseline PKI for experiment 01 with openssl:
# one self-signed RSA root and one RSA leaf per service, all SHA-256.
#
# Deliberately static and manual: this is the "before" state. Output goes to
# the directory given as $1 (gitignored). Existing files are kept, so the
# script is safe to re-run; delete the directory to start again.
set -euo pipefail

out="${1:?usage: generate.sh <output-dir>}"
mkdir -p "$out"
chmod 700 "$out"
cd "$out"

ROOT_BITS=4096
LEAF_BITS=2048
ROOT_DAYS=3650
LEAF_DAYS=90

if [[ ! -f ca.crt ]]; then
  openssl req -x509 -newkey "rsa:${ROOT_BITS}" -sha256 -noenc \
    -keyout ca.key -out ca.crt -days "$ROOT_DAYS" \
    -subj "/O=Crypto Agility Lab/CN=Lab Root CA 01 (RSA)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

leaf() {
  local name="$1" sans="$2"
  [[ -f "${name}.crt" ]] && return
  openssl req -new -newkey "rsa:${LEAF_BITS}" -sha256 -noenc \
    -keyout "${name}.key" -out "${name}.csr" \
    -subj "/O=Crypto Agility Lab/CN=${name}"
  openssl x509 -req -in "${name}.csr" -sha256 -days "$LEAF_DAYS" \
    -CA ca.crt -CAkey ca.key -CAcreateserial -out "${name}.crt" \
    -extfile <(printf '%s\n' \
      "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature,keyEncipherment" \
      "extendedKeyUsage=serverAuth" \
      "subjectAltName=${sans}")
  rm "${name}.csr"
}

ns=crypto-lab
leaf frontend "DNS:localhost,IP:127.0.0.1,DNS:frontend,DNS:frontend.${ns},DNS:frontend.${ns}.svc,DNS:frontend.${ns}.svc.cluster.local"
leaf backend "DNS:backend,DNS:backend.${ns},DNS:backend.${ns}.svc,DNS:backend.${ns}.svc.cluster.local"

chmod 600 ./*.key
for c in ca frontend backend; do
  openssl x509 -in "${c}.crt" -noout -subject -enddate | paste -sd' ' -
done
