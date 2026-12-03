#!/bin/bash
# DuploCloud: per-deployment TLS certificates for the Wazuh indexer, manager
# (filebeat) and dashboard. Nothing is committed to git or baked into images.
#
# Same file in the wazuh-indexer, wazuh-manager and wazuh-dashboard images.
#
#   wazuh-certs.sh generate <dir>        new CA + all certs into <dir>/{indexer,manager,dashboard}
#   wazuh-certs.sh mounted <dir>         exit 0 if <dir> is a volume mount
#   wazuh-certs.sh wait <dir> <seconds>  wait until <dir>/.complete exists
#
# Layout written by "generate" (one subfolder per service, so each service only
# gets its own key; the admin key never leaves the indexer folder):
#   indexer/   root-ca.pem wazuh.indexer.pem wazuh.indexer.key admin.pem admin-key.pem
#   manager/   root-ca.pem filebeat.pem filebeat.key
#   dashboard/ root-ca.pem wazuh-dashboard.pem wazuh-dashboard-key.pem
# The CA private key is discarded after signing: if certificates must be
# replaced, the whole set is regenerated.
# Subject names match opensearch.yml (nodes_dn / admin_dn), so nothing else changes.
set -euo pipefail

SUBJ_BASE="/C=US/L=California/O=Wazuh/OU=Wazuh"
DAYS="${WAZUH_CERTS_DAYS:-3650}"
SERVICE_UID="${WAZUH_CERTS_SERVICE_UID:-1000}"   # wazuh-indexer / wazuh-dashboard users

log() { echo "wazuh-certs: $*" >&2; }

leaf() {  # leaf <workdir> <name> <cn> <extended key usage> <key file> <cert file>
  local w=$1 name=$2 cn=$3 eku=$4 key=$5 crt=$6
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key" 2>/dev/null
  openssl req -new -key "$key" -subj "${SUBJ_BASE}/CN=${cn}" -out "$w/$name.csr"
  cat > "$w/$name.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=${eku}
subjectAltName=DNS:${cn},DNS:localhost,IP:127.0.0.1
EOF
  openssl x509 -req -in "$w/$name.csr" -CA "$w/root-ca.pem" -CAkey "$w/root-ca.key" \
    -CAcreateserial -days "$DAYS" -sha256 -extfile "$w/$name.ext" -out "$crt" 2>/dev/null
}

install_file() {  # install_file <src> <dst> <mode> <owner>
  local tmp="$2.tmp.$$"
  cp "$1" "$tmp" && chmod "$3" "$tmp"
  [[ "$(id -u)" == "0" ]] && chown "$4" "$tmp"
  mv -f "$tmp" "$2"
}

generate() {
  local out=$1 w
  w=$(mktemp -d)
  trap 'rm -rf "$w"' RETURN
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$w/root-ca.key" 2>/dev/null
  openssl req -x509 -new -key "$w/root-ca.key" -sha256 -days "$DAYS" \
    -subj "${SUBJ_BASE}/CN=Wazuh Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$w/root-ca.pem"
  leaf "$w" indexer   wazuh.indexer   serverAuth,clientAuth "$w/wazuh.indexer.key" "$w/wazuh.indexer.pem"
  leaf "$w" admin     admin           clientAuth            "$w/admin-key.pem"     "$w/admin.pem"
  leaf "$w" manager   wazuh.manager   clientAuth            "$w/filebeat.key"      "$w/filebeat.pem"
  leaf "$w" dashboard wazuh.dashboard serverAuth,clientAuth "$w/wazuh-dashboard-key.pem" "$w/wazuh-dashboard.pem"

  local svc="${SERVICE_UID}:${SERVICE_UID}"
  mkdir -p "$out/indexer" "$out/manager" "$out/dashboard"
  rm -f "$out"/{indexer,manager,dashboard}/.complete
  for f in root-ca.pem wazuh.indexer.pem admin.pem; do install_file "$w/$f" "$out/indexer/$f" 0444 "$svc"; done
  for f in wazuh.indexer.key admin-key.pem;          do install_file "$w/$f" "$out/indexer/$f" 0400 "$svc"; done
  for f in root-ca.pem filebeat.pem;                 do install_file "$w/$f" "$out/manager/$f" 0444 0:0; done
  install_file "$w/filebeat.key" "$out/manager/filebeat.key" 0400 0:0
  for f in root-ca.pem wazuh-dashboard.pem;          do install_file "$w/$f" "$out/dashboard/$f" 0444 "$svc"; done
  install_file "$w/wazuh-dashboard-key.pem" "$out/dashboard/wazuh-dashboard-key.pem" 0400 "$svc"
  # Markers last: services wait for them, so they never read a half-written set.
  for d in indexer manager dashboard; do date -u +%FT%TZ > "$out/$d/.complete"; done
  log "generated a new CA and certificates in $out"
}

mounted() { grep -q " $(readlink -f "$1") " /proc/self/mountinfo; }

wait_for() {  # wait_for <dir> <seconds>
  local dir=$1 limit=$2 waited=0
  until [[ -f "$dir/.complete" ]]; do
    if (( waited >= limit )); then
      log "no certificates in $dir after ${limit}s (the manager generates them into the shared /data/wazuh-certs volume)"
      return 1
    fi
    (( waited % 30 == 0 )) && log "waiting for certificates in $dir ..."
    sleep 5; waited=$((waited + 5))
  done
}

case "${1:-}" in
  generate) generate "$2" ;;
  mounted)  mounted "$2" ;;
  wait)     wait_for "$2" "${3:-900}" ;;
  *) echo "usage: $0 generate <dir> | mounted <dir> | wait <dir> <seconds>" >&2; exit 2 ;;
esac
