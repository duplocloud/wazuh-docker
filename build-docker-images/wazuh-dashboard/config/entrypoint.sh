#!/bin/bash
# Wazuh Docker Copyright (C) 2017, Wazuh Inc. (License GPLv2)

INSTALL_DIR=/usr/share/wazuh-dashboard

# DuploCloud: TLS certificates (see wazuh-certs.sh). Shared mode: the host
# folder /data/wazuh-certs/dashboard is mounted here and the manager fills it,
# so wait for it; the indexer then shares the CA and is verified. Otherwise
# create this container's own certificate and do not verify the indexer.
CERTS_DIR=$INSTALL_DIR/certs
if wazuh-certs.sh mounted "$CERTS_DIR"; then
  wazuh-certs.sh wait "$CERTS_DIR" "${WAZUH_CERTS_WAIT_SECONDS:-900}" || exit 1
  echo "certs: using the deployment's certificates (created $(cat "$CERTS_DIR/.complete"))"
  INDEXER_SSL_VERIFICATION="${INDEXER_SSL_VERIFICATION:-full}"
elif [[ "${WAZUH_REQUIRE_SHARED_CERTS:-false}" == "true" ]]; then
  echo "certs: ERROR: WAZUH_REQUIRE_SHARED_CERTS=true but $CERTS_DIR is not mounted (add /data/wazuh-certs/dashboard:$CERTS_DIR)" >&2
  exit 1
else
  if [[ ! -s "$CERTS_DIR/wazuh-dashboard.pem" ]]; then
    tmp=$(mktemp -d)
    wazuh-certs.sh generate "$tmp" && cp "$tmp"/dashboard/* "$CERTS_DIR"/ && chmod 400 "$CERTS_DIR"/wazuh-dashboard-key.pem
    rm -rf "$tmp"
    echo "certs: WARNING: $CERTS_DIR is not mounted, so this container made its own self-signed certificate." >&2
    echo "certs: WARNING: for verified TLS to the indexer mount /data/wazuh-certs/dashboard:$CERTS_DIR (see README)." >&2
  fi
  INDEXER_SSL_VERIFICATION="${INDEXER_SSL_VERIFICATION:-none}"
fi
DASHBOARD_USERNAME="${DASHBOARD_USERNAME:-kibanaserver}"
DASHBOARD_PASSWORD="${DASHBOARD_PASSWORD:-kibanaserver}"

# Create and configure Wazuh dashboard keystore

yes | $INSTALL_DIR/bin/opensearch-dashboards-keystore create --allow-root && \
echo $DASHBOARD_USERNAME | $INSTALL_DIR/bin/opensearch-dashboards-keystore add opensearch.username --stdin --allow-root && \
echo $DASHBOARD_PASSWORD | $INSTALL_DIR/bin/opensearch-dashboards-keystore add opensearch.password --stdin --allow-root

##############################################################################
# Start Wazuh dashboard
##############################################################################

/wazuh_app_config.sh $WAZUH_UI_REVISION

/usr/share/wazuh-dashboard/bin/opensearch-dashboards -c /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml --opensearch.ssl.verificationMode="$INDEXER_SSL_VERIFICATION"