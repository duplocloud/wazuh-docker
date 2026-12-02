#!/bin/bash
# DuploCloud: make security-alerts-* the built-in alerts index pattern.
#
# Our manager writes alerts to security-alerts-4.x-* (filebeat is renamed in the
# manager image), and wazuh.yml sets `pattern: security-alerts-*`. In 4.14 the
# plugins still fall back to the hard-coded wazuh-alerts-* whenever that setting
# is not applied (the r1 wazuh.yml parse error did exactly this: the dashboard
# created a wazuh-alerts-* index pattern, stored it in browser cookies, and the
# health check then failed with "No template found for ... wazuh-alerts-*").
# Changing the constant makes every fallback land on our indices too.
#
# The sample-data prefix (wazuh-alerts-4.x-sample) is left alone on purpose.
set -euo pipefail
P=/usr/share/wazuh-dashboard/plugins
NODE=/usr/share/wazuh-dashboard/node/bin/node

server_files="$P/wazuh/common/constants.js $P/wazuhCore/common/constants.js"
bundle_files="$P/wazuh/target/public/wazuh.plugin.js $P/wazuhCore/target/public/wazuhCore.plugin.js"

for f in $server_files; do
  grep -q "exports.WAZUH_ALERTS_PATTERN = 'wazuh-alerts-\*'" "$f" || { echo "pattern constant not found in $f" >&2; exit 1; }
  sed -i -e "s/exports.WAZUH_ALERTS_PREFIX = 'wazuh-alerts-'/exports.WAZUH_ALERTS_PREFIX = 'security-alerts-'/" \
         -e "s/exports.WAZUH_ALERTS_PATTERN = 'wazuh-alerts-\*'/exports.WAZUH_ALERTS_PATTERN = 'security-alerts-*'/" "$f"
  grep -q "exports.WAZUH_ALERTS_PATTERN = 'security-alerts-\*'" "$f"
  grep -q "exports.WAZUH_ALERTS_PREFIX = 'security-alerts-'" "$f"
done

for f in $bundle_files; do
  grep -q 'const WAZUH_ALERTS_PATTERN="wazuh-alerts-\*"' "$f" || { echo "pattern constant not found in $f" >&2; exit 1; }
  sed -i -e 's/const WAZUH_ALERTS_PREFIX="wazuh-alerts-"/const WAZUH_ALERTS_PREFIX="security-alerts-"/' \
         -e 's/const WAZUH_ALERTS_PATTERN="wazuh-alerts-\*"/const WAZUH_ALERTS_PATTERN="security-alerts-*"/' "$f"
  grep -q 'const WAZUH_ALERTS_PATTERN="security-alerts-\*"' "$f"
  grep -q 'const WAZUH_ALERTS_PREFIX="security-alerts-"' "$f"
  # The server prefers the precompressed copies; rebuild them from the patched file.
  "$NODE" -e '
    const fs = require("fs"), zlib = require("zlib"), f = process.argv[1], src = fs.readFileSync(f);
    fs.writeFileSync(f + ".gz", zlib.gzipSync(src, { level: 9 }));
    fs.writeFileSync(f + ".br", zlib.brotliCompressSync(src, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }));
  ' "$f"
done
echo "default alerts pattern set to security-alerts-*"
