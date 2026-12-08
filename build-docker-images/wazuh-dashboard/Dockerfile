# Wazuh Docker Copyright (C) 2017, Wazuh Inc. (License GPLv2)
FROM amazonlinux:2023 AS builder

ARG WAZUH_VERSION
ARG WAZUH_PACKAGES_SOURCE
ARG WAZUH_TAG_REVISION
ARG WAZUH_UI_REVISION
ARG INSTALL_DIR=/usr/share/wazuh-dashboard

# Update and install dependencies
RUN yum install curl-minimal libcap openssl tar gzip findutils -y

COPY config/check_repository.sh /
RUN chmod 775 /check_repository.sh && \
    source /check_repository.sh

RUN yum install wazuh-dashboard-${WAZUH_VERSION}-${WAZUH_TAG_REVISION} -y && \
    yum clean all

# Create and set permissions to data directories
RUN mkdir -p $INSTALL_DIR/data/wazuh && chmod -R 775 $INSTALL_DIR/data/wazuh
RUN mkdir -p $INSTALL_DIR/data/wazuh/config && chmod -R 775 $INSTALL_DIR/data/wazuh/config
RUN mkdir -p $INSTALL_DIR/data/wazuh/logs && chmod -R 775 $INSTALL_DIR/data/wazuh/logs
COPY config/wazuh.yml $INSTALL_DIR/data/wazuh/config/
RUN setcap 'cap_net_bind_service=-ep' /usr/share/wazuh-dashboard/node/bin/node
RUN setcap 'cap_net_bind_service=-ep' /usr/share/wazuh-dashboard/node/fallback/bin/node

# Generate certificates
COPY config/config.sh .
COPY config/config.yml /
RUN bash config.sh

# DuploCloud: CVE remediation - swap specific vulnerable node_modules copies for
# same-major fixed releases from the npm registry (no npm install, no resolver)
COPY config/cve_patch_npm.sh /
RUN chmod 755 /cve_patch_npm.sh && \
    /cve_patch_npm.sh $INSTALL_DIR && \
    rm /cve_patch_npm.sh

# DuploCloud: remove the customImportMapDashboards plugin (custom GeoJSON region
# map import). Its compiled browser bundle embeds maplibre-gl 2.4.0
# (CRITICAL CVE-2026-85061, XSS sanitizer bypass); the only fix is maplibre-gl 6,
# which needs an upstream plugin rebuild. No other plugin depends on it.
# Revert this commit if custom region maps are needed.
RUN rm -rf /usr/share/wazuh-dashboard/plugins/customImportMapDashboards

# DuploCloud: built-in alerts pattern is security-alerts-* (see the script)
COPY config/default_alerts_pattern.sh /
RUN bash /default_alerts_pattern.sh && rm /default_alerts_pattern.sh

# DuploCloud: custom branding icons
COPY assets /tmp/assets
RUN cp -f /tmp/assets/*.svg /usr/share/wazuh-dashboard/src/core/server/core_app/assets/ && \
    cp -f /tmp/assets/default_branding/*.svg /usr/share/wazuh-dashboard/src/core/server/core_app/assets/default_branding/

################################################################################
# Build stage 1 (the current Wazuh dashboard image):
#
# Copy wazuh-dashboard from stage 0
# Add entrypoint
# Add wazuh_app_config
################################################################################
FROM amazonlinux:2023

# Set environment variables
ENV USER="wazuh-dashboard" \
    GROUP="wazuh-dashboard" \
    NAME="wazuh-dashboard" \
    INSTALL_DIR="/usr/share/wazuh-dashboard"

# Set Wazuh app variables
ENV PATTERN="" \
    CHECKS_PATTERN="" \
    CHECKS_TEMPLATE="" \
    CHECKS_API="" \
    CHECKS_SETUP="" \
    APP_TIMEOUT="" \
    API_SELECTOR="" \
    IP_SELECTOR="" \
    IP_IGNORE="" \
    WAZUH_MONITORING_ENABLED="" \
    WAZUH_MONITORING_FREQUENCY="" \
    WAZUH_MONITORING_SHARDS="" \
    WAZUH_MONITORING_REPLICAS=""

# DuploCloud: use the latest Amazon Linux 2023 repository release and upgrade
# all base packages, so every rebuild picks up the newest OS security fixes
# (the amazonlinux:2023 base image lags behind the package repository).
RUN echo latest > /etc/dnf/vars/releasever && dnf upgrade -y && dnf clean all

# Update and install dependencies
RUN yum install shadow-utils openssl -y

# Create wazuh-dashboard user and group
RUN getent group $GROUP || groupadd -r -g 1000 $GROUP
RUN useradd --system \
            --uid 1000 \
            --no-create-home \
            --home-dir $INSTALL_DIR \
            --gid $GROUP \
            --shell /sbin/nologin \
            --comment "$USER user" \
            $USER

# Copy and set permissions to scripts
COPY config/entrypoint.sh /
COPY config/wazuh_app_config.sh /
RUN chmod 700 /entrypoint.sh
RUN chmod 700 /wazuh_app_config.sh
RUN chown 1000:1000 /*.sh

# Copy Install dir from builder to current image
COPY --from=builder --chown=1000:1000 $INSTALL_DIR $INSTALL_DIR

# DuploCloud: opensearch dashboards config (base path /proxy/duplosiem, branding, TLS)
COPY config/opensearch_dashboards.yml /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml

# Create custom directory
RUN mkdir -p /usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom/images
RUN chown -R 1000:1000 /usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom

# DuploCloud: health-check logo referenced from wazuh.yml
RUN cp -f /usr/share/wazuh-dashboard/src/core/server/core_app/assets/customization.logo.healthcheck.svg /usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom/images/

# DuploCloud: no TLS certificates in the image (see config/wazuh-certs.sh).
COPY config/wazuh-certs.sh /usr/local/bin/wazuh-certs.sh
RUN chmod 755 /usr/local/bin/wazuh-certs.sh && \
    rm -rf /usr/share/wazuh-dashboard/certs && \
    mkdir -p /usr/share/wazuh-dashboard/certs && \
    chown 1000:1000 /usr/share/wazuh-dashboard/certs && \
    chmod 700 /usr/share/wazuh-dashboard/certs

# Set workdir and user
WORKDIR $INSTALL_DIR
USER wazuh-dashboard


# Services ports
EXPOSE 443

ENTRYPOINT [ "/entrypoint.sh" ]
