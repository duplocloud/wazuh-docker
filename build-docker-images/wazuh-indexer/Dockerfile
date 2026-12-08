# Wazuh Docker Copyright (C) 2017, Wazuh Inc. (License GPLv2)
FROM amazonlinux:2023 AS builder

ARG WAZUH_VERSION
ARG WAZUH_PACKAGES_SOURCE
ARG WAZUH_TAG_REVISION

RUN yum install curl-minimal openssl xz tar findutils shadow-utils -y

COPY config/check_repository.sh /
RUN chmod 775 /check_repository.sh && \
    source /check_repository.sh

RUN yum install wazuh-indexer-${WAZUH_VERSION}-${WAZUH_TAG_REVISION} -y && \
    yum clean all

COPY config/opensearch.yml /

COPY config/config.sh .

COPY config/config.yml /

COPY config/action_groups.yml /

COPY config/internal_users.yml /

COPY config/roles_mapping.yml /

COPY config/roles.yml /

RUN bash config.sh

################################################################################
# Build stage 1 (the actual Wazuh indexer image):
#
# Copy wazuh-indexer from stage 0
# Add entrypoint

################################################################################
FROM amazonlinux:2023

ENV USER="wazuh-indexer" \
    GROUP="wazuh-indexer" \
    NAME="wazuh-indexer" \
    INSTALL_DIR="/usr/share/wazuh-indexer"

# DuploCloud: use the latest Amazon Linux 2023 repository release and upgrade
# all base packages, so every rebuild picks up the newest OS security fixes
# (the amazonlinux:2023 base image lags behind the package repository).
RUN echo latest > /etc/dnf/vars/releasever && dnf upgrade -y && dnf clean all

RUN yum install curl-minimal shadow-utils findutils hostname openssl -y

RUN getent group $GROUP || groupadd -r -g 1000 $GROUP

RUN useradd --system \
            --uid 1000 \
            --no-create-home \
            --home-dir $INSTALL_DIR \
            --gid $GROUP \
            --shell /sbin/nologin \
            --comment "$USER user" \
            $USER

WORKDIR $INSTALL_DIR

COPY config/entrypoint.sh /

COPY config/securityadmin.sh /

RUN chmod 700 /entrypoint.sh && chmod 700 /securityadmin.sh && \
    mkdir -p /usr/share/wazuh-indexer && \
    chown 1000:1000 /usr/share/wazuh-indexer && \
    chown 1000:1000 /*.sh

COPY --from=builder --chown=1000:1000 /usr/share/wazuh-indexer /usr/share/wazuh-indexer
COPY --from=builder --chown=1000:1000 /etc/wazuh-indexer /usr/share/wazuh-indexer/config
COPY --from=builder --chown=1000:1000 /debian/wazuh-indexer/usr/share/wazuh-indexer /usr/share/wazuh-indexer
COPY --from=builder --chown=0:0 /debian/wazuh-indexer/usr/lib/systemd /usr/lib/systemd
COPY --from=builder --chown=0:0 /debian/wazuh-indexer/usr/lib/sysctl.d /usr/lib/sysctl.d
COPY --from=builder --chown=0:0 /debian/wazuh-indexer/usr/lib/tmpfiles.d /usr/lib/tmpfiles.d

RUN mkdir -p /var/lib/wazuh-indexer && chown 1000:1000 /var/lib/wazuh-indexer && \
    mkdir -p /usr/share/wazuh-indexer/logs && chown 1000:1000 /usr/share/wazuh-indexer/logs && \
    mkdir -p /run/wazuh-indexer && chown 1000:1000 /run/wazuh-indexer && \
    mkdir -p /var/log/wazuh-indexer && chown 1000:1000 /var/log/wazuh-indexer && \
    chmod 700 /usr/share/wazuh-indexer && \
    chmod 700 /usr/share/wazuh-indexer/config && \
    chmod 600 /usr/share/wazuh-indexer/config/jvm.options && \
    chmod 600 /usr/share/wazuh-indexer/config/opensearch.yml

# DuploCloud: security plugin config (users, roles incl. wazuh_ui_user/security-*,
# mappings, action groups). Upstream 4.14.10 config.sh tries to copy these into
# config/opensearch-security/ but that dir doesn't exist in the builder, so the cp
# fails silently and the image ships the package defaults (admin:admin demo hashes,
# no wazuh_ui_* roles). 4.11.1-audit-v1 shipped them via the same kind of workaround.
COPY --chown=1000:1000 config/internal_users.yml config/roles.yml config/roles_mapping.yml config/action_groups.yml \
     /usr/share/wazuh-indexer/config/opensearch-security/
# Keep the 4.11.1 path that /securityadmin.sh (-cd .../opensearch-security/) uses
RUN chmod 640 /usr/share/wazuh-indexer/config/opensearch-security/*.yml && \
    ln -s /usr/share/wazuh-indexer/config/opensearch-security /usr/share/wazuh-indexer/opensearch-security && \
    chown -h 1000:1000 /usr/share/wazuh-indexer/opensearch-security

# DuploCloud: no TLS certificates in the image (upstream's build-time demo set,
# including its CA key, is removed too). The entrypoint uses the deployment's
# certificates from the shared /data/wazuh-certs/indexer volume, or creates
# its own when nothing is mounted.
COPY config/wazuh-certs.sh /usr/local/bin/wazuh-certs.sh
RUN chmod 755 /usr/local/bin/wazuh-certs.sh && \
    rm -rf /usr/share/wazuh-indexer/config/certs && \
    mkdir -p /usr/share/wazuh-indexer/config/certs && \
    chown 1000:1000 /usr/share/wazuh-indexer/config/certs && \
    chmod 700 /usr/share/wazuh-indexer/config/certs

USER wazuh-indexer

# DuploCloud: snapshot repository plugins
RUN /entrypoint.sh /usr/share/wazuh-indexer/bin/opensearch-plugin install --batch repository-s3 repository-azure repository-gcs

# DuploCloud: CVE remediation - swap vulnerable bundled jars for fixed same-line
# releases from Maven Central (see config/cve_patch_jars.sh for the exact list)
USER root
COPY config/cve_patch_jars.sh /tmp/cve_patch_jars.sh
RUN bash /tmp/cve_patch_jars.sh /usr/share/wazuh-indexer && rm -f /tmp/cve_patch_jars.sh
USER wazuh-indexer

# Services ports
EXPOSE 9200

ENTRYPOINT ["/entrypoint.sh"]
# Dummy overridable parameter parsed by entrypoint
CMD ["opensearchwrapper"]