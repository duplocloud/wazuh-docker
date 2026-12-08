# Wazuh Docker Copyright (C) 2017, Wazuh Inc. (License GPLv2)
FROM amazonlinux:2023

RUN rm /bin/sh && ln -s /bin/bash /bin/sh

ARG WAZUH_VERSION
ARG WAZUH_PACKAGES_SOURCE
ARG WAZUH_TAG_REVISION
ARG FILEBEAT_TEMPLATE_BRANCH
ARG FILEBEAT_CHANNEL=filebeat-oss
ARG FILEBEAT_VERSION=7.10.2
ARG FILEBEAT_REVISION=2
ARG WAZUH_FILEBEAT_MODULE
ARG S6_VERSION="v2.2.0.3"
ARG TARGETARCH

# DuploCloud: use the latest Amazon Linux 2023 repository release and upgrade
# all base packages, so every rebuild picks up the newest OS security fixes
# (the amazonlinux:2023 base image lags behind the package repository).
RUN echo latest > /etc/dnf/vars/releasever && dnf upgrade -y && dnf clean all

# Pin the wazuh user/group to 999 (same as 4.11.1 and earlier images) before
# installing anything else. net-tools pulls in systemd, which would otherwise
# take GID 999 and push wazuh to 998, so an upgraded manager could no longer
# read /var/ossec data on host volumes that is owned by 999.
RUN yum install shadow-utils -y && \
    groupadd -r -g 999 wazuh && \
    useradd -r -u 999 -g wazuh -d /var/ossec -s /sbin/nologin -c "Wazuh" wazuh && \
    yum install curl-minimal xz gnupg tar gzip openssl findutils procps net-tools -y && \
    yum clean all

COPY config/check_repository.sh /
COPY config/filebeat_module.sh /
COPY config/permanent_data.env config/permanent_data.sh /

RUN chmod 775 /check_repository.sh
RUN source /check_repository.sh

RUN yum install wazuh-manager-${WAZUH_VERSION}-${WAZUH_TAG_REVISION} -y && \
    yum clean all && \
    chmod 775 /filebeat_module.sh && \
    source /filebeat_module.sh && \
    rm /filebeat_module.sh && \
    S6_ARCH="amd64" && \
    if [ "${TARGETARCH}" = "arm64" ]; then S6_ARCH="aarch64"; fi && \
    curl --fail --silent -L https://github.com/just-containers/s6-overlay/releases/download/${S6_VERSION}/s6-overlay-${S6_ARCH}.tar.gz \
    -o /tmp/s6-overlay-${S6_ARCH}.tar.gz && \
    tar xzf /tmp/s6-overlay-${S6_ARCH}.tar.gz -C / --exclude="./bin" && \
    tar xzf /tmp/s6-overlay-${S6_ARCH}.tar.gz -C /usr ./bin && \
    rm  /tmp/s6-overlay-${S6_ARCH}.tar.gz && \
    rm -f /var/ossec/etc/sslmanager.key && \
    rm -f /var/ossec/etc/sslmanager.cert

# DuploCloud: CVE remediation for Wazuh's embedded framework Python.
# Upgrade vulnerable packages (pip check clean), then remove pip itself: Wazuh
# never calls pip at runtime, and pip's vendored copies (setuptools 70.3.0 etc.)
# are otherwise flagged by scanners. Same approach as the agent image (r13).
RUN /var/ossec/framework/python/bin/python3 -m pip install --no-cache-dir --root-user-action=ignore --upgrade \
        pip==26.3 PyJWT==2.14.0 anyio==4.14.2 certifi==2026.10.18 pyasn1==0.6.5 urllib3==2.8.0 && \
    /var/ossec/framework/python/bin/python3 -m pip check && \
    /var/ossec/framework/python/bin/python3 -m pip uninstall -y --root-user-action=ignore pip

COPY config/etc/ /etc/
COPY --chown=root:wazuh config/create_user.py /var/ossec/framework/scripts/create_user.py

COPY config/filebeat.yml /etc/filebeat/

RUN chmod go-w /etc/filebeat/filebeat.yml

# DuploCloud: curl with retries instead of ADD <url> (BuildKit ADD times out on raw.githubusercontent.com)
RUN curl --fail --silent --show-error -L --retry 5 --retry-all-errors --retry-delay 5 --max-time 120 \
    https://raw.githubusercontent.com/wazuh/wazuh/$FILEBEAT_TEMPLATE_BRANCH/extensions/elasticsearch/7.x/wazuh-template.json \
    -o /etc/filebeat/wazuh-template.json
RUN chmod go-w /etc/filebeat/wazuh-template.json

# DuploCloud: alerts/archives are indexed as security-* instead of wazuh-*
RUN grep -q '"wazuh-alerts-4.x-\*"' /etc/filebeat/wazuh-template.json && \
    sed -i -e 's/"wazuh-alerts-4.x-\*"/"security-alerts-4.x-*"/' \
           -e 's/"wazuh-archives-4.x-\*"/"security-archives-4.x-*"/' /etc/filebeat/wazuh-template.json && \
    grep -q 'wazuh-alerts-4.x-' /usr/share/filebeat/module/wazuh/alerts/manifest.yml && \
    sed -i 's/wazuh-alerts-4.x-/security-alerts-4.x-/g' /usr/share/filebeat/module/wazuh/alerts/manifest.yml && \
    sed -i 's/wazuh-archives-4.x-/security-archives-4.x-/g' /usr/share/filebeat/module/wazuh/archives/manifest.yml

# DuploCloud: manager config (single-node conf + local indexer + journald).
# Copied before permanent_data.sh so the volume seed also gets the DuploCloud ossec.conf.
COPY config/wazuh_manager.conf /var/ossec/etc/ossec.conf
RUN chown root:wazuh /var/ossec/etc/ossec.conf && chmod 640 /var/ossec/etc/ossec.conf

# DuploCloud: no TLS certificates in the image. cont-init.d/0-certs creates them
# per deployment (shared /data/wazuh-certs volume) or per container (fallback).
COPY config/wazuh-certs.sh /usr/local/bin/wazuh-certs.sh
RUN chmod 755 /usr/local/bin/wazuh-certs.sh && \
    rm -f /etc/ssl/root-ca.pem /etc/ssl/filebeat.pem /etc/ssl/filebeat.key

# Prepare permanent data
# Sync calls are due to https://github.com/docker/docker/issues/9547

#Make mount directories for keep permissions

RUN mkdir -p /var/ossec/var/multigroups && \
    chown root:wazuh /var/ossec/var/multigroups && \
    chmod 770 /var/ossec/var/multigroups && \
    mkdir -p /var/ossec/agentless && \
    chown root:wazuh /var/ossec/agentless && \
    chmod 770 /var/ossec/agentless && \
    mkdir -p /var/ossec/active-response/bin && \
    chown root:wazuh /var/ossec/active-response/bin && \
    chmod 770 /var/ossec/active-response/bin && \
    chmod 755 /permanent_data.sh && \
    sync && /permanent_data.sh && \
    sync && rm /permanent_data.sh

RUN rm /etc/yum.repos.d/wazuh.repo

# Services ports
EXPOSE 55000/tcp 1514/tcp 1515/tcp 514/udp 1516/tcp

ENTRYPOINT [ "/init" ]
