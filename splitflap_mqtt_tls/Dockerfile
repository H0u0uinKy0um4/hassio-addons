ARG BUILD_FROM
FROM ${BUILD_FROM}

RUN apk add --no-cache \
    python3 \
    py3-cryptography \
    py3-flask \
    py3-requests \
    py3-waitress

COPY rootfs /

WORKDIR /usr/share/splitflap_mqtt_tls

CMD ["/usr/bin/run.sh"]
