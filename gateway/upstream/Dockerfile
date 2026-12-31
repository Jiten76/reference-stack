# Recording upstream: a test double for the services behind the gateway. It answers HTTPS
# for the five lab hostnames and counts every request that reaches it, so a test can
# prove a blocked call never left the gateway.
ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
COPY entrypoint.sh upstream.py /app/
RUN useradd -r -u 10003 upstream && mkdir -p /certs /srv/tls /bank && chown upstream /certs /srv/tls /bank
USER upstream
EXPOSE 443 8081
ENTRYPOINT ["sh", "/app/entrypoint.sh"]
