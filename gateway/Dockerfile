# The reference-stack gateway: standard library only, no packages installed.
ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
COPY gateway.py tools.json /app/
RUN useradd -r -u 10002 gateway && mkdir -p /data && chown gateway /data
USER gateway
EXPOSE 8090
CMD ["python", "-I", "/app/gateway.py"]
