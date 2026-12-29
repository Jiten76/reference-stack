# Yukti from the public v0.8.0 release, pinned by commit (the signed tag v0.8.0 points here).
ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
ARG YUKTI_COMMIT=8c7e0ef55482d5487b43ecd55e8b98f7a8e571e0
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "yukti @ git+https://github.com/Jiten76/yukti.git@${YUKTI_COMMIT}"
COPY serve.py /app/serve.py
RUN useradd -r -u 10001 yukti && mkdir -p /data && chown yukti /data
USER yukti
EXPOSE 8000
CMD ["python", "/app/serve.py"]
