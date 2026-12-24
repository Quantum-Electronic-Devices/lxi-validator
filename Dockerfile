# To be replaced by plain Alpine when that has Python 3.15, which choosing the ciphers of TLS 1.3 needs
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

# Connects the published container with this repository
LABEL org.opencontainers.image.source=https://github.com/Quantum-Electronic-Devices/lxi-validator

# The image of Python can be older than the security updates of Alpine
RUN apk upgrade --no-cache

COPY requirements.txt /app/
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /app/requirements.txt \
    # Not needed any more, and it brings an old setuptools with a known vulnerability
    && pip uninstall --yes --root-user-action ignore pip
COPY src /app/src
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1

USER nobody
ENTRYPOINT ["python", "-m", "lxi_validator"]
