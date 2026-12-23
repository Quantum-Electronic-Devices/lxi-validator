FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

# Connects the published container with this repository
LABEL org.opencontainers.image.source=https://github.com/Quantum-Electronic-Devices/lxi-validator

COPY requirements.txt /app/
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /app/requirements.txt
COPY src /app/src
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1

USER nobody
ENTRYPOINT ["python", "-m", "lxi_validator"]
