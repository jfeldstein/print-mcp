FROM docker.io/library/ubuntu:24.04 AS server
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates python3-cups python3-venv && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN python3 -m venv --system-site-packages /venv && /venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
COPY --chmod=a+rX server.py signin.py ./
CMD ["python", "server.py"]

# docker build --target test .
FROM server AS test
RUN apt-get update && apt-get install -y --no-install-recommends cups cups-filters && rm -rf /var/lib/apt/lists/*
COPY --chmod=a+rX test.py ./
USER 65532:65532
RUN python -W ignore::DeprecationWarning test.py

FROM server
