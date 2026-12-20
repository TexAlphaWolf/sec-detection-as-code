FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLCONFIGDIR=/tmp/matplotlib

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY rules ./rules
RUN pip install . \
    && useradd --system --no-create-home --uid 10001 dac \
    && install -d -o dac /data

# Rules and data are read-only inputs (mounted, or the pack in /app/rules); results go to /data. Nothing needs the
# network or a privilege: run with --network none, --read-only, --cap-drop ALL and --tmpfs /tmp.
USER dac
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["dac"]
CMD ["--help"]
