FROM archlinux:latest

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    NETMON_DATA_DIR=/data \
    NETMON_HOST=0.0.0.0 \
    NETMON_PORT=8745

COPY docker/arch/pacman-setup.sh /tmp/pacman-setup.sh
RUN chmod +x /tmp/pacman-setup.sh && /tmp/pacman-setup.sh && rm -f /tmp/pacman-setup.sh

# Create dedicated unprivileged service account
RUN groupadd -g 1000 netmon && \
    useradd -m -u 1000 -g netmon -s /usr/bin/nologin netmon && \
    mkdir -p /app /data && \
    chown -R netmon:netmon /app /data

WORKDIR /app
COPY backend /app/backend
COPY agents /app/agents
COPY docker/arch/collector.py /app/collector.py
COPY docker/arch/entrypoint.sh /entrypoint.sh
COPY pyproject.toml /app/pyproject.toml
RUN chmod +x /entrypoint.sh && chown -R netmon:netmon /app

EXPOSE 8745

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8745/api/health', timeout=3).read()"

USER netmon
ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "-m", "backend.main"]
