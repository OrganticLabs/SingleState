FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    SINGLESTATE_DATA_DIR=/data/ledger \
    SINGLESTATE_STATE_DIR=/data/state \
    SINGLESTATE_SOULS_DIR=/data/souls
RUN useradd --system --no-create-home --uid 10001 singlestate \
 && mkdir -p /data && chown singlestate /data && chmod 700 /data
WORKDIR /app
COPY singlestate/ /app/singlestate/
COPY deploy/container_entrypoint.py /app/deploy/container_entrypoint.py
USER singlestate
EXPOSE 8770
ENTRYPOINT ["python3", "-I", "/app/deploy/container_entrypoint.py"]
