# gpuwatch hub: agentless, nvtop-style GPU dashboard (collects over SSH)
# pinned to the exact image (all architectures); Dependabot moves the pin when the tag gets a new build
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

# the base image can lag behind Alpine's security fixes
RUN apk upgrade --no-cache \
 && apk add --no-cache openssh-client su-exec \
 && mkdir -p /app /data

WORKDIR /app
COPY gpuwatch.py dashboard.html /app/
COPY scripts/gpuwatch-account.sh /app/scripts/gpuwatch-account.sh
COPY signed/ /app/signed/
COPY icons/ /app/icons/
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0644 /app/gpuwatch.py /app/dashboard.html /app/scripts/gpuwatch-account.sh /app/signed/* /app/icons/* && chmod 0755 /app/signed /app/icons && chmod 0755 /entrypoint.sh

ENV GPUWATCH_DATA=/data \
    HOME=/data \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

VOLUME /data
EXPOSE 9180

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- "http://127.0.0.1:${GPUWATCH_PORT:-9180}/healthz" >/dev/null || exit 1

ENTRYPOINT ["/entrypoint.sh"]
