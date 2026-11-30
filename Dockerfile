# Orbi Control as a container image, for Linux hosts. Run it with compose.yaml (README: "Running in Docker").
FROM python:3.14-slim-trixie

# firefox-esr drives the router's admin pages; iproute2 finds this machine's adapter on the home network; openssl
# makes the phone link's certificate; tzdata lets TZ pick the time zone schedules run on; tini reaps what Firefox leaves.
RUN apt-get update \
 && apt-get install -y --no-install-recommends firefox-esr iproute2 openssl tini tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# requirements.txt pins every package with its hash, so pip installs exactly those files or nothing.
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore -r requirements.txt
COPY VERSION .
COPY orbi orbi
COPY web web
RUN python -m compileall -q orbi \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin orbi \
 && mkdir /data /keys && chown orbi:orbi /data /keys

ENV ORBI_CONTAINER=1 ORBI_DATA_DIR=/data ORBI_SECRET_KEY_FILE=/keys/secret.key \
    HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER orbi
VOLUME ["/data", "/keys"]
EXPOSE 8470
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s --start-interval=5s \
  CMD ["python", "-c", "import urllib.request; from orbi import config; urllib.request.urlopen(f'http://127.0.0.1:{config.load()[\"port\"] + 1}/api/session', timeout=5)"]
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "orbi", "--background"]
