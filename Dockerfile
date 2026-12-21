# The read-only UI: built and unit-tested here, shipped as static files only.
# The UI and the companion build on the build machine's own architecture (their
# output is the same for every image); only the last stage is per platform.
FROM --platform=$BUILDPLATFORM node:26.14.0-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ui/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm test && npm run build

# The companion: tested here, built for both architectures, served by Argus to
# the hosts it enrolls. Static binaries, standard library only.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS companion
WORKDIR /src
COPY companion/ ./
ARG COMMIT=unknown
ARG VERSION=dev
RUN test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=0 go test ./... \
 && for arch in amd64 arm64; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
        -ldflags "-s -w -X main.version=$VERSION+$(echo $COMMIT | cut -c1-12)" -o /out/argus-companion-linux-$arch . ; \
    done

FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

# iputils-ping for ping checks. The container needs CAP_NET_RAW for it (compose adds it).
# upgrade: Debian security fixes land between base image rebuilds, and Trivy gates on them.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# pip leaves after installing: it vendors its own certifi, msgpack and urllib3,
# which Trivy rightly flags, and the running service installs nothing.
RUN pip install --no-cache-dir -r requirements.txt \
 && pip check \
 && pip uninstall -y pip setuptools wheel \
 && rm -rf /root/.cache /usr/local/lib/python3*/ensurepip \
 && python -c "import fastapi, uvicorn, httpx, yaml, prometheus_client, cryptography, argon2, ruamel.yaml"
COPY src/ src/
COPY --from=ui /ui/dist ui/dist/
COPY --from=companion /out/ companion/

RUN groupadd -g 10001 -r argus \
 && useradd -u 10001 -g 10001 -r -d /data -s /usr/sbin/nologin argus \
 && mkdir -p /data && chown 10001:10001 /data && chmod 0700 /data \
 && chmod 0755 /app/src/argus/entrypoint.sh \
 && chmod -R a-w /app

ARG COMMIT=unknown
# 1.2.3 for a release (from its tag), dev for any other build (decision 21).
ARG VERSION=dev
ENV ARGUS_COMMIT=$COMMIT ARGUS_VERSION=$VERSION PYTHONPATH=/app/src PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-m", "argus", "healthcheck"]
ENTRYPOINT ["/app/src/argus/entrypoint.sh"]
CMD ["python", "-m", "argus"]
