# backend/Dockerfile — free Xray XHTTP backend for the Vercel relay.
#
# Runs on Render / Koyeb / any Docker host (see render.yaml at the repo root).
# The platform terminates TLS at its https edge, so the inbound runs plain
# HTTP XHTTP inside the container; the Vercel relay still reaches it over
# https, so both hops of the chain stay encrypted.
#
# Required env: XRAY_UUID (VLESS client UUID)
# Optional env: XRAY_SECRET_PATH (default /your-secret-path), PORT (default 10000)
#
# The image is amd64 like the free tiers of Render and Koyeb.

FROM alpine:3.21

ARG XRAY_VERSION=v26.11.9

RUN apk add --no-cache ca-certificates wget unzip \
  && wget -q -O /tmp/xray.zip \
       "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip" \
  && unzip -o /tmp/xray.zip xray -d /usr/local/bin/ \
  && chmod +x /usr/local/bin/xray \
  && rm /tmp/xray.zip

COPY backend/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 10000
ENTRYPOINT ["/entrypoint.sh"]
