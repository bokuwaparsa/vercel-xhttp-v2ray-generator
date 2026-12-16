#!/bin/sh
# backend/entrypoint.sh — render the Xray config from env vars and start Xray
# (VLESS + XHTTP, plain HTTP behind the platform's TLS edge).
#
# Required env:
#   XRAY_UUID         VLESS client UUID — the same value goes to the Vercel
#                     project's XRAY_UUID and into the client config.
# Optional env:
#   XRAY_SECRET_PATH  XHTTP path, default /your-secret-path (keep it in sync
#                     with XHTTP_SECRET_PATH on the Vercel project)
#   PORT              set by the platform (default 10000)
#   XRAY_BIN          xray binary override, for local testing
#   XRAY_CONFIG_DIR   config output dir, default /etc/xray

set -eu

UUID="${XRAY_UUID:-}"
SECRET_PATH="${XRAY_SECRET_PATH:-/your-secret-path}"
PORT="${PORT:-10000}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
CONFIG_DIR="${XRAY_CONFIG_DIR:-/etc/xray}"

if [ -z "$UUID" ]; then
  echo "ERROR: XRAY_UUID is not set — generate one at https://www.uuidgenerator.net" >&2
  exit 1
fi
if ! printf '%s' "$UUID" | grep -Eq '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'; then
  echo "ERROR: XRAY_UUID is not a valid UUID (expected e.g. 3b8f2c9e-1a2b-4c3d-9e8f-a1b2c3d4e5f6)" >&2
  exit 1
fi

# Keep the path URL-safe: drop slashes, keep letters/digits/._- only.
SAFE_PATH=$(printf '%s' "$SECRET_PATH" | tr -d '/' | tr -cd 'A-Za-z0-9._-' | cut -c1-64)
if [ "${#SAFE_PATH}" -lt 4 ]; then
  echo "ERROR: XRAY_SECRET_PATH is too short after sanitizing (need at least 4 safe characters)" >&2
  exit 1
fi

mkdir -p "$CONFIG_DIR"
cat > "$CONFIG_DIR/config.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "xhttp-in",
      "listen": "0.0.0.0",
      "port": $PORT,
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "$UUID", "flow": "" }],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "path": "/$SAFE_PATH",
          "mode": "auto"
        }
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ]
}
EOF

echo "xray: VLESS+XHTTP on 0.0.0.0:$PORT path /$SAFE_PATH (TLS terminates at the platform edge)"
exec "$XRAY_BIN" run -c "$CONFIG_DIR/config.json"
