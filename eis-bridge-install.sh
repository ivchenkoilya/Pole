#!/usr/bin/env bash
set -euo pipefail

IP="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
if [ -z "$IP" ]; then
  echo "Could not detect IPv4" >&2
  exit 1
fi
HOST="${IP}.sslip.io"

apt update -y
DEBIAN_FRONTEND=noninteractive apt install -y caddy python3 openssl curl

id -u eisbridge >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin eisbridge
install -d -m 0755 /opt/eis-bridge
install -d -m 0750 -o root -g eisbridge /etc/eis-bridge

if [ ! -s /etc/eis-bridge/token ]; then
  openssl rand -hex 32 > /etc/eis-bridge/token
fi
chown root:eisbridge /etc/eis-bridge/token
chmod 0640 /etc/eis-bridge/token

cat > /opt/eis-bridge/bridge.py <<'PY'
#!/usr/bin/env python3
import hmac
import json
import ssl
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urljoin, urlparse

MAX_BYTES = 6 * 1024 * 1024
ALLOWED_HOSTS = {"zakupki.gov.ru", "rus-ssl.zakupki.gov.ru"}
TOKEN = open("/etc/eis-bridge/token", "r", encoding="utf-8").read().strip()

class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlparse(urljoin(req.full_url, newurl))
        if target.scheme != "https" or target.hostname not in ALLOWED_HOSTS:
            raise urllib.error.HTTPError(newurl, 502, "redirect_blocked", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(SafeRedirect(), urllib.request.HTTPSHandler(context=ctx))

class Handler(BaseHTTPRequestHandler):
    server_version = "TenderAI-EIS-Bridge/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.send_header("x-content-type-options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            return self.send_json(200, {"ok": True, "service": "eis-bridge"})
        if parsed.path != "/api/fetch":
            return self.send_json(404, {"error": "not_found"})

        supplied = self.headers.get("x-eis-proxy-token", "")
        if not TOKEN or not hmac.compare_digest(supplied, TOKEN):
            return self.send_json(401, {"error": "unauthorized"})

        raw = parse_qs(parsed.query).get("url", [""])[0]
        try:
            target = urlparse(raw)
        except Exception:
            target = None
        if not target or target.scheme != "https" or target.hostname not in ALLOWED_HOSTS:
            return self.send_json(400, {"error": "invalid_target"})

        req = urllib.request.Request(raw, headers={
            "Accept": "text/html,application/xhtml+xml,application/rss+xml,application/xml,text/xml,text/plain,*/*;q=0.7",
            "Accept-Language": "ru-RU,ru;q=0.9",
            "User-Agent": "Mozilla/5.0 (compatible; TenderAI-EIS-Bridge/1.0)",
        }, method="GET")

        try:
            with opener.open(req, timeout=25) as resp:
                body = resp.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    return self.send_json(502, {"error": "response_too_large"})
                self.send_response(200)
                self.send_header("content-type", resp.headers.get("content-type", "text/plain; charset=utf-8"))
                self.send_header("content-length", str(len(body)))
                self.send_header("cache-control", "no-store")
                self.send_header("x-content-type-options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
        except urllib.error.HTTPError as exc:
            self.send_json(502, {"error": f"EIS_HTTP_{exc.code}"})
        except Exception as exc:
            self.send_json(502, {"error": str(exc)[:300]})

    def log_message(self, fmt, *args):
        print("%s - - [%s] %s" % (self.address_string(), self.log_date_time_string(), fmt % args), flush=True)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8787), Handler).serve_forever()
PY
chmod 0755 /opt/eis-bridge/bridge.py

cat > /etc/systemd/system/eis-bridge.service <<'UNIT'
[Unit]
Description=Tender AI EIS Bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=eisbridge
Group=eisbridge
ExecStart=/usr/bin/python3 /opt/eis-bridge/bridge.py
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadOnlyPaths=/etc/eis-bridge /opt/eis-bridge

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/caddy/Caddyfile <<CADDY
${HOST} {
    encode gzip
    reverse_proxy 127.0.0.1:8787
}
CADDY

systemctl daemon-reload
systemctl enable --now eis-bridge
systemctl enable --now caddy
systemctl restart eis-bridge
systemctl restart caddy

sleep 8
TOKEN="$(cat /etc/eis-bridge/token)"

echo
echo "================ TENDER AI EIS BRIDGE ================"
echo "URL: https://${HOST}/api/fetch"
echo "TOKEN: ${TOKEN}"
echo "Health check:"
curl -fsS --max-time 20 "https://${HOST}/health" || true
echo
echo
echo "EIS proxy test:"
curl -fsS --max-time 30 -H "x-eis-proxy-token: ${TOKEN}" --get --data-urlencode "url=https://zakupki.gov.ru/epz/main/public/home.html" "https://${HOST}/api/fetch" -o /tmp/eis-test.html && echo "OK: received $(wc -c </tmp/eis-test.html) bytes from EIS through HTTPS bridge" || true
echo "========================================================"
