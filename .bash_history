# 2) Reload + start and show quick diagnostics
sudo systemctl daemon-reload
sudo systemctl enable --now netmon-flow-exporter
sleep 1
echo "---- service status ----"
systemctl --no-pager --full status netmon-flow-exporter | sed -n '1,18p'
echo "---- listening sockets ----"
ss -ltnp | grep ':9111' || true
echo "---- first lines from /metrics ----"
curl -s http://127.0.0.1:9111/metrics | sed -n '1,30p' || true
# 3) If not listening yet, print logs to see why
ss -ltnp | grep -q ':9111' || journalctl -u netmon-flow-exporter -n 200 --no-pager
# Write a clean exporter (no f-strings in label building)
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

PIN = "/sys/fs/bpf/netmon/flow_lru"

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try:
        return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception:
        return "0.0.0.0"

def ifname(idx):
    try:
        nm = socket.if_indextoname(int(idx))
        return nm if nm else "if%d" % int(idx)
    except Exception:
        return "if%d" % int(idx)

def esc_label(x:str) -> str:
    # Prometheus text format: backslash and double-quote must be escaped
    if x is None: x = ""
    x = str(x)
    x = x.replace("\\", "\\\\").replace("\"", "\\\"")
    return x

def dump_map():
    bpftool = which_bpftool()
    if not bpftool:
        return []
    out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", PIN],
                                  stderr=subprocess.STDOUT)
    return json.loads(out.decode("utf-8") or "[]")

def build_metrics():
    lines = []
    # Headers
    lines += [
        "# HELP netmon_flow_rx_pkts Packets per flow (flow_lru)",
        "# TYPE netmon_flow_rx_pkts counter",
        "# HELP netmon_flow_bad_ip_csum IP checksum errors per flow",
        "# TYPE netmon_flow_bad_ip_csum counter",
        "# HELP netmon_flow_bad_len_total Length anomalies per flow",
        "# TYPE netmon_flow_bad_len_total counter",
        "# HELP netmon_flow_ttl_bad_total TTL anomalies per flow",
        "# TYPE netmon_flow_ttl_bad_total counter",
        "# HELP netmon_flow_frags_total Fragmented packets per flow",
        "# TYPE netmon_flow_frags_total counter",
        "# HELP netmon_flow_tcp_retrans TCP retrans per flow",
        "# TYPE netmon_flow_tcp_retrans counter",
        "# HELP netmon_flow_drops_total Drops per flow",
        "# TYPE netmon_flow_drops_total counter",
        "# HELP netmon_flow_last_drop_reason Last drop reason (skb_drop_reason) per flow",
        "# TYPE netmon_flow_last_drop_reason gauge",
        "# HELP netmon_dscp_total_current_flows Packets per interface and DSCP (from current flows)",
        "# TYPE netmon_dscp_total_current_flows counter",
    ]

    items = dump_map()
    dscp_rollup = {}  # key: (ifname, ifindex, dscp) -> total rx_pkts

    for it in items:
        k = it.get("key", {})
        v = it.get("value", {})
        s_ip = be32_to_ip(k.get("saddr", 0))
        d_ip = be32_to_ip(k.get("daddr", 0))
        sport = int(k.get("sport", 0))
        dport = int(k.get("dport", 0))
        proto = int(k.get("proto", 0))
        dscp  = int(k.get("dscp", 0))
        ifidx = int(k.get("ifindex", 0))
        ifn   = ifname(ifidx)

        # Values (default to 0 if missing)
        rx      = int(v.get("rx_pkts", 0))
        badcsum = int(v.get("bad_ip_csum", 0))
        badlen  = int(v.get("bad_len", 0))
        ttlbad  = int(v.get("ttl_bad", 0))
        frags   = int(v.get("frags", 0))
        rtx     = int(v.get("tcp_retrans", 0))
        drops   = int(v.get("drops", 0))
        ldr     = int(v.get("last_drop_reason", 0))

        # Rollup DSCP by interface
        dscp_rollup[(ifn, ifidx, dscp)] = dscp_rollup.get((ifn, ifidx, dscp), 0) + rx

        # Labels (escaped)
        lbl = 'src="{src}",sport="{sport}",dst="{dst}",dport="{dport}",proto="{proto}",if="{ifn}",ifindex="{ifidx}",dscp="{dscp}"'.format(
            src=esc_label(s_ip), sport=esc_label(sport), dst=esc_label(d_ip),
            dport=esc_label(dport), proto=esc_label(proto),
            ifn=esc_label(ifn), ifidx=esc_label(ifidx), dscp=esc_label(dscp)
        )

        lines.append("netmon_flow_rx_pkts{%s} %d" % (lbl, rx))
        lines.append("netmon_flow_bad_ip_csum{%s} %d" % (lbl, badcsum))
        lines.append("netmon_flow_bad_len_total{%s} %d" % (lbl, badlen))
        lines.append("netmon_flow_ttl_bad_total{%s} %d" % (lbl, ttlbad))
        lines.append("netmon_flow_frags_total{%s} %d" % (lbl, frags))
        lines.append("netmon_flow_tcp_retrans{%s} %d" % (lbl, rtx))
        lines.append("netmon_flow_drops_total{%s} %d" % (lbl, drops))
        lines.append("netmon_flow_last_drop_reason{%s} %d" % (lbl, ldr))

    # DSCP rollup
    for (ifn, ifidx, dscp), total in dscp_rollup.items():
        lbl = 'if="{ifn}",ifindex="{ifidx}",dscp="{dscp}"'.format(
            ifn=esc_label(ifn), ifidx=esc_label(ifidx), dscp=esc_label(dscp)
        )
        lines.append("netmon_dscp_total_current_flows{%s} %d" % (lbl, total))

    return "\n".join(lines) + "\n"

class H(BaseHTTPRequestHandler):
    def log_message(self, *_):  # silence default logging
        pass
    def do_GET(self):
        if self.path != "/metrics":
            self.send_response(404); self.end_headers(); return
        try:
            body = build_metrics()
        except Exception as e:
            body = "# ERROR collecting: %s\n" % e
        body = body.encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def main():
    port = int(os.environ.get("PORT", "9111"))
    srv = HTTPServer(("0.0.0.0", port), H)
    srv.serve_forever()

if __name__ == "__main__":
    main()
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
# Restart the service
sudo systemctl daemon-reload
sudo systemctl restart netmon-flow-exporter
sleep 1
systemctl --no-pager --full status netmon-flow-exporter | sed -n '1,18p'
ss -ltnp | grep ':9111' || true
curl -s http://127.0.0.1:9111/metrics | sed -n '1,30p' || true
ping -c 3 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_' | head
ls
cd netmon
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import urlopen

PIN = "/sys/fs/bpf/netmon/flow_lru"

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try:
        return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception:
        return "0.0.0.0"

def ifname(idx):
    try:
        nm = socket.if_indextoname(int(idx))
        return nm if nm else "if%d" % int(idx)
    except Exception:
        return "if%d" % int(idx)

def esc_label(x):
    if x is None:
        x = ""
    x = str(x)
    x = x.replace("\\", "\\\\").replace("\"", "\\\"")
    return x

# ---------- bpftool path ----------
def dump_map_items():
    bpftool = which_bpftool()
    if not bpftool:
        return []
    out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", PIN],
                                  stderr=subprocess.STDOUT)
    data = json.loads(out.decode("utf-8") or "[]")
    # Ensure it is a list
    if isinstance(data, dict):
        # some versions could wrap in an object; normalize to list if possible
        data = data.get("elements", []) or data.get("entries", []) or []
    if not isinstance(data, list):
        return []
    return data

def parse_item_to_flow(it):
    """
    Try to normalize one bpftool element into:
      key: dict with saddr,daddr,sport,dport,proto,dscp,ifindex
      val: dict with rx_pkts,bad_ip_csum,bad_len,ttl_bad,frags,tcp_retrans,drops,last_drop_reason
    Support either:
      {"key":{...},"value":{...}}  or legacy shapes.
    """
    if not isinstance(it, dict):
        raise ValueError("element is not dict")
    k = it.get("key")
    v = it.get("value")
    if isinstance(k, dict) and isinstance(v, dict):
        return k, v
    # Unsupported shape (e.g., raw byte arrays) -> signal caller to fallback
    raise ValueError("unsupported key/value shape")

# ---------- /flows fallback ----------
def scrape_flows_text():
    """
    GET http://127.0.0.1:9108/flows and parse the tabular lines:
    src:port -> dst:port proto if dscp rx_pkts bad_csum bad_len ttl_bad frags tcp_rtx
    """
    try:
        with urlopen("http://127.0.0.1:9108/flows", timeout=1.5) as r:
            txt = r.read().decode("utf-8", "replace")
    except Exception:
        return []
    lines = []
    for line in txt.splitlines():
        if not line or line.startswith("src:port"):
            continue
        parts = line.split()
        if len(parts) < 12:
            continue
        src = parts[0]           # a.b.c.d:port
        dst = parts[2]           # a.b.c.d:port
        proto = parts[3]
        iface = parts[4]
        dscp = parts[5]
        rx = parts[6]
        badcsum = parts[7]
        badlen = parts[8]
        ttlbad = parts[9]
        frags = parts[10]
        rtx = parts[11]
        # derive ifindex unknown here -> set 0 (Prom label still useful)
        ifidx = "0"

        try:
            s_ip, s_port = src.split(":")
        except Exception:
            s_ip, s_port = src, "0"
        try:
            d_ip, d_port = dst.split(":")
        except Exception:
            d_ip, d_port = dst, "0"

        lbl = 'src="{src}",sport="{sport}",dst="{dst}",dport="{dport}",proto="{proto}",if="{ifn}",ifindex="{ifidx}",dscp="{dscp}"'.format(
            src=esc_label(s_ip), sport=esc_label(s_port), dst=esc_label(d_ip),
            dport=esc_label(d_port), proto=esc_label(proto),
            ifn=esc_label(iface), ifidx=esc_label(ifidx), dscp=esc_label(dscp)
        )
        lines.append(("netmon_flow_rx_pkts", lbl, rx))
        lines.append(("netmon_flow_bad_ip_csum", lbl, badcsum))
        lines.append(("netmon_flow_bad_len_total", lbl, badlen))
        lines.append(("netmon_flow_ttl_bad_total", lbl, ttlbad))
        lines.append(("netmon_flow_frags_total", lbl, frags))
        lines.append(("netmon_flow_tcp_retrans", lbl, rtx))
        # drops / last_drop_reason unknown in this view; omit here
    return lines

def build_metrics():
    headers = [
        "# HELP netmon_flow_rx_pkts Packets per flow (flow_lru)",
        "# TYPE netmon_flow_rx_pkts counter",
        "# HELP netmon_flow_bad_ip_csum IP checksum errors per flow",
        "# TYPE netmon_flow_bad_ip_csum counter",
        "# HELP netmon_flow_bad_len_total Length anomalies per flow",
        "# TYPE netmon_flow_bad_len_total counter",
        "# HELP netmon_flow_ttl_bad_total TTL anomalies per flow",
        "# TYPE netmon_flow_ttl_bad_total counter",
        "# HELP netmon_flow_frags_total Fragmented packets per flow",
        "# TYPE netmon_flow_frags_total counter",
        "# HELP netmon_flow_tcp_retrans TCP retrans per flow",
        "# TYPE netmon_flow_tcp_retrans counter",
        "# HELP netmon_flow_drops_total Drops per flow",
        "# TYPE netmon_flow_drops_total counter",
        "# HELP netmon_flow_last_drop_reason Last drop reason (skb_drop_reason) per flow",
        "# TYPE netmon_flow_last_drop_reason gauge",
        "# HELP netmon_dscp_total_current_flows Packets per interface and DSCP (from current flows)",
        "# TYPE netmon_dscp_total_current_flows counter",
    ]
    body = []

    # First try direct bpftool JSON
    dscp_rollup = {}
    try:
        items = dump_map_items()
        for it in items:
            try:
                k, v = parse_item_to_flow(it)
            except Exception:
                raise  # bail out to fallback
            s_ip = be32_to_ip(k.get("saddr", 0))
            d_ip = be32_to_ip(k.get("daddr", 0))
            sport = int(k.get("sport", 0))
            dport = int(k.get("dport", 0))
            proto = int(k.get("proto", 0))
            dscp  = int(k.get("dscp", 0))
            ifidx = int(k.get("ifindex", 0))
            ifn   = ifname(ifidx)

            rx      = int(v.get("rx_pkts", 0))
            badcsum = int(v.get("bad_ip_csum", 0))
            badlen  = int(v.get("bad_len", 0))
            ttlbad  = int(v.get("ttl_bad", 0))
            frags   = int(v.get("frags", 0))
            rtx     = int(v.get("tcp_retrans", 0))
            drops   = int(v.get("drops", 0))
            ldr     = int(v.get("last_drop_reason", 0))

            dscp_rollup[(ifn, ifidx, dscp)] = dscp_rollup.get((ifn, ifidx, dscp), 0) + rx

            lbl = 'src="{src}",sport="{sport}",dst="{dst}",dport="{dport}",proto="{proto}",if="{ifn}",ifindex="{ifidx}",dscp="{dscp}"'.format(
                src=esc_label(s_ip), sport=esc_label(sport), dst=esc_label(d_ip),
                dport=esc_label(dport), proto=esc_label(proto),
                ifn=esc_label(ifn), ifidx=esc_label(ifidx), dscp=esc_label(dscp)
            )
            body.append(("netmon_flow_rx_pkts", lbl, rx))
            body.append(("netmon_flow_bad_ip_csum", lbl, badcsum))
            body.append(("netmon_flow_bad_len_total", lbl, badlen))
            body.append(("netmon_flow_ttl_bad_total", lbl, ttlbad))
            body.append(("netmon_flow_frags_total", lbl, frags))
            body.append(("netmon_flow_tcp_retrans", lbl, rtx))
            body.append(("netmon_flow_drops_total", lbl, drops))
            body.append(("netmon_flow_last_drop_reason", lbl, ldr))

        # DSCP rollup
        for (ifn, ifidx, dscp), total in dscp_rollup.items():
            lbl = 'if="{ifn}",ifindex="{ifidx}",dscp="{dscp}"'.format(
                ifn=esc_label(ifn), ifidx=esc_label(ifidx), dscp=esc_label(dscp)
            )
            body.append(("netmon_dscp_total_current_flows", lbl, total))

    except Exception as e:
        # Fallback: parse the /flows text
        body = scrape_flows_text()
        headers.append("# HELP netmon_flow_source note Fallback path parsed from /flows text")
        headers.append("# TYPE netmon_flow_source gauge")

    # Render
    lines = list(headers)
    for name, lbl, val in body:
        lines.append("{name}{{{lbl}}} {val}".format(name=name, lbl=lbl, val=val))
    return "\n".join(lines) + "\n"

class H(BaseHTTPRequestHandler):
    def log_message(self, *_):  # silence
        pass
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok\n"); return
        if self.path != "/metrics":
            self.send_response(404); self.end_headers(); return
        try:
            payload = build_metrics().encode("utf-8", "replace")
        except Exception as e:
            payload = ("# ERROR collecting: %s\n" % e).encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

def main():
    port = int(os.environ.get("PORT", "9111"))
    srv = HTTPServer(("0.0.0.0", port), H)
    srv.serve_forever()

if __name__ == "__main__":
    main()
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
sudo systemctl daemon-reload
sudo systemctl restart netmon-flow-exporter
sleep 1
systemctl --no-pager --full status netmon-flow-exporter | sed -n '1,14p'
curl -s http://127.0.0.1:9111/metrics | sed -n '1,30p'
sudo bash -lc 'grep -q "job_name: netmon-flows" /etc/prometheus/prometheus.yml || cat >>/etc/prometheus/prometheus.yml <<YML

  - job_name: "netmon-flows"
    static_configs:
      - targets: ["127.0.0.1:9111"]
    scrape_interval: 15s
YML'
sudo systemctl restart prometheus
sudo systemctl status prometheus
# 1) Backup current config
sudo cp -a /etc/prometheus/prometheus.yml /etc/prometheus/prometheus.yml.bak.$(date +%s)
# 2) Write a clean, valid config (one scrape_configs section)
sudo tee /etc/prometheus/prometheus.yml >/dev/null <<'YML'
global:
  scrape_interval: 15s
  evaluation_interval: 15s

rule_files:
  - /etc/prometheus/rules/*.yml

scrape_configs:
  - job_name: "node"
    static_configs:
      - targets: ["127.0.0.1:9100"]

  - job_name: "netmon"
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:9108"]

  - job_name: "netmon-flows"
    static_configs:
      - targets: ["127.0.0.1:9111"]

  - job_name: "inflight-ebpf"
    static_configs:
      - targets: ["127.0.0.1:9105"]
YML

# 3) (Optional but recommended) Validate the YAML
if command -v promtool >/dev/null 2>&1; then   sudo promtool check config /etc/prometheus/prometheus.yml; fi
# 4) Ensure ownership is correct and restart Prometheus
sudo chown prometheus:prometheus /etc/prometheus/prometheus.yml
sudo systemctl restart prometheus
# 5) Show status + any immediate parse errors
systemctl --no-pager --full status prometheus | sed -n '1,50p'
journalctl -u prometheus -n 50 --no-pager
curl -s "http://127.0.0.1:9090/api/v1/targets" | jq -r '.data.activeTargets[] | [.labels.job, .health, .scrapeUrl] | @tsv'
# List active targets: job / health / scrape URL
python3 - <<'PY'
import json, urllib.request as u
j = json.load(u.urlopen('http://127.0.0.1:9090/api/v1/targets'))
for t in j['data']['activeTargets']:
    print(f"{t['labels'].get('job')}  {t['health']}  {t['scrapeUrl']}")
PY

# up for netmon-flows
curl -Gs 'http://127.0.0.1:9090/api/v1/query' --data-urlencode 'query=up{job="netmon-flows"}'
# up for netmon
curl -Gs 'http://127.0.0.1:9090/api/v1/query' --data-urlencode 'query=up{job="netmon"}'
# up for node
curl -Gs 'http://127.0.0.1:9090/api/v1/query' --data-urlencode 'query=up{job="node"}'
# Any samples for per-flow packets?
curl -Gs 'http://127.0.0.1:9090/api/v1/query'   --data-urlencode 'query=netmon_flow_rx_pkts'
# Top 10 flows in the last 5m (rate), grouped by 5-tuple+if+dscp
curl -Gs 'http://127.0.0.1:9090/api/v1/query'   --data-urlencode 'query=topk(10, sum by (src,sport,dst,dport,proto,if,dscp) (rate(netmon_flow_rx_pkts[5m])))'
ss -ltnp | grep -E ':9100|:9108|:9111|:9090'
journalctl -u prometheus -n 50 --no-pager
journalctl -u netmon-flow-exporter -n 50 --no-pager
journalctl -u netmon-exporter -n 50 --no-pager
sudo tee /etc/systemd/system/netmon-exporter.service.d/override.conf >/dev/null <<'EOF'
[Service]
# Try SIGINT (Ctrl-C) first when stopping; fall back to SIGKILL after TimeoutStopSec
ExecStop=/bin/kill -s INT $MAINPID
TimeoutStopSec=5s
Restart=always
RestartSec=2s
EOF

sudo systemctl daemon-reload
sudo systemctl restart netmon-exporter
systemctl status netmon-exporter --no-pager
# Is the exporter listening?
ss -ltnp | grep ':9108' || echo "nothing on 9108"
# Do we get metrics?
curl -s http://127.0.0.1:9108/metrics | head -n 40
# List active targets (jq-free)
python3 - <<'PY'
import json, urllib.request as u
j=json.load(u.urlopen('http://127.0.0.1:9090/api/v1/targets'))
for t in j['data']['activeTargets']:
    print(f"{t['labels'].get('job'):>14}  {t['health']:>4}  {t['scrapeUrl']}")
PY

# Up vector for netmon (9108)
curl -Gs 'http://127.0.0.1:9090/api/v1/query'   --data-urlencode 'query=up{job="netmon"}'
sudo apt-get update -y
sudo apt-get install -y python3-prometheus-client
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess, time, urllib.request
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

PIN   = "/sys/fs/bpf/netmon/flow_lru"

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try:
        return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception:
        return "0.0.0.0"

def ifname(idx):
    try:
        i = int(idx)
        return socket.if_indextoname(i) or f"if{i}"
    except Exception:
        return f"if{idx}"

def dump_map_json():
    bpftool = which_bpftool()
    if not bpftool or not os.path.exists(PIN):
        return []
    out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", PIN],
                                  stderr=subprocess.STDOUT)
    data = json.loads(out.decode("utf-8") or "[]")
    if isinstance(data, dict):       # some bpftool versions may return a single dict
        data = [data]
    if not isinstance(data, list):
        return []
    flows = []
    for ent in data:
        k = ent.get("key", {})
        v = ent.get("value", {})
        flows.append((k, v))
    return flows

def parse_flows_text():
    # Fallback: parse /flows text endpoint
    try:
        txt = urllib.request.urlopen("http://127.0.0.1:9108/flows", timeout=1.0).read().decode()
    except Exception:
        return []
    lines = [l for l in txt.splitlines() if l.strip() and not l.startswith("src:port")]
    flows = []
    for l in lines:
        # src:port -> dst:port proto if dscp rx_pkts bad_csum bad_len ttl_bad frags tcp_rtx
        parts = l.split()
        if len(parts) < 12 or parts[1] != "->":
            continue
        src, dst = parts[0], parts[2]
        proto, iface, dscp = parts[3], parts[4], parts[5]
        rx, badcsum, badlen, ttl, frags, rtx = map(int, parts[6:12])
        try:
            s_ip, s_port = src.split(":")
            d_ip, d_port = dst.split(":")
        except ValueError:
            continue
        k = {
            "saddr_str": s_ip, "sport": s_port,
            "daddr_str": d_ip, "dport": d_port,
            "proto": proto, "ifname": iface, "dscp": dscp,
        }
        v = {
            "rx_pkts": rx, "bad_ip_csum": badcsum, "bad_len": badlen,
            "ttl_bad": ttl, "frags": frags, "tcp_retrans": rtx,
            "drops": 0, "last_drop_reason": 0,
        }
        flows.append((k, v))
    return flows

class NetmonFlowCollector:
    def collect(self):
        used_fallback = 0

        flows = []
        try:
            flows = dump_map_json()
        except Exception:
            flows = []
        if not flows:
            flows = parse_flows_text()
            used_fallback = 1 if flows else 0

        labels = ["src","sport","dst","dport","proto","if","dscp"]

        m_rx     = CounterMetricFamily("netmon_flow_rx_pkts",        "Packets per flow (flow_lru)", labels=labels)
        m_csum   = CounterMetricFamily("netmon_flow_bad_ip_csum",     "IP checksum errors per flow", labels=labels)
        m_badlen = CounterMetricFamily("netmon_flow_bad_len_total",   "Length anomalies per flow",   labels=labels)
        m_ttl    = CounterMetricFamily("netmon_flow_ttl_bad_total",   "TTL anomalies per flow",      labels=labels)
        m_frags  = CounterMetricFamily("netmon_flow_frags_total",     "Fragmented packets per flow", labels=labels)
        m_rtx    = CounterMetricFamily("netmon_flow_tcp_retrans",     "TCP retrans per flow",        labels=labels)
        m_drops  = CounterMetricFamily("netmon_flow_drops_total",     "Drops per flow",              labels=labels)
        m_lreason= GaugeMetricFamily  ("netmon_flow_last_drop_reason","Last drop reason per flow",   labels=labels)

        m_dscp   = CounterMetricFamily("netmon_dscp_total_current_flows",
                                       "Packets per interface and DSCP (from current flows)",
                                       labels=["if","dscp"])

        dscp_roll = {}

        for k, v in flows:
            # Support both JSON-from-map and text fallback keys
            if "saddr" in k:
                src   = be32_to_ip(k.get("saddr",0))
                dst   = be32_to_ip(k.get("daddr",0))
                sport = str(k.get("sport",0))
                dport = str(k.get("dport",0))
                proto = str(k.get("proto",0))
                ifn   = ifname(k.get("ifindex",0))
                dscp  = str(k.get("dscp",0))
            else:
                src   = k.get("saddr_str","0.0.0.0")
                dst   = k.get("daddr_str","0.0.0.0")
                sport = str(k.get("sport","0"))
                dport = str(k.get("dport","0"))
                proto = str(k.get("proto","0"))
                ifn   = k.get("ifname","if0")
                dscp  = str(k.get("dscp","0"))

            rx   = int(v.get("rx_pkts",0))
            cs   = int(v.get("bad_ip_csum",0))
            bl   = int(v.get("bad_len",0))
            ttl  = int(v.get("ttl_bad",0))
            fr   = int(v.get("frags",0))
            rtx  = int(v.get("tcp_retrans",0))
            dr   = int(v.get("drops",0))
            ldr  = int(v.get("last_drop_reason",0))

            # Keep only flows that have some signal
            if (rx + cs + bl + ttl + fr + rtx + dr) == 0:
                continue

            lab = [src,sport,dst,dport,proto,ifn,dscp]
            m_rx.add_metric(lab, rx)
            m_csum.add_metric(lab, cs)
            m_badlen.add_metric(lab, bl)
            m_ttl.add_metric(lab, ttl)
            m_frags.add_metric(lab, fr)
            m_rtx.add_metric(lab, rtx)
            m_drops.add_metric(lab, dr)
            m_lreason.add_metric(lab, ldr)

            dscp_roll[(ifn,dscp)] = dscp_roll.get((ifn,dscp),0) + rx

        for (ifn,dscp), total in dscp_roll.items():
            m_dscp.add_metric([ifn,dscp], total)

        src = GaugeMetricFamily("netmon_flow_source", "note Fallback path parsed from /flows text", labels=[])
        src.add_metric([], 1 if used_fallback else 0)

        yield from (m_rx, m_csum, m_badlen, m_ttl, m_frags, m_rtx, m_drops, m_lreason, m_dscp, src)

if __name__ == "__main__":
    start_http_server(9111, addr="0.0.0.0")
    REGISTRY.register(NetmonFlowCollector())
    while True:
        time.sleep(5)
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
sudo tee /etc/systemd/system/netmon-flow-exporter.service >/dev/null <<'UNIT'
[Unit]
Description=Netmon per-flow Prometheus exporter (:9111)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/netmon-flow-exporter
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
UNIT

sudo systemctl daemon-reload
sudo systemctl enable --now netmon-flow-exporter
systemctl status netmon-flow-exporter --no-pager
ss -ltnp | grep ':9111' || echo "not listening on 9111"
curl -sS -D- http://127.0.0.1:9111/metrics -o /dev/null
curl -s http://127.0.0.1:9111/metrics | head -n 40
# 1) Install prometheus client (once)
sudo apt-get update -y
sudo apt-get install -y python3-prometheus-client
# 2) Replace the exporter script
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess, time, urllib.request, threading
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

PIN = "/sys/fs/bpf/netmon/flow_lru"
REFRESH_SEC = 3.0
BPFT_TIMEOUT = 0.5
HTTP_TIMEOUT = 0.5
MAX_FLOWS = 2000

_snapshot = []
_snapshot_src = "empty"
_lock = threading.Lock()

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try:
        return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception:
        return "0.0.0.0"

def ifname(idx):
    try:
        i = int(idx)
        return socket.if_indextoname(i) or f"if{i}"
    except Exception:
        return f"if{idx}"

def dump_map_json(timeout=BPFT_TIMEOUT):
    if not os.path.exists(PIN):
        return []
    bpftool = which_bpftool()
    if not bpftool:
        return []
    proc = subprocess.run([bpftool, "-j", "map", "dump", "pinned", PIN],
                          capture_output=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        return []
    data = json.loads(proc.stdout.decode("utf-8") or "[]")
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    flows = []
    for ent in data:
        k = ent.get("key", {})
        v = ent.get("value", {})
        flows.append((k, v))
    return flows

def parse_flows_text(timeout=HTTP_TIMEOUT):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9108/flows", timeout=timeout) as r:
            txt = r.read().decode()
    except Exception:
        return []
    lines = [l for l in txt.splitlines() if l.strip() and not l.startswith("src:port")]
    flows = []
    for l in lines:
        parts = l.split()
        if len(parts) < 12 or parts[1] != "->":
            continue
        src, dst = parts[0], parts[2]
        proto, iface, dscp = parts[3], parts[4], parts[5]
        try:
            rx, badcsum, badlen, ttl, frags, rtx = map(int, parts[6:12])
        except Exception:
            continue
        try:
            s_ip, s_port = src.split(":")
            d_ip, d_port = dst.split(":")
        except ValueError:
            continue
        k = {"saddr_str": s_ip, "sport": s_port, "daddr_str": d_ip, "dport": d_port,
             "proto": proto, "ifname": iface, "dscp": dscp}
        v = {"rx_pkts": rx, "bad_ip_csum": badcsum, "bad_len": badlen, "ttl_bad": ttl,
             "frags": frags, "tcp_retrans": rtx, "drops": 0, "last_drop_reason": 0}
        flows.append((k, v))
    return flows

def refresher():
    global _snapshot, _snapshot_src
    while True:
        src = "empty"
        flows = []
        try:
            flows = dump_map_json()
            if flows:
                src = "map"
        except Exception:
            flows = []
        if not flows:
            try:
                flows = parse_flows_text()
                if flows:
                    src = "flows"
            except Exception:
                flows = []
                src = "empty"
        with _lock:
            _snapshot = flows[:MAX_FLOWS]
            _snapshot_src = src
        time.sleep(REFRESH_SEC)

class NetmonFlowCollector:
    def collect(self):
        labels = ["src","sport","dst","dport","proto","if","dscp"]
        m_rx     = CounterMetricFamily("netmon_flow_rx_pkts",        "Packets per flow (flow_lru)", labels=labels)
        m_csum   = CounterMetricFamily("netmon_flow_bad_ip_csum",     "IP checksum errors per flow", labels=labels)
        m_badlen = CounterMetricFamily("netmon_flow_bad_len_total",   "Length anomalies per flow",   labels=labels)
        m_ttl    = CounterMetricFamily("netmon_flow_ttl_bad_total",   "TTL anomalies per flow",      labels=labels)
        m_frags  = CounterMetricFamily("netmon_flow_frags_total",     "Fragmented packets per flow", labels=labels)
        m_rtx    = CounterMetricFamily("netmon_flow_tcp_retrans",     "TCP retrans per flow",        labels=labels)
        m_drops  = CounterMetricFamily("netmon_flow_drops_total",     "Drops per flow",              labels=labels)
        m_lreason= GaugeMetricFamily  ("netmon_flow_last_drop_reason","Last drop reason per flow",   labels=labels)

        m_dscp   = CounterMetricFamily("netmon_dscp_total_current_flows",
                                       "Packets per interface and DSCP (from current flows)",
                                       labels=["if","dscp"])

        with _lock:
            flows = list(_snapshot)
            src = _snapshot_src

        dscp_roll = {}
        for k, v in flows:
            if "saddr" in k:
                src_ip = be32_to_ip(k.get("saddr",0))
                dst_ip = be32_to_ip(k.get("daddr",0))
                sport  = str(k.get("sport",0))
                dport  = str(k.get("dport",0))
                proto  = str(k.get("proto",0))
                ifn    = ifname(k.get("ifindex",0))
                dscp   = str(k.get("dscp",0))
            else:
                src_ip = k.get("saddr_str","0.0.0.0")
                dst_ip = k.get("daddr_str","0.0.0.0")
                sport  = str(k.get("sport","0"))
                dport  = str(k.get("dport","0"))
                proto  = str(k.get("proto","0"))
                ifn    = k.get("ifname","if0")
                dscp   = str(k.get("dscp","0"))

            rx   = int(v.get("rx_pkts",0))
            cs   = int(v.get("bad_ip_csum",0))
            bl   = int(v.get("bad_len",0))
            ttl  = int(v.get("ttl_bad",0))
            fr   = int(v.get("frags",0))
            rtx  = int(v.get("tcp_retrans",0))
            dr   = int(v.get("drops",0))
            ldr  = int(v.get("last_drop_reason",0))

            if (rx + cs + bl + ttl + fr + rtx + dr) == 0:
                continue

            lab = [src_ip,sport,dst_ip,dport,proto,ifn,dscp]
            m_rx.add_metric(lab, rx)
            m_csum.add_metric(lab, cs)
            m_badlen.add_metric(lab, bl)
            m_ttl.add_metric(lab, ttl)
            m_frags.add_metric(lab, fr)
            m_rtx.add_metric(lab, rtx)
            m_drops.add_metric(lab, dr)
            m_lreason.add_metric(lab, ldr)

            dscp_roll[(ifn,dscp)] = dscp_roll.get((ifn,dscp),0) + rx

        for (ifn,d), total in dscp_roll.items():
            m_dscp.add_metric([ifn,d], total)

        srcg = GaugeMetricFamily("netmon_flow_collector_info", "Exporter source (map/flows/empty)", labels=["source"])
        srcg.add_metric([src], 1)

        yield from (m_rx, m_csum, m_badlen, m_ttl, m_frags, m_rtx, m_drops, m_lreason, m_dscp, srcg)

if __name__ == "__main__":
    t = threading.Thread(target=refresher, daemon=True)
    t.start()
    start_http_server(9111, addr="0.0.0.0")
    while True:
        time.sleep(60)
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
# 3) Restart and test fast response
sudo systemctl restart netmon-flow-exporter
sleep 1
curl -sS -D- http://127.0.0.1:9111/metrics -o /dev/null
curl -s http://127.0.0.1:9111/metrics | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows|netmon_flow_collector_info)' | head -n 30
# Make sure Prometheus knows about the 9111 job (you already added it earlier)
# If needed, append this to /etc/prometheus/prometheus.yml under scrape_configs:
#   - job_name: 'netmon-flows'
#     static_configs:
#       - targets: ['127.0.0.1:9111']
# sudo systemctl restart prometheus
# See target statuses without jq
python3 - <<'PY'
import json, urllib.request as u
j=json.load(u.urlopen('http://127.0.0.1:9090/api/v1/targets'))
for t in j['data']['activeTargets']:
    job=t['labels'].get('job'); h=t['health']; url=t['scrapeUrl']; err=t.get('lastError','')
    print(f"{job:>14}  {h:>4}  {url}  {err}")
PY

curl -s http://127.0.0.1:9111/metrics  | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows|netmon_flow_collector_info)'  | head -n 30
# Show the first 60 lines unfiltered
curl -s http://127.0.0.1:9111/metrics | sed -n '1,60p'
# Search anywhere in the output
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_' | head -n 20
# Also check the collector-info line
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
# Map present?
sudo ls -l /sys/fs/bpf/netmon/flow_lru
# Map has entries?
sudo bpftool map dump pinned /sys/fs/bpf/netmon/flow_lru | sed -n '1,30p'
# Or fallback path has lines?
curl -s http://127.0.0.1:9108/flows | sed -n '1,20p'
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess, time, urllib.request, urllib.error, re, sys
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

PIN           = os.environ.get("NETMON_FLOW_PIN", "/sys/fs/bpf/netmon/flow_lru")
REFRESH_SEC   = float(os.environ.get("NETMON_REFRESH_SEC", "3.0"))
BPFT_TIMEOUT  = float(os.environ.get("NETMON_BPFT_TIMEOUT", "0.8"))
HTTP_TIMEOUT  = float(os.environ.get("NETMON_HTTP_TIMEOUT", "0.8"))
MAX_FLOWS     = int(os.environ.get("NETMON_MAX_FLOWS", "5000"))
FLOWS_URL     = os.environ.get("NETMON_FLOWS_URL", "http://127.0.0.1:9108/flows")

LABELS = ["src","sport","dst","dport","proto","if","ifindex","dscp"]

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try:
        return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception:
        return "0.0.0.0"

def ifname(idx):
    try:
        name = socket.if_indextoname(int(idx))
        return name if name else f"if{idx}"
    except Exception:
        return f"if{idx}"

def dump_map():
    bpftool = which_bpftool()
    if not bpftool: 
        raise RuntimeError("bpftool not found")
    out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", PIN],
                                  stderr=subprocess.STDOUT, timeout=BPFT_TIMEOUT)
    j = json.loads(out.decode("utf-8") or "[]")
    # bpftool returns a list of {key:{}, value:{}} objects
    if isinstance(j, dict):
        # very old bpftool could wrap entries – be defensive
        j = j.get("entries", [])
    return j

# Parse text like:
# src:port -> dst:port proto if dscp rx_pkts bad_csum bad_len ttl_bad frags tcp_rtx
FLOW_LINE_RE = re.compile(
    r"""^\s*(?P<src>[^:\s]+):(?P<sport>\d+)\s+->\s+(?P<dst>[^:\s]+):(?P<dport>\d+)\s+
        (?P<proto>\d+)\s+(?P<if>\S+)\s+(?P<dscp>\d+)\s+
        (?P<rx>\d+)\s+(?P<badcsum>\d+)\s+(?P<badlen>\d+)\s+(?P<ttl>\d+)\s+(?P<frags>\d+)\s+(?P<rtx>\d+)""",
    re.X
)

def fetch_flows_text():
    try:
        with urllib.request.urlopen(FLOWS_URL, timeout=HTTP_TIMEOUT) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        raise RuntimeError(f"flows-http: {e}")

def parse_flows_text(s):
    flows = []
    for line in s.splitlines():
        if line.startswith("src:port") or not line.strip():
            continue
        m = FLOW_LINE_RE.match(line)
        if not m: 
            continue
        d = m.groupdict()
        flows.append({
            "labels": [d["src"], d["sport"], d["dst"], d["dport"],
                       d["proto"], d["if"], "0", d["dscp"]],
            "vals": {
                "rx": int(d["rx"]),
                "badcsum": int(d["badcsum"]),
                "badlen": int(d["badlen"]),
                "ttl": int(d["ttl"]),
                "frags": int(d["frags"]),
                "rtx": int(d["rtx"]),
                "drops": 0,
                "lreason": 0,
            }
        })
        if len(flows) >= MAX_FLOWS:
            break
    return flows

def parse_map_entries(entries):
    flows = []
    for e in entries[:MAX_FLOWS]:
        if not isinstance(e, dict) or "key" not in e or "value" not in e:
            continue
        k, v = e["key"], e["value"]
        s_ip = be32_to_ip(k.get("saddr", 0))
        d_ip = be32_to_ip(k.get("daddr", 0))
        sport = int(k.get("sport", 0))
        dport = int(k.get("dport", 0))
        proto = int(k.get("proto", 0))
        dscp  = int(k.get("dscp", 0))
        ifidx = int(k.get("ifindex", 0))
        ifn   = ifname(ifidx)

        flows.append({
            "labels": [s_ip, str(sport), d_ip, str(dport),
                       str(proto), ifn, str(ifidx), str(dscp)],
            "vals": {
                "rx": int(v.get("rx_pkts", 0)),
                "badcsum": int(v.get("bad_ip_csum", 0)),
                "badlen": int(v.get("bad_len", 0)),
                "ttl": int(v.get("ttl_bad", 0)),
                "frags": int(v.get("frags", 0)),
                "rtx": int(v.get("tcp_retrans", 0)),
                "drops": int(v.get("drops", 0)),
                "lreason": int(v.get("last_drop_reason", 0)),
            }
        })
    return flows

class NetmonFlowCollector:
    def collect(self):
        source = "none"
        flows = []
        # 1) Try pinned map
        try:
            entries = dump_map()
            flows = parse_map_entries(entries)
            source = "map"
        except Exception:
            # 2) fallback: parse /flows page
            try:
                txt = fetch_flows_text()
                flows = parse_flows_text(txt)
                source = "flows"
            except Exception:
                flows = []
                source = "error"

        # info metric
        info = GaugeMetricFamily("netmon_flow_collector_info", "note",
                                 labels=["source"])
        info.add_metric([source], 1)
        yield info

        # Families
        rx      = CounterMetricFamily("netmon_flow_rx_pkts", "Packets per flow (flow_lru)", labels=LABELS)
        csum    = CounterMetricFamily("netmon_flow_bad_ip_csum", "IP checksum errors per flow", labels=LABELS)
        blen    = CounterMetricFamily("netmon_flow_bad_len_total", "Length anomalies per flow", labels=LABELS)
        ttlb    = CounterMetricFamily("netmon_flow_ttl_bad_total", "TTL anomalies per flow", labels=LABELS)
        frags   = CounterMetricFamily("netmon_flow_frags_total", "Fragmented packets per flow", labels=LABELS)
        rtx     = CounterMetricFamily("netmon_flow_tcp_retrans", "TCP retrans per flow", labels=LABELS)
        drops   = CounterMetricFamily("netmon_flow_drops_total", "Drops per flow", labels=LABELS)
        lreason = GaugeMetricFamily  ("netmon_flow_last_drop_reason", "Last drop reason (skb_drop_reason) per flow", labels=LABELS)

        # Aggregate DSCP rollup (current flows)
        droll   = CounterMetricFamily("netmon_dscp_total_current_flows",
                                      "Packets per interface and DSCP (from current flows)",
                                      labels=["if","dscp"])

        dsum = {}
        for f in flows:
            lbl = f["labels"]; val = f["vals"]
            rx.add_metric(lbl,      val["rx"])
            csum.add_metric(lbl,    val["badcsum"])
            blen.add_metric(lbl,    val["badlen"])
            ttlb.add_metric(lbl,    val["ttl"])
            frags.add_metric(lbl,   val["frags"])
            rtx.add_metric(lbl,     val["rtx"])
            drops.add_metric(lbl,   val["drops"])
            lreason.add_metric(lbl, val["lreason"])
            # DSCP rollup by interface name (lbl[5]) and dscp (lbl[7])
            key = (lbl[5], lbl[7])
            dsum[key] = dsum.get(key, 0) + val["rx"]

        for (ifn, dscp), total in dsum.items():
            droll.add_metric([ifn, dscp], total)

        # Yield them
        for fam in (rx, csum, blen, ttlb, frags, rtx, drops, lreason, droll):
            yield fam

def main():
    # start exporter
    start_http_server(9111)  # 0.0.0.0:9111
    REGISTRY.register(NetmonFlowCollector())
    # keep process alive
    while True:
        time.sleep(60)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
sudo systemctl restart netmon-flow-exporter
# Is it listening?
ss -ltnp | grep ':9111' || echo "not listening"
# Do we see our custom metrics now?
curl -s http://127.0.0.1:9111/metrics | sed -n '1,120p' | sed -n '1,80p'
curl -s http://127.0.0.1:9111/metrics | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows|netmon_flow_collector_info)' | head -n 40
# If empty, make a little traffic and retry after ~3s
ping -c 3 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_' | head
python3 - <<'PY'
import json, urllib.request as u
j=json.load(u.urlopen('http://127.0.0.1:9090/api/v1/targets'))
for t in j['data']['activeTargets']:
    print(f"{t['labels'].get('job'):>14}  {t['health']:>4}  {t['scrapeUrl']}")
PY

sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, socket, struct, shutil, subprocess, time, urllib.request, urllib.error
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

PIN           = os.environ.get("NETMON_FLOW_PIN", "/sys/fs/bpf/netmon/flow_lru")
REFRESH_SEC   = float(os.environ.get("NETMON_REFRESH_SEC", "3.0"))
BPFT_TIMEOUT  = float(os.environ.get("NETMON_BPFT_TIMEOUT", "1.2"))
HTTP_TIMEOUT  = float(os.environ.get("NETMON_HTTP_TIMEOUT", "1.2"))
MAX_FLOWS     = int(os.environ.get("NETMON_MAX_FLOWS", "5000"))
FLOWS_URL     = os.environ.get("NETMON_FLOWS_URL", "http://127.0.0.1:9108/flows")

LABELS = ["src","sport","dst","dport","proto","if","ifindex","dscp"]

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p): return p
    return None

def be32_to_ip(v):
    try:    return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except: return "0.0.0.0"

def ifname(idx):
    try:
        name = socket.if_indextoname(int(idx))
        return name if name else f"if{idx}"
    except:
        return f"if{idx}"

def dump_map():
    bpftool = which_bpftool()
    if not bpftool: raise RuntimeError("bpftool not found")
    out = subprocess.check_output([bpftool, "-j", "map", "dump", "pinned", PIN],
                                  stderr=subprocess.STDOUT, timeout=BPFT_TIMEOUT)
    j = json.loads(out.decode("utf-8") or "[]")
    if isinstance(j, dict):
        # old bpftool variants sometimes nest entries
        j = j.get("entries", [])
    return j

def parse_map_entries(entries):
    flows = []
    for e in entries[:MAX_FLOWS]:
        if not isinstance(e, dict) or "key" not in e or "value" not in e: continue
        k, v = e["key"], e["value"]
        s_ip = be32_to_ip(k.get("saddr", 0))
        d_ip = be32_to_ip(k.get("daddr", 0))
        sport = int(k.get("sport", 0))
        dport = int(k.get("dport", 0))
        proto = int(k.get("proto", 0))
        dscp  = int(k.get("dscp", 0))
        ifidx = int(k.get("ifindex", 0))
        ifn   = ifname(ifidx)
        flows.append({
            "labels": [s_ip, str(sport), d_ip, str(dport), str(proto), ifn, str(ifidx), str(dscp)],
            "vals": {
                "rx":      int(v.get("rx_pkts", 0)),
                "badcsum": int(v.get("bad_ip_csum", 0)),
                "badlen":  int(v.get("bad_len", 0)),
                "ttl":     int(v.get("ttl_bad", 0)),
                "frags":   int(v.get("frags", 0)),
                "rtx":     int(v.get("tcp_retrans", 0)),
                "drops":   int(v.get("drops", 0)),
                "lreason": int(v.get("last_drop_reason", 0)),
            }
        })
    return flows

def fetch_flows_text():
    with urllib.request.urlopen(FLOWS_URL, timeout=HTTP_TIMEOUT) as r:
        return r.read().decode("utf-8", "replace")

def parse_flows_text(txt):
    flows = []
    for line in txt.splitlines():
        if not line.strip() or line.startswith("src:port"):  # skip header/blank
            continue
        if "->" not in line:
            continue
        left, right = line.split("->", 1)
        left = left.strip()
        right = right.strip()
        if ":" not in left:
            continue
        src_ip, src_port = left.rsplit(":", 1)
        toks = right.split()
        # Expect: dst:port proto if dscp rx badcsum badlen ttl frags rtx
        if len(toks) < 10 or ":" not in toks[0]:
            continue
        dst_ip, dst_port = toks[0].rsplit(":", 1)
        proto, iff, dscp = toks[1], toks[2], toks[3]
        rx, badcsum, badlen, ttl, frags, rtx = map(int, toks[4:10])
        flows.append({
            "labels": [src_ip, src_port, dst_ip, dst_port, proto, iff, "0", dscp],
            "vals": {
                "rx": rx, "badcsum": badcsum, "badlen": badlen,
                "ttl": ttl, "frags": frags, "rtx": rtx,
                "drops": 0, "lreason": 0,
            }
        })
        if len(flows) >= MAX_FLOWS: break
    return flows

class NetmonFlowCollector:
    def collect(self):
        source = "empty"
        flows = []
        # 1) Try map
        try:
            entries = dump_map()
            parsed = parse_map_entries(entries)
            if parsed:
                flows, source = parsed, "map"
        except Exception:
            pass
        # 2) Fallback to /flows text
        if not flows:
            try:
                txt = fetch_flows_text()
                parsed = parse_flows_text(txt)
                if parsed:
                    flows, source = parsed, "flows"
                else:
                    source = "flows_empty"
            except Exception:
                source = "error"

        info = GaugeMetricFamily("netmon_flow_collector_info", "note", labels=["source"])
        info.add_metric([source], 1)
        yield info

        # Families
        rx      = CounterMetricFamily("netmon_flow_rx_pkts", "Packets per flow (flow_lru)", labels=LABELS)
        csum    = CounterMetricFamily("netmon_flow_bad_ip_csum", "IP checksum errors per flow", labels=LABELS)
        blen    = CounterMetricFamily("netmon_flow_bad_len_total", "Length anomalies per flow", labels=LABELS)
        ttlb    = CounterMetricFamily("netmon_flow_ttl_bad_total", "TTL anomalies per flow", labels=LABELS)
        frags   = CounterMetricFamily("netmon_flow_frags_total", "Fragmented packets per flow", labels=LABELS)
        rtx     = CounterMetricFamily("netmon_flow_tcp_retrans", "TCP retrans per flow", labels=LABELS)
        drops   = CounterMetricFamily("netmon_flow_drops_total", "Drops per flow", labels=LABELS)
        lreason = GaugeMetricFamily  ("netmon_flow_last_drop_reason", "Last drop reason (skb_drop_reason) per flow", labels=LABELS)

        droll   = CounterMetricFamily("netmon_dscp_total_current_flows",
                                      "Packets per interface and DSCP (from current flows)",
                                      labels=["if","dscp"])
        dsum = {}
        for f in flows:
            lbl = f["labels"]; v = f["vals"]
            rx.add_metric(lbl,      v["rx"])
            csum.add_metric(lbl,    v["badcsum"])
            blen.add_metric(lbl,    v["badlen"])
            ttlb.add_metric(lbl,    v["ttl"])
            frags.add_metric(lbl,   v["frags"])
            rtx.add_metric(lbl,     v["rtx"])
            drops.add_metric(lbl,   v["drops"])
            lreason.add_metric(lbl, v["lreason"])
            key = (lbl[5], lbl[7])  # (if, dscp)
            dsum[key] = dsum.get(key, 0) + v["rx"]

        for (iff, dscp), total in dsum.items():
            droll.add_metric([iff, dscp], total)

        for fam in (rx, csum, blen, ttlb, frags, rtx, drops, lreason, droll):
            yield fam

def main():
    start_http_server(9111)
    REGISTRY.register(NetmonFlowCollector())
    while True:
        time.sleep(REFRESH_SEC)

if __name__ == "__main__":
    main()
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
sudo systemctl restart netmon-flow-exporter
# 9111 listening?
ss -ltnp | grep ':9111' || echo "not listening"
# Raw page (first 80 lines)
curl -s http://127.0.0.1:9111/metrics | sed -n '1,80p'
# Show our flow series (note: Counters get the _total suffix automatically)
curl -s http://127.0.0.1:9111/metrics | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows)' | head -n 30
# If empty, nudge a little traffic and retry:
ping -c 3 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 2
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
ubuntu@ip-172-31-7-21:~/netmon$ # 9111 listening?
ss -ltnp | grep ':9111' || echo "not listening"
# Raw page (first 80 lines)
curl -s http://127.0.0.1:9111/metrics | sed -n '1,80p'
# Show our flow series (note: Counters get the _total suffix automatically)
curl -s http://127.0.0.1:9111/metrics | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows)' | head -n 30
# If empty, nudge a little traffic and retry:
ping -c 3 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 2
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
LISTEN 0      5            0.0.0.0:9111      0.0.0.0:*
# HELP python_gc_objects_collected_total Objects collected during gc
# TYPE python_gc_objects_collected_total counter
python_gc_objects_collected_total{generation="0"} 69.0
python_gc_objects_collected_total{generation="1"} 33.0
python_gc_objects_collected_total{generation="2"} 0.0
# HELP python_gc_objects_uncollectable_total Uncollectable object found during GC
# TYPE python_gc_objects_uncollectable_total counter
python_gc_objects_uncollectable_total{generation="0"} 0.0
python_gc_objects_uncollectable_total{generation="1"} 0.0
python_gc_objects_uncollectable_total{generation="2"} 0.0
# HELP python_gc_collections_total Number of times this generation was collected
# TYPE python_gc_collections_total counter
python_gc_collections_total{generation="0"} 40.0
python_gc_collections_total{generation="1"} 3.0
python_gc_collections_total{generation="2"} 0.0
# HELP python_info Python platform information
# TYPE python_info gauge
python_info{implementation="CPython",major="3",minor="10",patchlevel="12",version="3.10.12"} 1.0
# HELP process_virtual_memory_bytes Virtual memory size in bytes.
# TYPE process_virtual_memory_bytes gauge
process_virtual_memory_bytes 1.83328768e+08
# HELP process_resident_memory_bytes Resident memory size in bytes.
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 2.2863872e+07
# HELP process_start_time_seconds Start time of the process since unix epoch in seconds.
# TYPE process_start_time_seconds gauge
process_start_time_seconds 1.75956989668e+09
# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total 0.08
# HELP process_open_fds Number of open file descriptors.
# TYPE process_open_fds gauge
process_open_fds 6.0
# HELP process_max_fds Maximum number of open file descriptors.
# TYPE process_max_fds gauge
process_max_fds 1024.0
# HELP netmon_flow_collector_info note
# TYPE netmon_flow_collector_info gauge
netmon_flow_collector_info{source="flows_empty"} 1.0
# HELP netmon_flow_rx_pkts_total Packets per flow (flow_lru)
# TYPE netmon_flow_rx_pkts_total counter
# HELP netmon_flow_bad_ip_csum_total IP checksum errors per flow
# TYPE netmon_flow_bad_ip_csum_total counter
# HELP netmon_flow_bad_len_total Length anomalies per flow
# TYPE netmon_flow_bad_len_total counter
# HELP netmon_flow_ttl_bad_total TTL anomalies per flow
# TYPE netmon_flow_ttl_bad_total counter
# HELP netmon_flow_frags_total Fragmented packets per flow
# TYPE netmon_flow_frags_total counter
# HELP netmon_flow_tcp_retrans_total TCP retrans per flow
# TYPE netmon_flow_tcp_retrans_total counter
# HELP netmon_flow_drops_total Drops per flow
# TYPE netmon_flow_drops_total counter
# HELP netmon_flow_last_drop_reason Last drop reason (skb_drop_reason) per flow
# TYPE netmon_flow_last_drop_reason gauge
# HELP netmon_dscp_total_current_flows_total Packets per interface and DSCP (from current flows)
# TYPE netmon_dscp_total_current_flows_total counter
netmon_flow_collector_info{source="flows_empty"} 1.0
sudo mkdir -p /etc/systemd/system/netmon-flow-exporter.service.d
sudo tee /etc/systemd/system/netmon-flow-exporter.service.d/override.conf >/dev/null <<'EOF'
[Service]
Environment=NETMON_BPFT_TIMEOUT=3.5
Environment=NETMON_REFRESH_SEC=5
Environment=NETMON_MAX_FLOWS=10000
EOF

sudo systemctl daemon-reload
sudo systemctl restart netmon-flow-exporter
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
ping -c 5 8.8.8.8   >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import json, os, re, socket, struct, shutil, subprocess, time, urllib.request
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import (
    CounterMetricFamily, GaugeMetricFamily,
)

PIN = "/sys/fs/bpf/netmon/flow_lru"
REFRESH_SEC = float(os.getenv("NETMON_REFRESH_SEC", "5"))
BPFT_TIMEOUT = float(os.getenv("NETMON_BPFT_TIMEOUT", "3.5"))
HTTP_TIMEOUT = float(os.getenv("NETMON_HTTP_TIMEOUT", "1.0"))
MAX_FLOWS = int(os.getenv("NETMON_MAX_FLOWS", "10000"))
FLOWS_URL = "http://127.0.0.1:9108/flows"

def which_bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p):
            return p
    return None

def be32_to_ip(v):
    try: return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except Exception: return "0.0.0.0"

def ifname(idx):
    try:
        nm = socket.if_indextoname(int(idx))
        return nm if nm else f"if{idx}"
    except Exception:
        return f"if{idx}"

def read_map():
    bpftool = which_bpftool()
    if not bpftool: return []
    try:
        out = subprocess.run(
            [bpftool, "-j", "map", "dump", "pinned", PIN],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=BPFT_TIMEOUT, check=True,
        )
        data = json.loads(out.stdout.decode("utf-8") or "[]")
        if not isinstance(data, list): return []
        flows = []
        for it in data[:MAX_FLOWS]:
            k = it.get("key", {})
            v = it.get("value", {})
            labels = {
                "src":   be32_to_ip(k.get("saddr", 0)),
                "sport": str(int(k.get("sport", 0))),
                "dst":   be32_to_ip(k.get("daddr", 0)),
                "dport": str(int(k.get("dport", 0))),
                "proto": str(int(k.get("proto", 0))),
                "if":    ifname(int(k.get("ifindex", 0))),
                "dscp":  str(int(k.get("dscp", 0))),
            }
            flows.append((
                labels,
                {
                    "rx_pkts":      int(v.get("rx_pkts", 0)),
                    "bad_ip_csum":  int(v.get("bad_ip_csum", 0)),
                    "bad_len":      int(v.get("bad_len", 0)),
                    "ttl_bad":      int(v.get("ttl_bad", 0)),
                    "frags":        int(v.get("frags", 0)),
                    "tcp_retrans":  int(v.get("tcp_retrans", 0)),
                    "drops":        int(v.get("drops", 0)),
                    "last_drop_reason": int(v.get("last_drop_reason", 0)),
                }
            ))
        return flows
    except Exception:
        return []

FLOW_RE = re.compile(
    r'^([0-9\.]+):(\d+)\s+->\s+([0-9\.]+):(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+'
    r'(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$'
)

def read_flows_text():
    try:
        with urllib.request.urlopen(FLOWS_URL, timeout=HTTP_TIMEOUT) as r:
            lines = r.read().decode("utf-8").splitlines()
    except Exception:
        return []
    flows = []
    for ln in lines:
        if ln.startswith("src:port") or not ln or "->" not in ln: 
            continue
        m = FLOW_RE.match(ln.strip())
        if not m: 
            continue
        s_ip, s_port, d_ip, d_port, proto, ifn, dscp, rx, badcsum, badlen, ttl, fr, rtx = m.groups()
        labels = {
            "src": s_ip, "sport": s_port, "dst": d_ip, "dport": d_port,
            "proto": proto, "if": ifn, "dscp": dscp,
        }
        flows.append((
            labels,
            {
                "rx_pkts":     int(rx),
                "bad_ip_csum": int(badcsum),
                "bad_len":     int(badlen),
                "ttl_bad":     int(ttl),
                "frags":       int(fr),
                "tcp_retrans": int(rtx),
                "drops":       0,
                "last_drop_reason": 0,
            }
        ))
        if len(flows) >= MAX_FLOWS: break
    return flows

class NetmonCollector:
    def __init__(self): self._last = 0.0

    def collect(self):
        now = time.time()
        # Simple throttle to keep cpu down even if Prom scrapes very frequently
        if now - self._last < REFRESH_SEC:
            time.sleep(max(0.05, REFRESH_SEC - (now - self._last)))
        self._last = time.time()

        flows = read_map()
        source = "map" if flows else None
        if not flows:
            flows = read_flows_text()
            source = "flows" if flows else "flows_empty"

        # marker
        info = GaugeMetricFamily("netmon_flow_collector_info", "note", labels=["source"])
        info.add_metric([source], 1.0)
        yield info

        # Metric families
        rx     = CounterMetricFamily("netmon_flow_rx_pkts_total", "Packets per flow (flow_lru)",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        badcs  = CounterMetricFamily("netmon_flow_bad_ip_csum_total", "IP checksum errors per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        badlen = CounterMetricFamily("netmon_flow_bad_len_total", "Length anomalies per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        ttlb   = CounterMetricFamily("netmon_flow_ttl_bad_total", "TTL anomalies per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        frags  = CounterMetricFamily("netmon_flow_frags_total", "Fragmented packets per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        rtx    = CounterMetricFamily("netmon_flow_tcp_retrans_total", "TCP retrans per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        drops  = CounterMetricFamily("netmon_flow_drops_total", "Drops per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        lastdr = GaugeMetricFamily("netmon_flow_last_drop_reason", "Last drop reason (skb_drop_reason) per flow",
                                   labels=["src","sport","dst","dport","proto","if","dscp"])

        # DSCP rollup from current flows snapshot
        dscp_roll = CounterMetricFamily("netmon_dscp_total_current_flows_total",
                                        "Packets per interface and DSCP (from current flows)",
                                        labels=["if","dscp"])

        dscp_sum = {}

        for (lab, val) in flows:
            labels = [lab["src"],lab["sport"],lab["dst"],lab["dport"],lab["proto"],lab["if"],lab["dscp"]]
            rx.add_metric(labels,     float(val["rx_pkts"]))
            badcs.add_metric(labels,  float(val["bad_ip_csum"]))
            badlen.add_metric(labels, float(val["bad_len"]))
            ttlb.add_metric(labels,   float(val["ttl_bad"]))
            frags.add_metric(labels,  float(val["frags"]))
            rtx.add_metric(labels,    float(val["tcp_retrans"]))
            drops.add_metric(labels,  float(val["drops"]))
            lastdr.add_metric(labels, float(val["last_drop_reason"]))

            key = (lab["if"], lab["dscp"])
            dscp_sum[key] = dscp_sum.get(key, 0.0) + float(val["rx_pkts"])

        # Yield families (even if empty: families are declared; Prom just won’t show samples)
        yield rx; yield badcs; yield badlen; yield ttlb; yield frags; yield rtx; yield drops; yield lastdr
        for (iff, dscp), total in dscp_sum.items():
            dscp_roll.add_metric([iff, dscp], total)
        yield dscp_roll

if __name__ == "__main__":
    REGISTRY.register(NetmonCollector())
    start_http_server(int(os.getenv("NETMON_PORT", "9111")))
    while True:
        time.sleep(60)
PY

sudo chmod +x /usr/local/bin/netmon-flow-exporter
sudo systemctl restart netmon-flow-exporter
# Exporter is up?
ss -ltnp | grep ':9111' || echo "not listening"
# What source is being used?
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
# Do we have flow series now?
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
# If still empty, nudge traffic and retry once:
ping -c 5 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
# Check the file & perms
ls -l /usr/local/bin/netmon-flow-exporter
# Make sure it’s executable
sudo chmod +x /usr/local/bin/netmon-flow-exporter
# Verify the Python lib exists
python3 -c 'import prometheus_client, sys; print("prometheus_client", prometheus_client.__version__)'
# Run the exporter *manually* with env tuned for safety
sudo -E env NETMON_PORT=9111 NETMON_REFRESH_SEC=5 NETMON_BPFT_TIMEOUT=3.5 NETMON_MAX_FLOWS=10000   /usr/bin/python3 /usr/local/bin/netmon-flow-exporter
ss -ltnp | grep ':9111' || echo "not listening"
curl -s http://127.0.0.1:9111/metrics | sed -n '1,80p'
curl -s http://127.0.0.1:9111/metrics | grep -E '^(netmon_flow_|netmon_dscp_total_current_flows|netmon_flow_collector_info)' | head -n 30
# Make a backup first
sudo cp -a /usr/local/bin/netmon-flow-exporter /usr/local/bin/netmon-flow-exporter.bak.$(date +%s)
# Replace the FLOW_RE line with a 13-group pattern (adds the missing tcp_rtx group)
sudo perl -0777 -i -pe '
  s#FLOW_RE\s*=\s*re\.compile\([^\)]*\)#FLOW_RE = re.compile(r"^(\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d+)\\s+->\\s+(\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d+)\\s+(\\d+)\\s+(\\S+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)$")#s
' /usr/local/bin/netmon-flow-exporter
# Ensure dependencies and executable bit
sudo chmod +x /usr/local/bin/netmon-flow-exporter
python3 -c 'import prometheus_client; print("ok")'
# Foreground run with safe env
sudo -E env NETMON_PORT=9111 NETMON_REFRESH_SEC=5 NETMON_BPFT_TIMEOUT=3.5 NETMON_MAX_FLOWS=10000   /usr/bin/python3 /usr/local/bin/netmon-flow-exporter
ss -ltnp | grep ':9111' || echo "not listening"
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
ping -c 5 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
# 1) Install a clean exporter
sudo tee /usr/local/bin/netmon-flow-exporter >/dev/null <<'PY'
#!/usr/bin/env python3
import os, re, json, socket, struct, shutil, subprocess, time, urllib.request
from prometheus_client import start_http_server, REGISTRY
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

PORT   = int(os.getenv("NETMON_PORT", "9111"))
PIN    = "/sys/fs/bpf/netmon/flow_lru"
HTTP   = "http://127.0.0.1:9108/flows"
REFRESH_SEC   = float(os.getenv("NETMON_REFRESH_SEC", "5"))
HTTP_TIMEOUT  = float(os.getenv("NETMON_HTTP_TIMEOUT", "0.7"))
BPFT_TIMEOUT  = float(os.getenv("NETMON_BPFT_TIMEOUT", "0.7"))
MAX_FLOWS     = int(os.getenv("NETMON_MAX_FLOWS", "5000"))

# src:port -> dst:port proto if dscp rx_pkts bad_csum bad_len ttl_bad frags tcp_rtx
FLOW_RE = re.compile(
  r'^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+->\s+'
  r'(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s+'
  r'(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$'
)

def _ifname(i):
    try:  return socket.if_indextoname(int(i)) or f"if{i}"
    except: return f"if{i}"

def _bpftool():
    for p in (shutil.which("bpftool"), "/usr/sbin/bpftool", "/usr/bin/bpftool"):
        if p and os.path.exists(p): return p
    return None

def _be32_to_ip(v):
    try: return socket.inet_ntoa(struct.pack(">I", int(v) & 0xffffffff))
    except: return "0.0.0.0"

def read_flows_http():
    try:
        with urllib.request.urlopen(HTTP, timeout=HTTP_TIMEOUT) as r:
            body = r.read().decode("utf-8", "replace").splitlines()
    except Exception:
        return "http_error", []
    flows = []
    for ln in body:
        ln = ln.strip()
        if not ln or ln.startswith("src:port") or "->" not in ln: continue
        m = FLOW_RE.match(ln)
        if not m: continue
        s_ip, s_port, d_ip, d_port, proto, ifn, dscp, rx, badcsum, badlen, ttl, fr, rtx = m.groups()
        flows.append({
            "src": s_ip, "sport": s_port, "dst": d_ip, "dport": d_port,
            "proto": proto, "if": ifn, "dscp": dscp,
            "rx": int(rx), "badcsum": int(badcsum), "badlen": int(badlen),
            "ttl": int(ttl), "fr": int(fr), "rtx": int(rtx),
        })
        if len(flows) >= MAX_FLOWS: break
    return ("flows" if flows else "flows_empty"), flows

def read_flows_bpftool():
    bpft = _bpftool()
    if not bpft or not os.path.exists(PIN):
        return "bpftool_unavail", []
    try:
        out = subprocess.check_output(
            [bpft, "-j", "map", "dump", "pinned", PIN],
            stderr=subprocess.STDOUT, timeout=BPFT_TIMEOUT)
        arr = json.loads(out.decode("utf-8") or "[]")
    except Exception:
        return "bpftool_error", []
    flows = []
    for e in arr:
        k = e.get("key", {}); v = e.get("value", {})
        s_ip = _be32_to_ip(k.get("saddr",0)); d_ip = _be32_to_ip(k.get("daddr",0))
        s_po = str(k.get("sport",0)); d_po = str(k.get("dport",0))
        proto= str(k.get("proto",0)); dscp = str(k.get("dscp",0))
        ifn  = _ifname(k.get("ifindex",0))
        flows.append({
            "src": s_ip, "sport": s_po, "dst": d_ip, "dport": d_po,
            "proto": proto, "if": ifn, "dscp": dscp,
            "rx": int(v.get("rx_pkts",0)),
            "badcsum": int(v.get("bad_ip_csum",0)),
            "badlen": int(v.get("bad_len",0)),
            "ttl": int(v.get("ttl_bad",0)),
            "fr": int(v.get("frags",0)),
            "rtx": int(v.get("tcp_retrans",0)),
            "drops": int(v.get("drops",0)),
            "last_drop_reason": int(v.get("last_drop_reason",0)),
        })
        if len(flows) >= MAX_FLOWS: break
    return ("bpftool" if flows else "bpftool_empty"), flows

class NetmonCollector:
    def __init__(self):
        self.last_at = 0
        self.cache_src = "boot"
        self.cache = []

    def _refresh(self):
        now = time.time()
        if now - self.last_at < REFRESH_SEC:
            return
        src, flows = read_flows_http()
        if not flows:
            src, flows = read_flows_bpftool()
        self.cache_src, self.cache, self.last_at = src, flows, now

    def collect(self):
        self._refresh()

        info = GaugeMetricFamily("netmon_flow_collector_info", "note", labels=["source"])
        info.add_metric([self.cache_src], 1)
        yield info

        # Per-flow counters
        m_rx   = CounterMetricFamily("netmon_flow_rx_pkts_total", "Packets per flow (flow_lru)",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_csum = CounterMetricFamily("netmon_flow_bad_ip_csum_total", "IP checksum errors per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_len  = CounterMetricFamily("netmon_flow_bad_len_total", "Length anomalies per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_ttl  = CounterMetricFamily("netmon_flow_ttl_bad_total", "TTL anomalies per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_fr   = CounterMetricFamily("netmon_flow_frags_total", "Fragmented packets per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_rtx  = CounterMetricFamily("netmon_flow_tcp_retrans_total", "TCP retrans per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_drop = CounterMetricFamily("netmon_flow_drops_total", "Drops per flow",
                                     labels=["src","sport","dst","dport","proto","if","dscp"])
        m_ld   = GaugeMetricFamily("netmon_flow_last_drop_reason", "Last drop reason (skb_drop_reason) per flow",
                                   labels=["src","sport","dst","dport","proto","if","dscp"])

        # DSCP aggregate
        m_dscp = CounterMetricFamily("netmon_dscp_total_current_flows_total",
                                     "Packets per interface and DSCP (from current flows)",
                                     labels=["if","dscp"])

        dscp_sum = {}

        for f in self.cache:
            lab = [f["src"], f["sport"], f["dst"], f["dport"], f["proto"], f["if"], f["dscp"]]
            m_rx.add_metric(lab,  f.get("rx",0))
            m_csum.add_metric(lab,f.get("badcsum",0))
            m_len.add_metric(lab, f.get("badlen",0))
            m_ttl.add_metric(lab, f.get("ttl",0))
            m_fr.add_metric(lab,  f.get("fr",0))
            m_rtx.add_metric(lab, f.get("rtx",0))
            if "drops" in f: m_drop.add_metric(lab, f.get("drops",0))
            if "last_drop_reason" in f: m_ld.add_metric(lab, f.get("last_drop_reason",0))
            key = (f["if"], f["dscp"])
            dscp_sum[key] = dscp_sum.get(key, 0) + f.get("rx",0)

        for (ifn, dscp), total in dscp_sum.items():
            m_dscp.add_metric([ifn, dscp], total)

        # yield only if we actually have at least one flow; still yield info/dscp if empty is OK
        if self.cache:
            yield m_rx; yield m_csum; yield m_len; yield m_ttl; yield m_fr; yield m_rtx
            if dscp_sum: yield m_dscp
            # drop metrics only when bpftool gave them
            if any("drops" in f for f in self.cache): yield m_drop
            if any("last_drop_reason" in f for f in self.cache): yield m_ld

def main():
    REGISTRY.register(NetmonCollector())
    start_http_server(PORT)
    # keep process alive
    while True:
        time.sleep(60)

if __name__ == "__main__":
    main()
PY

# 2) Permissions
sudo chmod +x /usr/local/bin/netmon-flow-exporter
# 3) Restart the service
sudo systemctl restart netmon-flow-exporter
sleep 3
# 4) Verify exporter page
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head || true
# 5) If empty, create a little traffic and retry
ping -c 3 8.8.8.8 >/dev/null || true
curl -s https://example.com >/dev/null || true
sleep 3
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
# Targets
python3 - <<'PY'
import json, urllib.request as u
j=json.load(u.urlopen('http://127.0.0.1:9090/api/v1/targets'))
for t in j['data']['activeTargets']:
    print(f"{t['labels'].get('job'):>14}  {t['health']:>4}  {t['scrapeUrl']}")
PY

# Query examples (in Prometheus UI or curl):
# Top flows by packet rate (5m)
curl -Gs 'http://127.0.0.1:9090/api/v1/query' --data-urlencode  'query=topk(20, sum by (src,sport,dst,dport,proto,if) (rate(netmon_flow_rx_pkts_total[5m])))'
# DSCP rollup from current flows
curl -Gs 'http://127.0.0.1:9090/api/v1/query' --data-urlencode  'query=sum by (if,dscp) (netmon_dscp_total_current_flows_total)'
curl -s localhost:9108/metrics | sed -n '1,140p'
curl -s localhost:9108/flows | sed -n '1,140p'
# 0) Stop exporters so they don't race the map creation
sudo systemctl stop netmon-flow-exporter netmon-exporter 2>/dev/null || true
# 1) Stop the agent and clear TC & stale pins
sudo systemctl stop netmon 2>/dev/null || true
sudo tc qdisc del dev eth0 clsact 2>/dev/null || true
sudo rm -rf /sys/fs/bpf/netmon
sudo mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
sudo mkdir -p /sys/fs/bpf/netmon
# 2) Start the agent (this should load BPF, attach TC ingress, and pin maps)
sudo systemctl start netmon
sleep 1
# 3) Sanity checks: one TC ingress prog, and pins present
sudo tc -s filter show dev eth0 ingress | sed -n '1,20p'
sudo ls -l /sys/fs/bpf/netmon
sudo bpftool map show pinned /sys/fs/bpf/netmon/flow_lru
# 4) Verify the agent’s HTTP view now has flows
curl -s http://127.0.0.1:9108/flows | sed -n '1,20p'
curl -s http://127.0.0.1:9108/metrics | sed -n '1,40p'
# 5) Start the exporters
sudo systemctl start netmon-exporter
sudo systemctl start netmon-flow-exporter
# 6) Confirm per-flow metrics are live
curl -s http://127.0.0.1:9111/metrics | grep netmon_flow_collector_info
curl -s http://127.0.0.1:9111/metrics | grep '^netmon_flow_rx_pkts_total' | head
curl -s localhost:9108/metrics | sed -n '1,140p'
curl -s localhost:9108/flows | sed -n '1,140p'
sudo apt update
df -h
ls
cd netmon
ls
curl -s localhost:9108/flows | sed -n '1,60p'
curl -s localhost:9108/metrics | sed -n '1,60p'
ls
cd netmon
ls
curl -s localhost:9108/flows
curl -s localhost:9108/metrics | sed -n '1,60p'
curl -s localhost:9108/flows
# 1) Stop the exporter so it doesn't race the pins
sudo systemctl stop netmon-exporter.service || true
# 2) Stop agent + reset TC + clear pins
sudo systemctl stop netmon.service || true
sudo tc qdisc del dev eth0 clsact || true
sudo rm -rf /sys/fs/bpf/netmon
sudo mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
sudo mkdir -p /sys/fs/bpf/netmon
# 3) Re-add clsact and start the agent (it attaches & pins)
sudo tc qdisc add dev eth0 clsact 2>/dev/null || true
sudo systemctl start netmon.service
sleep 1
# 4) Sanity: exactly one TC ingress prog; pins present; flow map exists
sudo tc -s filter show dev eth0 ingress | sed -n '1,20p'
sudo ls -l /sys/fs/bpf/netmon
sudo bpftool map show pinned /sys/fs/bpf/netmon/* 2>/dev/null
# 5) Start the exporter
sudo systemctl start netmon-exporter.service
sleep 1
# 6) Check endpoints
curl -s http://127.0.0.1:9108/flows   | sed -n '1,20p'
curl -s http://127.0.0.1:9108/metrics | sed -n '1,60p'
curl -s http://127.0.0.1:9108/flows   | sed -n '1,20p'
cd netmon
ls
cd usr
ls
cd ..
ls
cd bpf
ls
cd..
cd ..
ls
cd bpf
ls
cd ..
ls
cd usr
ls
ls curl -s http://127.0.0.1:9108/flows   | sed -n '1,20p'
cd ..
ls curl -s http://127.0.0.1:9108/flows   | sed -n '1,20p'
ls curl -s http://localhost:9108/flows   | sed -n '1,20p'
# 1) Stop the exporter so it doesn't race the pins
sudo systemctl stop netmon-exporter.service || true
# 2) Stop agent + reset TC + clear pins
sudo systemctl stop netmon.service || true
sudo tc qdisc del dev eth0 clsact || true
sudo rm -rf /sys/fs/bpf/netmon
sudo mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
sudo mkdir -p /sys/fs/bpf/netmon
# 3) Re-add clsact and start the agent (it attaches & pins)
sudo tc qdisc add dev eth0 clsact 2>/dev/null || true
sudo systemctl start netmon.service
sleep 1
# 4) Sanity: exactly one TC ingress prog; pins present; flow map exists
sudo tc -s filter show dev eth0 ingress | sed -n '1,20p'
sudo ls -l /sys/fs/bpf/netmon
sudo bpftool map show pinned /sys/fs/bpf/netmon/* 2>/dev/null
# 5) Start the exporter
sudo systemctl start netmon-exporter.service
sleep 1
# 6) Check endpoints
curl -s http://127.0.0.1:9108/flows   | sed -n '1,20p'
curl -s http://127.0.0.1:9108/metrics | sed -n '1,60p'
df -h
ls
sudo apt update
ls
git --version
python3 --version
ls
ls -a
sudo mkdir otel
cd otel
ls
git clone https://github.com/lftraining/LFS148-code.git
sudo git clone https://github.com/lftraining/LFS148-code.git
ls
cd LFS148-code
ls
cd $EXERCISES
ls
cd otel
ls
cd LFS148-code
ls
cd exercises
ls
ls
cd otel
ls
cd LFS148-code
ls
cd exercises
ls
docker ps
for pkg in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do sudo apt-get remove $pkg; done
# Add Docker's official GPG key:
sudo apt-get update
sudo apt-get install ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
# Add the repository to Apt sources:
echo   "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" |   sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
ls
df -h
sudo systemctl status docker
sudo systemctl start docker
sudo docker ps
