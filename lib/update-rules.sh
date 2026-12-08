#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="/etc/mosdns"
GFWLIST_URL="https://github.com/gfwlist/gfwlist/raw/master/gfwlist.txt"
CHINALIST_URL="https://github.com/felixonmars/dnsmasq-china-list/raw/master/accelerated-domains.china.conf"
GFWLIST_RAW="${BASE_DIR}/gfwlist.raw"
CHINALIST_RAW="${BASE_DIR}/chinalist.raw"
GFWLIST_FILE="${BASE_DIR}/gfwlist.txt"
CHINALIST_FILE="${BASE_DIR}/chinalist.txt"
GFWLIST_EXTRA_FILE="${BASE_DIR}/gfwlist-extra-local.txt"
DEFAULT_RULES_FILE="/etc/5gpn/rules-default.conf"
MOSDNS_TEMPLATE="${BASE_DIR}/config.yaml.template"
MOSDNS_CONF="${BASE_DIR}/config.yaml"
DEFAULT_REMOTE_DNS=("1.1.1.1" "8.8.8.8" "9.9.9.9")
DEFAULT_LOCAL_DNS=("101.226.4.6" "218.30.118.6" "180.76.76.76" "119.29.29.29")

normalize_domain() {
    local domain="${1:-}"
    domain="${domain%%#*}"
    domain="${domain#http://}"
    domain="${domain#https://}"
    domain="${domain%%/*}"
    domain="${domain%.}"
    domain="${domain#www.}"
    printf '%s' "$domain"
}

valid_domain() {
    [[ "${1:-}" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$ ]]
}

append_local_gfwlist_extras() {
    [[ -f "$GFWLIST_EXTRA_FILE" ]] || return 0
    local domain
    while IFS= read -r domain || [[ -n "$domain" ]]; do
        domain=$(normalize_domain "$domain")
        [[ -z "$domain" ]] && continue
        if valid_domain "$domain"; then
            printf '%s\n' "$domain"
        else
            echo "[!] Skipping invalid local GFWList extra domain: $domain" >&2
        fi
    done < "$GFWLIST_EXTRA_FILE" >> "$GFWLIST_FILE"
}

append_default_rule_domains() {
    [[ -f "$DEFAULT_RULES_FILE" ]] || return 0
    python3 - "$DEFAULT_RULES_FILE" >> "$GFWLIST_FILE" <<'PY'
import re
import sys
import urllib.request

domain_re = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$")

def clean(value):
    value = value.strip().strip("'\"")
    for prefix in ("+.", "*."):
        if value.startswith(prefix):
            value = value[2:]
    value = value.lstrip(".").rstrip(".")
    return value[4:] if value.startswith("www.") else value

def parse_rule_text(text):
    domains = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.lower().startswith("payload") or line[:1] in "!;":
            continue
        line = line.lstrip("- ").strip().strip("'\"")
        parts = [part.strip().strip("'\"") for part in line.split(",")]
        if len(parts) > 1 and parts[0].upper() in ("DOMAIN", "HOST", "DOMAIN-SUFFIX", "HOST-SUFFIX"):
            domain = clean(parts[1])
        else:
            domain = clean(line)
        if domain_re.match(domain):
            domains.add(domain)
    return domains

result = set()
with open(sys.argv[1], encoding="utf-8") as rules:
    for raw in rules:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2 or parts[-1].lower() in ("direct", "dir", "block", "reject"):
            continue
        rule_type = parts[0].upper()
        if rule_type in ("DOMAIN", "HOST", "DOMAIN-SUFFIX", "HOST-SUFFIX"):
            domain = clean(parts[1])
            if domain_re.match(domain):
                result.add(domain)
        elif rule_type == "RULE-SET" and parts[1].startswith("http"):
            try:
                with urllib.request.urlopen(parts[1], timeout=15) as response:
                    result.update(parse_rule_text(response.read().decode("utf-8", "ignore")))
            except Exception as exc:
                print(f"[!] default rule-set fetch failed ({parts[1]}): {exc}", file=sys.stderr)

for domain in sorted(result):
    print(domain)
PY
}

parse_gfwlist() {
    local decoded
    decoded=$(mktemp "${BASE_DIR}/gfwlist.decoded.XXXXXX")
    if ! base64 -d "$GFWLIST_RAW" > "$decoded" 2>/dev/null; then
        base64 -d -i "$GFWLIST_RAW" > "$decoded" 2>/dev/null || true
    fi
    python3 - "$decoded" > "$GFWLIST_FILE" <<'PY'
import re
import sys
from urllib.parse import urlsplit

domain_re = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$")
domains = set()
with open(sys.argv[1], encoding="utf-8", errors="ignore") as source:
    for raw in source:
        line = raw.strip()
        if not line or line[0] in "!@[":
            continue
        if line.startswith("||"):
            domain = line[2:].split("^", 1)[0].split("/", 1)[0]
        elif line.startswith("|http://") or line.startswith("|https://"):
            domain = urlsplit(line[1:]).hostname or ""
        elif line.startswith("*."):
            domain = line[2:].split("/", 1)[0]
        else:
            domain = line.split("/", 1)[0].split("^", 1)[0]
        domain = domain.lstrip(".").removeprefix("www.").rstrip(".")
        if domain_re.match(domain):
            domains.add(domain)
for domain in sorted(domains):
    print(domain)
PY
    rm -f "$decoded"
}

parse_chinalist() {
    sed -n 's#^[[:space:]]*server=/\([^/]*\)/.*#\1#p' "$CHINALIST_RAW" | sort -u > "$CHINALIST_FILE"
}

yaml_upstreams() {
    local input="${1:-}" fallback="${2:-}" mode="${3:-primary}"
    local protocol="${4:-udp}" bootstrap_hint="${5:-}"
    python3 - "$input" "$fallback" "$mode" "$protocol" "$bootstrap_hint" <<'PY'
import ipaddress
import sys
from urllib.parse import urlsplit

items = list(dict.fromkeys(sys.argv[1].replace(",", " ").split()))
fallbacks = sys.argv[2].split()
mode = sys.argv[3]
protocol = sys.argv[4] if len(sys.argv) > 4 else "udp"
bootstrap_hint = sys.argv[5] if len(sys.argv) > 5 else ""

def pick_bootstrap(hint):
    for tok in hint.replace(",", " ").split():
        host = tok.split(":", 1)[0] if "://" not in tok else ""
        try:
            ip = ipaddress.ip_address(host)
            if ip.version == 4:
                return str(ip)
        except ValueError:
            continue
    return "1.1.1.1"

bootstrap = pick_bootstrap(bootstrap_hint)


def urlsplit_host(value):
    return urlsplit(value).hostname or ""
if mode == "primary":
    selected = items[:2] if len(items) >= 2 else (items[:1] if items else fallbacks[:2])
elif mode == "secondary":
    selected = items[2:] if len(items) > 2 else (items[1:] if len(items) > 1 else [next((item for item in fallbacks if item != items[0]), fallbacks[0])] if items else fallbacks[1:])
elif mode == "all":
    # Use all items (for China DNS UDP race).
    selected = items if items else fallbacks
elif mode == "all_tcp":
    # TCP fallback for plain IP resolvers; avoid duplicating DoH/DoT already tried in primary.
    plain = [x for x in (items or fallbacks) if "://" not in x]
    selected = plain if plain else (items or fallbacks)
else:
    selected = items if items else fallbacks
if not selected:
    selected = fallbacks
for item in selected:
    # If it is already a scheme URL, emit as-is; hostname URLs (e.g. a DoH
    # endpoint by domain) additionally need a bootstrap resolver.
    if "://" in item:
        print(f"        - addr: {item}")
        try:
            ipaddress.ip_address(urlsplit_host(item))
        except ValueError:
            print(f"          bootstrap: {bootstrap}")
        continue
    if item.count(":") > 1:
        try:
            ipaddress.ip_address(item)
            item = f"{protocol}://[{item}]:53"
        except ValueError:
            pass
    elif ":" not in item:
        item = f"{protocol}://{item}:53"
    else:
        # Already has host:port, prepend protocol.
        item = f"{protocol}://{item}"
    print(f"        - addr: {item}")
PY
}

render_config() {
    local server_ip remote_dns local_dns cache_size local_concurrent client_match_cidrs
    local remote_primary remote_secondary local_primary local_secondary
    # The merged template loads direct_domains from this file;
    # mosdns FATALs when a referenced file is missing.
    touch "$BASE_DIR/direct-domains.txt"
    server_ip=$(cat "$BASE_DIR/.public_ip" 2>/dev/null || ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]\+\).*/\1/p' | head -n1)
    [[ -n "$server_ip" ]] || server_ip="127.0.0.1"
    remote_dns=$(cat "$BASE_DIR/.remote_dns" 2>/dev/null || printf '%s ' "${DEFAULT_REMOTE_DNS[@]}")
    local_dns=$(cat "$BASE_DIR/.local_dns" 2>/dev/null || printf '%s ' "${DEFAULT_LOCAL_DNS[@]}")
    cache_size=$(cat "$BASE_DIR/.cache_size" 2>/dev/null || echo 100000)
    [[ "$cache_size" =~ ^[0-9]+$ ]] || cache_size=100000
    local_concurrent=4
    [[ "$cache_size" -le 20000 ]] && local_concurrent=2
    client_cidr=$(cat "$BASE_DIR/.client_cidr" 2>/dev/null || echo "172.22.0.0/16")
    # Basic IPv4 CIDR sanity; comma-separated multi-CIDR is rendered as
    # mosdns "client_ip a b c" (OR semantics within one matcher).
    if ! client_match_cidrs="$(FORCE_WIDE_CIDR="${FORCE_WIDE_CIDR:-0}" python3 - "$client_cidr" <<'PY'
import ipaddress
import os
import sys

try:
    raw = sys.argv[1].replace(";", ",").replace(" ", ",")
    force = os.environ.get("FORCE_WIDE_CIDR", "0") == "1"
    out = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        net = ipaddress.ip_network(item, strict=False)
        if net.version != 4 or not (8 <= net.prefixlen <= 32):
            raise ValueError
        if net.prefixlen < 16 and not force:
            raise ValueError
        out.append(str(net))
    if not out:
        raise ValueError
    print(" ".join(dict.fromkeys(out)))
except Exception:
    raise SystemExit(1)
PY
    )"; then
        client_match_cidrs="172.22.0.0/16"
    fi
    # ECS for the China chain (default 139.226.48.0/24; overridable via .ecs,
    # set at install time with PGW_ECS or later with --set-ecs).
    local ecs ecs_host
    ecs=$(cat "$BASE_DIR/.ecs" 2>/dev/null || echo "139.226.48.0/24")
    ecs_host=$(python3 - "$ecs" <<'PY'
import ipaddress
import sys
try:
    value = sys.argv[1].strip()
    if "/" in value:
        net = ipaddress.ip_network(value, strict=False)
        if net.version != 4 or net.prefixlen > 30:
            raise ValueError
        print(net.network_address + 1)
    else:
        ipaddress.ip_address(value)
        print(value)
except (ValueError, TypeError):
    print("139.226.48.1")
PY
)
    remote_primary=$(yaml_upstreams "$remote_dns" "1.1.1.1 8.8.8.8 9.9.9.9" primary udp "$remote_dns")
    remote_secondary=$(yaml_upstreams "$remote_dns" "9.9.9.9 1.0.0.1" secondary udp "$remote_dns")
    local_primary=$(yaml_upstreams "$local_dns" "101.226.4.6 218.30.118.6 180.76.76.76 119.29.29.29" all udp "$remote_dns")
    local_secondary=$(yaml_upstreams "$local_dns" "101.226.4.6 218.30.118.6 180.76.76.76 119.29.29.29" all_tcp tcp "$remote_dns")

    python3 - "$MOSDNS_TEMPLATE" "$MOSDNS_CONF.tmp" "$server_ip" "$cache_size" \
        "$remote_primary" "$remote_secondary" "$local_primary" "$local_secondary" "$ecs_host" \
        "$client_match_cidrs" "$local_concurrent" <<'PY'
import sys

template, output, server_ip, cache_size = sys.argv[1:5]
with open(template, encoding="utf-8") as source:
    content = source.read()
replacements = {
    "__SERVER_IP__": server_ip,
    "__CACHE_SIZE__": cache_size,
    "__REMOTE_PRIMARY_UPSTREAMS__": sys.argv[5],
    "__REMOTE_SECONDARY_UPSTREAMS__": sys.argv[6],
    "__LOCAL_PRIMARY_UPSTREAMS__": sys.argv[7],
    "__LOCAL_SECONDARY_UPSTREAMS__": sys.argv[8],
    "__ECS_HOST__": sys.argv[9],
    "__CLIENT_CIDR__": sys.argv[10],
    "__LOCAL_CONCURRENT__": sys.argv[11],
}
for marker, value in replacements.items():
    content = content.replace(marker, value)
with open(output, "w", encoding="utf-8") as target:
    target.write(content)
PY

    if command -v mosdns >/dev/null 2>&1; then
        local validate_conf validate_log rc=0
        validate_conf=$(mktemp "${BASE_DIR}/config.validate.XXXXXX.yaml")
        validate_log=$(mktemp "${BASE_DIR}/config.validate.XXXXXX.log")
        sed -e 's/"0.0.0.0:53"/"127.0.0.1:0"/g' \
            -e 's/"0.0.0.0:853"/"127.0.0.1:0"/g' \
            -e '/dump_file:/d' \
            -e '/dump_interval:/d' "$MOSDNS_CONF.tmp" > "$validate_conf"
        timeout 2 mosdns start -c "$validate_conf" > "$validate_log" 2>&1 || rc=$?
        if [[ $rc -ne 0 && $rc -ne 124 ]]; then
            cat "$validate_log" >&2
            rm -f "$validate_conf" "$validate_log" "$MOSDNS_CONF.tmp"
            echo "[!] Generated mosdns configuration failed validation; running config unchanged." >&2
            return 1
        fi
        rm -f "$validate_conf" "$validate_log"
    fi
    chmod 0644 "$MOSDNS_CONF.tmp"
    mv -f "$MOSDNS_CONF.tmp" "$MOSDNS_CONF"
}

echo "[$(date)] Starting mosdns rule update..."
mkdir -p "$BASE_DIR"
touch "$GFWLIST_EXTRA_FILE"

# Fetch GFWList and ChinaList concurrently with bounded timeouts.
gfw_ok=0
china_ok=0
wget -q --timeout=20 --tries=2 -O "$GFWLIST_RAW.tmp" "$GFWLIST_URL" 2>/dev/null &
pid_gfw=$!
wget -q --timeout=20 --tries=2 -O "$CHINALIST_RAW.tmp" "$CHINALIST_URL" 2>/dev/null &
pid_china=$!
wait "$pid_gfw" && gfw_ok=1 || true
wait "$pid_china" && china_ok=1 || true

if [[ "$gfw_ok" -eq 1 && -s "$GFWLIST_RAW.tmp" ]]; then
    mv "$GFWLIST_RAW.tmp" "$GFWLIST_RAW"
    parse_gfwlist
else
    rm -f "$GFWLIST_RAW.tmp"
    echo "[!] Failed to download GFWList; keeping the previous domain set" >&2
    touch "$GFWLIST_FILE"
fi
append_local_gfwlist_extras
append_default_rule_domains
sort -u -o "$GFWLIST_FILE" "$GFWLIST_FILE"

if [[ "$china_ok" -eq 1 && -s "$CHINALIST_RAW.tmp" ]]; then
    mv "$CHINALIST_RAW.tmp" "$CHINALIST_RAW"
    parse_chinalist
else
    rm -f "$CHINALIST_RAW.tmp"
    echo "[!] Failed to download ChinaList; keeping the previous domain set" >&2
    touch "$CHINALIST_FILE"
fi

render_config
echo "[OK] mosdns configuration generated and validated"
if systemctl is-active --quiet mosdns; then
    systemctl restart mosdns
else
    systemctl start mosdns
fi
systemctl is-active --quiet mosdns || { echo "[!] mosdns failed after rule update" >&2; exit 1; }
echo "[$(date)] Rule update completed."
