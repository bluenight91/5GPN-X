#!/usr/bin/env bash
# shellcheck disable=SC2016 # Assertions intentionally match literal shell/YAML snippets.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
template="$(cat "${root}/lib/mosdns.yaml.template")"
rules="$(cat "${root}/lib/update-rules.sh")"
install="$(cat "${root}/install.sh" "${root}/lib"/setup-*.sh)"

fail() { echo "$1" >&2; exit 1; }
has() { [[ "$1" == *"$2"* ]] || fail "$3"; }

has "$template" 'client_ip __CLIENT_CIDR__' \
    "mosdns must identify the gateway client network by source address (CIDR placeholder)"
has "$template" 'level: warn' "mosdns log level must default to warn"
has "$template" 'concurrent: __LOCAL_CONCURRENT__' \
    "China DNS forward concurrency must be rendered from cache/memory policy"
has "$rules" '__CLIENT_CIDR__' \
    "update-rules must substitute the configured client CIDR into mosdns"
has "$rules" 'client_match_cidrs' \
    "update-rules must expand comma-separated client CIDRs for mosdns"
has "$rules" 'FORCE_WIDE_CIDR' \
    "update-rules must gate wide client CIDRs"
has "$rules" 'echo 100000' \
    "update-rules default cache fallback must be 100000"
has "$rules" 'local_concurrent=2' \
    "update-rules must reduce China DNS concurrency for low cache"
has "$rules" '.client_cidr' \
    "update-rules must read /etc/mosdns/.client_cidr"
has "$template" 'exec: goto private_client' \
    "gateway client networks must enter the synthetic proxy policy"
has "$template" 'exec: goto public_client' \
    "non-private clients must enter the public resolution policy"
has "$template" 'exec: goto remote_resolve' \
    "public client non-ChinaList domains must use remote resolve"
has "$template" 'exec: reject 0' \
    "AAAA queries must be globally rejected (IPv4-only policy)"
has "$template" 'exec: black_hole __SERVER_IP__' \
    "private overseas A queries must resolve to the gateway"
has "$template" 'qname $direct_domains' \
    "private clients must honour the DNS direct-resolve bypass list"
has "$template" 'direct-domains.txt' \
    "direct-domains file must be wired into the mosdns domain set"
[[ "$(grep -c 'exec: accept' "${root}/lib/mosdns.yaml.template")" -ge 2 ]] \
    || fail "sequence responses must terminate before normal forwarding"
has "$template" 'qname $china_domains' \
    "ChinaList domains must retain domestic resolution"

# ChinaList must run before direct-domains bypass, which must run before default spoof.
china_line=$(grep -n 'qname \$china_domains' "${root}/lib/mosdns.yaml.template" | head -n1 | cut -d: -f1)
direct_line=$(grep -n 'qname \$direct_domains' "${root}/lib/mosdns.yaml.template" | head -n1 | cut -d: -f1)
spoof_line=$(grep -n 'exec: black_hole __SERVER_IP__' "${root}/lib/mosdns.yaml.template" | tail -n1 | cut -d: -f1)
[[ "$china_line" -lt "$direct_line" ]] || fail "ChinaList matching must run before direct-domains bypass"
[[ "$direct_line" -lt "$spoof_line" ]] || fail "direct-domains bypass must run before default private A spoofing"

[[ "$(grep -c 'type: fallback' "${root}/lib/mosdns.yaml.template")" -ge 2 ]] \
    || fail "remote and local DNS paths must have fallback plugins"
[[ "$(grep -c 'always_standby: false' "${root}/lib/mosdns.yaml.template")" -ge 2 ]] \
    || fail "fallback paths must trigger lazily on threshold instead of shotgunning all tiers"
has "$template" 'qtype 65 64' "private proxied domains must suppress HTTPS/SVCB RRs to prevent ECH/stall"
has "$template" 'lazy_cache_ttl: 86400' "mosdns cache must use 24h stale-while-revalidate"
has "$template" 'dump_file:' "mosdns cache must persist across restarts"
has "$template" 'primary: remote_primary' "remote fallback primary is missing"
has "$template" 'secondary: remote_secondary' "remote fallback secondary is missing"
has "$template" 'primary: local_udp_tcp_fallback' "China DNS two-tier fallback is missing"
has "$template" 'secondary: local_overseas_fallback' "China DNS overseas fallback is missing"
has "$template" 'threshold: 150' "China DNS UDP->TCP threshold must be 150ms"
has "$template" '22.22.22.22' "overseas fallback must include 22.22.22.22"

has "$template" 'type: udp_server' "UDP/53 listener is missing"
[[ "$(grep -c 'type: tcp_server' "${root}/lib/mosdns.yaml.template")" -eq 2 ]] \
    || fail "TCP/53 and DoT/853 listeners must both be configured"
has "$template" 'cert: /etc/mosdns/certs/fullchain.pem' "DoT certificate is missing"

has "$rules" 'mode == "primary"' "upstream renderer must split primary and fallback servers"
has "$rules" 'DEFAULT_REMOTE_DNS=("1.1.1.1" "8.8.8.8" "9.9.9.9")' \
    "international DNS must use the 3-server overseas pool"
has "$rules" 'DEFAULT_LOCAL_DNS=("101.226.4.6" "218.30.118.6" "180.76.76.76" "119.29.29.29")' \
    "domestic DNS must use the 4-server China race pool"
has "$rules" 'next((item for item in fallbacks if item != items[0])' \
    "a single configured resolver must still get an independent fallback"
has "$rules" 'timeout 2 mosdns start -c "$validate_conf"' "generated mosdns config must be validated"
has "$rules" 'rc -ne 124' "successful timeout-based validation must be accepted"
has "$rules" 'mv -f "$MOSDNS_CONF.tmp" "$MOSDNS_CONF"' \
    "validated config must be installed atomically"

has "$install" 'MOSDNS_VERSION_DEFAULT="5.3.4"' "mosdns release must be pinned"
has "$install" 'ExecStart=/usr/local/bin/mosdns start -c /etc/mosdns/config.yaml' \
    "systemd must start mosdns with the generated config"
has "$install" 'systemctl disable --now dnsdist.service' \
    "migration must disable the replaced dnsdist service"
[[ "$install" != *'install_china_dns_race_proxy()'* ]] \
    || fail "mosdns fallback should replace the extra China DNS race service"

echo "mosdns source routing and fallback policy OK"
