#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
. "$SCRIPT_DIR/scs-phase2-common.sh"
assert_trusted_inputs

require_cmd "$SCS_DOCKER_BIN"
require_cmd nft
require_cmd ip

ensure_network() {
  if ! "$SCS_DOCKER_BIN" network inspect "$SCS_NETWORK_NAME" >/dev/null 2>&1; then
    log "network_missing name=$SCS_NETWORK_NAME creating_via_compose_no_start"
    docker_compose up --no-start --no-build sandbox sandbox_proxy management >/dev/null
  fi
  "$SCS_DOCKER_BIN" network inspect "$SCS_NETWORK_NAME" >/dev/null 2>&1 || die "protected network unavailable: $SCS_NETWORK_NAME"
}

main() {
  ensure_runtime_layout
  ensure_network
  local bridge
  bridge="$(resolve_bridge "$SCS_NETWORK_NAME")"
  [ -n "$bridge" ] || die "unable to resolve bridge for $SCS_NETWORK_NAME"
  ip link show "$bridge" >/dev/null 2>&1 || die "resolved bridge missing: $bridge"

  # Idempotent/atomic: manage only our table in one nft transaction. Do not flush global ruleset.
  tmp_nft="$(mktemp)"
  if nft list table inet "$SCS_NFT_TABLE" >/dev/null 2>&1; then
    printf 'delete table inet %s\n' "$SCS_NFT_TABLE" >"$tmp_nft"
  else
    : >"$tmp_nft"
  fi
  cat >>"$tmp_nft" <<NFT
table inet $SCS_NFT_TABLE {
  # Preserve existing network isolation controls (sandbox egress blocked).
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "$bridge" oifname != "$bridge" counter drop comment "scs sandbox egress blocked"
    iifname "$bridge" oifname "$bridge" counter accept comment "scs sandbox intra-bridge"
  }

  # Verified host protection: drop traffic arriving on the host from the sandbox internal bridge.
  chain sandbox_host_input {
    type filter hook input priority -10; policy accept;
    iifname "$bridge" counter drop comment "scs sandbox host-input blocked"
  }
}
NFT
  # Validate proposed ruleset before applying.
  nft -c -f "$tmp_nft" || { rm -f "$tmp_nft"; die "firewall ruleset validation failed"; }
  nft -f "$tmp_nft"
  rm -f "$tmp_nft"

  nft list table inet "$SCS_NFT_TABLE" >/dev/null 2>&1 || die "firewall table missing after apply"
  nft list chain inet "$SCS_NFT_TABLE" forward | grep -q "iifname \"$bridge\"" || die "firewall forward rule missing for bridge $bridge"
  nft list chain inet "$SCS_NFT_TABLE" sandbox_host_input | grep -q "hook input" || die "firewall input hook missing for bridge $bridge"
  nft list chain inet "$SCS_NFT_TABLE" sandbox_host_input | grep -Eq "priority .*-[[:space:]]*10|priority -10" || die "firewall input priority missing for bridge $bridge"
  nft list chain inet "$SCS_NFT_TABLE" sandbox_host_input | grep -q "iifname \"$bridge\".*drop" || die "firewall host-input drop rule missing for bridge $bridge"
  log "firewall_ok table=$SCS_NFT_TABLE network=$SCS_NETWORK_NAME bridge=$bridge"
}

main "$@"
