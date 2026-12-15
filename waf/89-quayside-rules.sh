#!/bin/sh
# Writes the lab's WAF exceptions before the Core Rule Set loads.
#   WAF_BYPASS_HEADER / WAF_BYPASS_SECRET  a request with this header and value skips the WAF
#   WAF_ALLOW_IPS                          comma-separated IPs or CIDRs that skip the WAF
set -eu
OUT=/opt/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
HEADER="${WAF_BYPASS_HEADER:-X-Quayside-Scan}"
{
  echo "# Generated at container start by 89-quayside-rules.sh"
  echo "SecAuditLogFileMode 0644"
  if [ -n "${WAF_BYPASS_SECRET:-}" ]; then
    echo "SecRule REQUEST_HEADERS:${HEADER} \"@streq ${WAF_BYPASS_SECRET}\" \"id:1001,phase:1,pass,nolog,ctl:ruleEngine=Off\""
  fi
  if [ -n "${WAF_ALLOW_IPS:-}" ]; then
    echo "SecRule REMOTE_ADDR \"@ipMatch $(echo "${WAF_ALLOW_IPS}" | tr -d ' ')\" \"id:1002,phase:1,pass,nolog,ctl:ruleEngine=Off\""
  fi
} > "$OUT"
echo "quayside: WAF engine=${MODSEC_RULE_ENGINE:-On} bypass header=${HEADER} secret set=$([ -n "${WAF_BYPASS_SECRET:-}" ] && echo yes || echo no) allow_ips=${WAF_ALLOW_IPS:-none}"
cat "$OUT"
