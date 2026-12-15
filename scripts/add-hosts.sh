#!/bin/sh
# Points the Quayside lab hostnames at this computer. Asks for your password (sudo).
DOMAIN="${1:-quayside.test}"
LINE="127.0.0.1 portal.$DOMAIN sso.$DOMAIN id.$DOMAIN app.$DOMAIN api.$DOMAIN legacy.$DOMAIN # quayside-cos-lab"
if grep -q "# quayside-cos-lab" /etc/hosts; then
  echo "Lab hostnames are already in /etc/hosts:"; grep "# quayside-cos-lab" /etc/hosts; exit 0
fi
echo "$LINE" | sudo tee -a /etc/hosts >/dev/null && echo "Added: $LINE"
# Flush the macOS DNS cache so the names work straight away.
if command -v dscacheutil >/dev/null 2>&1; then sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder 2>/dev/null; fi
