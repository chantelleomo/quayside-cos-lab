#!/bin/sh
# Removes the Quayside lab hostnames from /etc/hosts.
sudo sed -i.bak '/# quayside-cos-lab/d' /etc/hosts && echo "Removed lab hostnames (backup at /etc/hosts.bak)."
