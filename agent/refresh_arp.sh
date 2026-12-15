#!/bin/bash
# Keep local ARP table cache updated for DrishtiNet device discovery
while true; do
  arp -n -a > /tmp/drishti_arp.cache 2>/dev/null
  sleep 4
done
