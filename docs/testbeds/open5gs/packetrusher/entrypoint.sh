#!/bin/sh
# Docker gives a container one address per network. PacketRusher runs extra gNBs
# (handover targets) on the next N2/N3 addresses, so add them to eth0 first.
set -e

PRIMARY=$(ip -4 -o addr show dev eth0 | awk '{print $4; exit}')
for addr in ${EXTRA_GNB_ADDRESSES}; do
  ip addr replace "${addr}" dev eth0
done

exec /packetrusher/packetrusher --config /packetrusher/config/config.yml "$@"
