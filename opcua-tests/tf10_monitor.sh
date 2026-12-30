#!/usr/bin/env bash
# TF10 - Monitor auf dem Broker (.40): pro Sekunde Speicher (rss, KB), CPU (%) und
# offene TCP-Verbindungen auf Port 4840 des OPC-UA-Servers.
# Aufruf: tf10_monitor.sh <Logdatei>
LOG=${1:-/vagrant/tf10_broker.txt}; P=$(systemctl show -p MainPID --value opcua)
while true; do
  echo "$(date -u +%T) rss=$(ps -o rss= -p $P | tr -d ' ') cpu=$(ps -o %cpu= -p $P) conns=$(ss -Htn state established '( sport = :4840 )' | wc -l)"
  sleep 1
done | tee "$LOG"
