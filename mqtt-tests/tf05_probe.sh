#!/usr/bin/env bash
# TF05 - legitimer Sensor (mqtt-sensor .30): jede Sekunde ein Publish mit QoS 1,
# Rückgabewert (rc) und Dauer (ms) protokollieren.
# Aufruf: tf05_probe.sh <Logdatei> [311|5] [base|hard]
LOG=${1:-/vagrant/tf05_latency.txt}; V=${2:-311}; MODE=${3:-base}
OPT=(-h 192.168.56.40 -q 1 -t factory/line1/temp -m 22.5)
[ "$V" = 5 ] && OPT+=(-V 5)                      # ohne -V: MQTT 3.1.1
[ "$MODE" = hard ] && OPT+=(-p 8883 --cafile /vagrant/mqtt-hardening/ca.crt -u sensor01 -P Sens0rPass01)
while true; do
  s=$(date +%s%3N); mosquitto_pub "${OPT[@]}" >/dev/null 2>&1; rc=$?
  echo "$(date -u +%T) rc=$rc ms=$(( $(date +%s%3N) - s ))"; sleep 1
done | tee "$LOG"
