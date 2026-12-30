# IIoT-Sicherheitslabor: MQTT und OPC UA

Reproduzierbares Labor zur Sicherheitsanalyse von MQTT und OPC UA im industriellen IoT. Begleitmaterial zur Bachelorarbeit „Sicherheitsanalyse von MQTT und OPC UA“ (Hochschule Stralsund).

Das Labor stellt beide Protokolle zuerst in einer bewusst unsicheren Baseline und anschließend in einer gehärteten Konfiguration bereit. Die Konfigurationen werden über das Vagrantfile automatisch eingerichtet. Die Testfälle TF01–TF04 und TF06–TF08 wurden mit Standardwerkzeugen (mosquitto_pub/mosquitto_sub, Wireshark, UaExpert) durchgeführt; für TF05, TF09 und TF10 liegen Skripte bei.

## Aufbau

| VM | IP | Rolle |
|----|----|-------|
| broker | 192.168.56.40 | Mosquitto (MQTT) + asyncua (OPC UA, Port 4840) |
| mqtt-sensor | 192.168.56.30 | MQTT-Publisher |
| opcua-sensor | 192.168.56.31 | OPC-UA-Client |
| attacker | 192.168.56.20 | Kali Linux, Angriffe und Mitschnitt (Wireshark) |

Host-only-Netz: 192.168.56.0/24. Der Projektordner ist in allen VMs unter `/vagrant` eingebunden.

## Voraussetzungen

- VirtualBox
- Vagrant
- Auf der Kali-VM manuell: UaExpert (TF06–TF08) und die Python-Bibliothek asyncua (TF09, TF10)

## Schnellstart

```
vagrant up
```

Danach läuft die Baseline. Umschalten zwischen Baseline und gehärteter Konfiguration:

```
vagrant provision broker --provision-with harden            # MQTT: TLS 8883, Authentifizierung, ACL, max_connections 20
vagrant provision broker --provision-with unharden          # MQTT: zurück zur Baseline (1883, anonym)
vagrant provision broker --provision-with harden-opcua      # OPC UA: Basic256Sha256/SignAndEncrypt, Benutzer-Login, Rollen
vagrant provision opcua-sensor --provision-with harden-opcua
vagrant provision broker --provision-with unharden-opcua    # OPC UA: zurück zur Baseline (None, anonym)
vagrant provision opcua-sensor --provision-with unharden-opcua
vagrant provision broker --provision-with sbom              # SBOM und Schwachstellenabgleich
```

## Zertifikate

- **MQTT:** `harden` erzeugt beim ersten Aufruf eine eigene CA (Lab-MQTT-CA) und ein Serverzertifikat für 192.168.56.40 und legt die öffentliche `ca.crt` in `mqtt-hardening/` ab. Clients prüfen den Broker damit über `--cafile /vagrant/mqtt-hardening/ca.crt`.
- **OPC UA:** `harden-opcua` erzeugt das Serverzertifikat und legt die öffentliche `server.der` in `opcua-hardening/` ab. Das Clientzertifikat des Sensors wird auf der Sensor-VM erzeugt.
- **Angreifer (TF10, gehärtet):** Das Clientzertifikat des Angreifers wird auf Kali erzeugt:

```
mkdir -p /tmp/atk && cd /tmp/atk && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout client_key.pem -out client.pem -subj "/CN=attacker" -addext "subjectAltName=URI:urn:lab:opcua:attacker" -addext "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment" -addext "extendedKeyUsage=clientAuth" && openssl x509 -in client.pem -outform der -out client.der && cd ~
```

Private Schlüssel werden in den VMs erzeugt und sind nicht im Repository enthalten.

## Verfügbarkeitstests (TF05, TF10)

**TF05 (MQTT):**

```
# mqtt-sensor: Latenzmessung (Version 311 oder 5, Modus base oder hard)
bash /vagrant/mqtt-tests/tf05_probe.sh /vagrant/tf05_latency.txt 5 hard
# Kali: 300 Verbindungen für 60 Sekunden
bash /vagrant/mqtt-tests/tf05_flood.sh 300 60 5 hard
```

**TF10 (OPC UA):**

```
# broker: Monitor
bash /vagrant/opcua-tests/tf10_monitor.sh /vagrant/tf10_broker.txt
# opcua-sensor: Latenzmessung (gehärtet: sudo HARD=1 ...)
python3 /vagrant/opcua-tests/tf10_probe.py /vagrant/tf10_latency.txt
# Kali: 1100 Sitzungen für 60 Sekunden (gehärtet: HARD=1 ...)
ulimit -n 4096; python3 /vagrant/opcua-tests/tf10_flood.py 1100 60
```

Vor jedem Lauf den Sensor etwa eine Minute ohne Angriff messen lassen und nach `FLOOD-ENDE` noch eine Minute weiterlaufen lassen.

## Rohdaten

`logs/` enthält die Messdaten der Verfügbarkeitstests: Latenzmessungen der legitimen Clients (`*latency*`), Broker-Monitor (`tf10_broker_*`), Ausgaben des Angreiferskripts (`tf10_flood_*`), Mosquitto-Logs (`*mosquitto*`) und System-Journale (`*journal*`).

| Dateien | Test | Hinweis |
|---|---|---|
| `tf05_rerun_*` | TF05, MQTT 3.1.1, Baseline und gehärtet | |
| `tf05_mqtt5_*` | TF05, MQTT 5, Baseline und gehärtet | |
| `tf10_*_baseline.txt`, `tf10_*_hardened.txt` | TF10, 300 Sitzungen | |
| `tf10_*_baseline_1100_run1/2` | TF10 Baseline, 1100 Sitzungen | |
| `tf10_*_hardened_1100.txt` (Lauf 1), `*_run3` | TF10 gehärtet, 1100 Sitzungen | Angreiferskript vorzeitig abgebrochen, nicht ausgewertet |
| `tf10_*_hardened_1100_run2`, `*_run4` | TF10 gehärtet, 1100 Sitzungen | ausgewertet; Lauf 4 nach Korrektur der Fehlerbehandlung in `tf10_flood.py` |

Die Läufe mit MQTT 3.1.1 und die TF10-Läufe mit 300 Sitzungen wurden mit gleichwertigen Mess- und Monitorskripten direkt auf den VMs durchgeführt; `tf05_probe.sh`, `tf05_flood.sh` und `tf10_monitor.sh` geben diese Abläufe wieder.

## Inhalt

- `Vagrantfile`: vollständige Labordefinition inkl. Provisionierung (Baseline und Härtung).
- `mqtt-tests/`: Skripte für TF05: `tf05_probe.sh` (Latenzmessung), `tf05_flood.sh` (Verbindungsüberlastung).
- `opcua-tests/`: Skripte für die OPC-UA-Testfälle: `tf09_replay.py` (Replay), `tf10_flood.py` / `tf10_probe.py` / `tf10_monitor.sh` (Session-Flooding und Verfügbarkeitsmessung), `annotate.py` (Hilfsskript für Screenshots).
- `mqtt-hardening/`, `opcua-hardening/`: öffentliche Zertifikate der gehärteten Konfiguration.
- `sbom/`: Software Bill of Materials (CycloneDX) des Brokers sowie die Grype-Schwachstellenberichte.
- `logs/`: Rohdaten der Verfügbarkeitstests (siehe oben).

## Hinweis

Die Baseline ist absichtlich unsicher (Klartext, anonymer Zugriff) und ausschließlich für den Betrieb in diesem isolierten Host-only-Labor bestimmt. Die im Vagrantfile und in den Skripten hinterlegten Zugangsdaten sind reine Labor-Testwerte.
