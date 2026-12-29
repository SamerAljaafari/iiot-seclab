# IIoT-Sicherheitslabor: MQTT und OPC UA

Reproduzierbares Labor zur Sicherheitsanalyse von MQTT und OPC UA im industriellen IoT. Begleitmaterial zur Bachelorarbeit „Sicherheitsanalyse von MQTT und OPC UA" (Hochschule Stralsund).

Das Labor stellt beide Protokolle zuerst in einer bewusst unsicheren Baseline und anschließend in einer gehärteten Konfiguration bereit und automatisiert die Testfälle TF01–TF10.

## Aufbau

| VM | IP | Rolle |
|----|----|-------|
| broker | 192.168.56.40 | Mosquitto (MQTT) + asyncua (OPC UA, Port 4840) |
| mqtt-sensor | 192.168.56.30 | MQTT-Publisher |
| opcua-sensor | 192.168.56.31 | OPC-UA-Client |
| attacker | 192.168.56.20 | Kali Linux, Angriffe und Mitschnitt (Wireshark) |

Host-only-Netz: 192.168.56.0/24.

## Voraussetzungen

- VirtualBox
- Vagrant

## Schnellstart

```
vagrant up
```

Das Vagrantfile erzeugt alle VMs, installiert Mosquitto und den asyncua-OPC-UA-Server und richtet sowohl die Baseline als auch die gehärtete Konfiguration (TLS, Authentifizierung, ACL bzw. SignAndEncrypt und Rollen) ein.

## Inhalt

- `Vagrantfile` — vollständige Labordefinition inkl. Provisionierung (Baseline und Härtung).
- `opcua-tests/` — Skripte für die OPC-UA-Testfälle: `tf09_replay.py` (Replay), `tf10_flood.py` / `tf10_probe.py` (Session-Flooding und Verfügbarkeitsmessung), `annotate.py` (Hilfsskript für Screenshots).
- `mqtt-hardening/`, `opcua-hardening/` — öffentliche Zertifikate der gehärteten Konfiguration.
- `sbom/` — Software Bill of Materials (CycloneDX) des Brokers sowie die Grype-Schwachstellenberichte.

## Hinweis

Die Baseline ist absichtlich unsicher (Klartext, anonymer Zugriff) und ausschließlich für den Betrieb in diesem isolierten Host-only-Labor bestimmt. Die im Vagrantfile hinterlegten Zugangsdaten sind reine Labor-Testwerte.
