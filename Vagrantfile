# -*- mode: ruby -*-
# Thesis lab: MQTT + OPC UA security analysis
#   broker       : Ubuntu 22.04, Mosquitto (MQTT) + Python OPC UA server -> 192.168.56.40
#   mqtt-sensor  : Ubuntu, legitimate MQTT publisher (the MQTT "device")  -> 192.168.56.30
#   opcua-sensor : Ubuntu, legitimate OPC UA client (the OPC UA "device") -> 192.168.56.31
#   attacker     : Kali, attacks + passive sniffing (promiscuous)         -> 192.168.56.20
# Private network 192.168.56.0/24 is VM<->VM only (nic1 NAT gives internet).

Vagrant.configure("2") do |config|

  # ===== Broker: MQTT + OPC UA (the target) =====
  config.vm.define "broker" do |broker|
    broker.vm.box = "ubuntu/jammy64"
    broker.vm.hostname = "broker"
    broker.vm.network "private_network", ip: "192.168.56.40"

    broker.vm.provider "virtualbox" do |vb|
      vb.gui    = false
      vb.memory = 2048
      vb.cpus   = 2
      vb.name   = "thesis-broker"
    end

    # Install Mosquitto (insecure defaults on purpose) + a Python OPC UA server.
    broker.vm.provision "shell", inline: <<-SHELL
      set -e
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y mosquitto mosquitto-clients python3-pip

      # Mosquitto: listen on all interfaces, allow anonymous (baseline = insecure)
      cat >/etc/mosquitto/conf.d/lab.conf <<'CONF'
listener 1883 0.0.0.0
allow_anonymous true
CONF
      systemctl enable mosquitto
      systemctl restart mosquitto

      # OPC UA server (asyncua) as a background service on tcp/4840
      pip3 install "asyncua==1.1.5"
      cat >/opt/opcua_server.py <<'PY'
import asyncio
from asyncua import Server, ua

async def main():
    server = Server()
    await server.init()
    server.set_endpoint("opc.tcp://0.0.0.0:4840/lab/")
    server.set_server_name("Lab OPC UA Server (insecure baseline)")
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])  # baseline = None only
    idx = await server.register_namespace("lab")
    obj = await server.nodes.objects.add_object(idx, "Machine")
    temp = await obj.add_variable(idx, "Temperature", 20.0)
    await temp.set_writable()           # writable on purpose (baseline = insecure)
    async with server:
        while True:
            await asyncio.sleep(1)

asyncio.run(main())
PY
      cat >/etc/systemd/system/opcua.service <<'UNIT'
[Unit]
Description=Lab OPC UA server
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/opcua_server.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
      systemctl daemon-reload
      systemctl enable opcua
      systemctl start opcua
      echo "broker ready: MQTT tcp/1883, OPC UA tcp/4840"
    SHELL

    # ===== Gehärtete Gegenprobe (nur auf Abruf) =====
    # vagrant provision broker --provision-with harden    -> TLS 8883, Auth, ACL, max_connections
    # vagrant provision broker --provision-with unharden  -> zurück zur Baseline (1883, anonym)
    broker.vm.provision "harden", type: "shell", run: "never", inline: <<-'SHELL'
      set -e
      D=/etc/mosquitto
      mkdir -p $D/certs && cd $D/certs
      # CA + Server-Zertifikat nur einmal erzeugen (ca.crt der Clients bleibt gültig)
      if [ ! -f ca.crt ]; then
        openssl req -x509 -new -nodes -newkey rsa:2048 -days 365 \
          -keyout ca.key -out ca.crt -subj "/CN=Lab-MQTT-CA"
        openssl req -new -nodes -newkey rsa:2048 \
          -keyout server.key -out server.csr -subj "/CN=192.168.56.40"
        echo "subjectAltName=IP:192.168.56.40" > san.ext
        openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
          -days 365 -extfile san.ext -out server.crt
      fi
      chmod 600 ca.key server.key
      chown mosquitto:mosquitto server.key

      # Benutzer (Laborpasswörter, nur zur Reproduzierbarkeit hier im Klartext)
      : > $D/passwd
      mosquitto_passwd -b $D/passwd sensor01  Sens0rPass01
      mosquitto_passwd -b $D/passwd sensor02  Sens0rPass02
      mosquitto_passwd -b $D/passwd leitstand Leit5tandPass

      # ACL: jeder Benutzer nur sein Topic, keine Wildcards
      cat >$D/acl <<'ACL'
user sensor01
topic write factory/line1/temp

user sensor02
topic write factory/line2/temp

user leitstand
topic read factory/line1/temp
topic read factory/line2/temp
topic write factory/line1/cmd
ACL
      chown mosquitto:mosquitto $D/passwd $D/acl
      chmod 600 $D/passwd $D/acl

      # Gehärtete Broker-Konfiguration ersetzt die Baseline
      cat >$D/conf.d/lab.conf <<'CONF'
# GEHAERTET (Gegenprobe) - Baseline: vagrant provision broker --provision-with unharden
listener 8883 0.0.0.0
max_connections 20
cafile   /etc/mosquitto/certs/ca.crt
certfile /etc/mosquitto/certs/server.crt
keyfile  /etc/mosquitto/certs/server.key
tls_version tlsv1.2
allow_anonymous false
password_file /etc/mosquitto/passwd
acl_file /etc/mosquitto/acl
CONF

      # ca.crt (öffentlich) für Sensor/Kali in den Projektordner legen
      if mountpoint -q /vagrant; then
        mkdir -p /vagrant/mqtt-hardening && cp ca.crt /vagrant/mqtt-hardening/
      else
        echo "WARN: /vagrant nicht gemountet - ca.crt manuell kopieren"
      fi

      systemctl restart mosquitto
      systemctl is-active mosquitto
      ss -ltn | grep -E ':1883|:8883' || true
      echo "broker HARDENED: nur MQTT/TLS tcp/8883"
    SHELL

    broker.vm.provision "unharden", type: "shell", run: "never", inline: <<-'SHELL'
      cat >/etc/mosquitto/conf.d/lab.conf <<'CONF'
listener 1883 0.0.0.0
allow_anonymous true
CONF
      systemctl restart mosquitto
      systemctl is-active mosquitto
      ss -ltn | grep -E ':1883|:8883' || true
      echo "broker BASELINE: MQTT tcp/1883, anonym, Klartext"
    SHELL

    # ===== OPC UA: Gehärtete Gegenprobe (nur auf Abruf) =====
    # vagrant provision broker --provision-with harden-opcua    -> nur Basic256Sha256/SignAndEncrypt, Benutzer-Login, Rollen
    # vagrant provision broker --provision-with unharden-opcua  -> zurück zur OPC-UA-Baseline (None, anonym)
    broker.vm.provision "harden-opcua", type: "shell", run: "never", inline: <<-'SHELL'
      set -e
      D=/etc/opcua && mkdir -p $D && cd $D
      # Server-Zertifikat nur einmal erzeugen (Application-URI muss mit dem Server übereinstimmen)
      if [ ! -f server.der ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
          -keyout server_key.pem -out server.pem -subj "/CN=Lab OPC UA Server" \
          -addext "subjectAltName=URI:urn:lab:opcua:server,IP:192.168.56.40" \
          -addext "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign" \
          -addext "extendedKeyUsage=serverAuth,clientAuth"
        openssl x509 -in server.pem -outform der -out server.der
      fi
      chmod 600 server_key.pem

      cat >/opt/opcua_server_hardened.py <<'PY'
import asyncio
from asyncua import Server, ua
from asyncua.server.users import User, UserRole
from asyncua.crypto.permission_rules import SimpleRoleRuleset

# Laborpasswörter, nur zur Reproduzierbarkeit hier im Klartext
# Admin = darf schreiben (Sensor), User = nur lesen (Leitstand)
USERS = {
    "sensor":    ("Sens0rPass",    UserRole.Admin),
    "leitstand": ("Leit5tandPass", UserRole.User),
}

class UserManager:
    def get_user(self, iserver, username=None, password=None, certificate=None):
        entry = USERS.get(username)
        if entry and password == entry[0]:
            return User(role=entry[1], name=username)
        return None                     # anonym oder falsches Passwort -> abgelehnt

async def main():
    server = Server(user_manager=UserManager())
    await server.init()
    server.set_endpoint("opc.tcp://0.0.0.0:4840/lab/")
    server.set_server_name("Lab OPC UA Server (hardened)")
    await server.set_application_uri("urn:lab:opcua:server")
    # FR4/FR3: nur verschlüsselt und signiert; FR2: Rollen bestimmen Lesen/Schreiben
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt],
                               permission_ruleset=SimpleRoleRuleset())
    server.set_security_IDs(["Username"])   # FR1: kein anonymer Login
    await server.load_certificate("/etc/opcua/server.der")
    await server.load_private_key("/etc/opcua/server_key.pem")
    idx = await server.register_namespace("lab")
    obj = await server.nodes.objects.add_object(idx, "Machine")
    temp = await obj.add_variable(idx, "Temperature", 20.0)
    await temp.set_writable()           # Schreibrecht nur noch über die Rolle (Admin)
    async with server:
        while True:
            await asyncio.sleep(1)

asyncio.run(main())
PY

      # Baseline-Skript bleibt unverändert; ein systemd-Drop-in schaltet auf die gehärtete Version um
      mkdir -p /etc/systemd/system/opcua.service.d
      cat >/etc/systemd/system/opcua.service.d/hardened.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/opcua_server_hardened.py
UNIT
      systemctl daemon-reload
      systemctl restart opcua
      sleep 3
      systemctl is-active opcua
      ss -ltn | grep ':4840' || true

      # Server-Zertifikat (öffentlich) für die Dokumentation in den Projektordner legen
      if mountpoint -q /vagrant; then
        mkdir -p /vagrant/opcua-hardening && cp server.der /vagrant/opcua-hardening/
      fi
      echo "broker OPC UA HARDENED: Basic256Sha256/SignAndEncrypt, Benutzer-Login, Rollen"
    SHELL

    broker.vm.provision "unharden-opcua", type: "shell", run: "never", inline: <<-'SHELL'
      rm -f /etc/systemd/system/opcua.service.d/hardened.conf
      systemctl daemon-reload
      systemctl restart opcua
      sleep 3
      systemctl is-active opcua
      echo "broker OPC UA BASELINE: SecurityMode None, anonym, Knoten für alle beschreibbar"
    SHELL

    # ===== SBOM + Schwachstellenabgleich der Broker-VM (nur auf Abruf) =====
    # vagrant provision broker --provision-with sbom
    # Ergebnis im Projektordner: sbom/  (SBOM als CycloneDX-JSON, Grype-Ergebnis, Werkzeugversionen)
    # Feste Werkzeugversionen fuer Reproduzierbarkeit (erster Lauf 25.12.2026: Syft v1.58.0, Grype v0.124.0)
    broker.vm.provision "sbom", type: "shell", run: "never",
      env: { "SYFT_VERSION" => "v1.58.0", "GRYPE_VERSION" => "v0.124.0" }, inline: <<-'SHELL'
      set -e
      T=/opt/sbom-tools          # Werkzeuge ausserhalb des Scanbereichs
      OUT=/vagrant/sbom          # Ausgabe in den Projektordner
      mkdir -p $T $OUT

      # 1) Syft (SBOM) und Grype (CVE-Abgleich) installieren
      curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh  | sh -s -- -b $T $SYFT_VERSION
      curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b $T $GRYPE_VERSION

      # 2) SBOM des Dateisystems erzeugen; Werkzeuge, Projektordner und virtuelle Dateisysteme ausgeschlossen
      set -f                     # keine Shell-Glob-Erweiterung der Ausschlussmuster
      EXCL="--exclude ./opt/sbom-tools/** --exclude ./vagrant/** --exclude ./proc/** --exclude ./sys/** --exclude ./dev/** --exclude ./run/** --exclude ./tmp/** --exclude ./home/vagrant/** --exclude ./snap/**"
      SRC="--source-name lab-iiot-edge-broker --source-version 1.0"
      if ! $T/syft scan dir:/ $EXCL $SRC -o cyclonedx-json@1.6=$OUT/broker-sbom.cdx.json; then
        echo "WARN: CycloneDX 1.6 nicht unterstuetzt - Standardversion von Syft wird verwendet"
        $T/syft scan dir:/ $EXCL $SRC -o cyclonedx-json=$OUT/broker-sbom.cdx.json
      fi

      # 3) SBOM gegen bekannte Schwachstellen abgleichen
      $T/grype sbom:$OUT/broker-sbom.cdx.json -o table > $OUT/grype-result.txt || true
      # Auszug fuer die Kernkomponenten des Produkts (JSON-Ausgabe entfaellt: zu wenig RAM in der VM)
      head -1 $OUT/grype-result.txt > $OUT/grype-core.txt
      grep -E "^(mosquitto|libmosquitto1|libssl3|openssl|asyncua|cryptography|python3\.10|libpython3\.10) " $OUT/grype-result.txt >> $OUT/grype-core.txt || true
      rm -f $OUT/grype-result.json

      # 4) Protokoll: Datum, Werkzeugversionen, Stand der Schwachstellendatenbank, Kernkomponenten
      {
        echo "Datum (UTC): $(date -u +%FT%TZ)"
        echo "== syft version";  $T/syft version
        echo "== grype version"; $T/grype version
        echo "== grype db status"; $T/grype db status || true
        echo "== Kernkomponenten (dpkg)"
        dpkg-query -W -f='${Package} ${Version}\n' mosquitto libssl3 openssl python3 2>/dev/null || true
        echo "== asyncua (pip)"; pip3 show asyncua 2>/dev/null | grep -E '^(Name|Version)' || true
      } > $OUT/tool-versions.txt 2>&1

      echo "SBOM fertig: $(python3 -c "import json;print(len(json.load(open('$OUT/broker-sbom.cdx.json'))['components']))") Komponenten"
      echo "Grype: $(($(wc -l < $OUT/grype-result.txt) - 1)) Treffer gesamt, $(($(wc -l < $OUT/grype-core.txt) - 1)) bei Kernkomponenten"
    SHELL
  end

  # ===== MQTT sensor: legitimate MQTT publisher (the "device") =====
  config.vm.define "mqtt-sensor" do |s|
    s.vm.box = "ubuntu/jammy64"
    s.vm.hostname = "mqtt-sensor"
    s.vm.network "private_network", ip: "192.168.56.30"

    s.vm.provider "virtualbox" do |vb|
      vb.gui    = false
      vb.memory = 512
      vb.cpus   = 1
      vb.name   = "thesis-mqtt-sensor"
    end

    # Only the MQTT client tools; no broker needed here.
    s.vm.provision "shell", inline: <<-SHELL
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y mosquitto-clients
    SHELL
  end

    # ===== OPC UA sensor: legitimate OPC UA client (the "device") =====
  config.vm.define "opcua-sensor" do |s|
    s.vm.box = "ubuntu/jammy64"
    s.vm.hostname = "opcua-sensor"
    s.vm.network "private_network", ip: "192.168.56.31"

    s.vm.provider "virtualbox" do |vb|
      vb.gui    = false
      vb.memory = 1024          # was 512 -> pip install of asyncua/cryptography OOM-killed at 512
      vb.cpus   = 1
      vb.name   = "thesis-opcua-sensor"
    end

    s.vm.provision "shell", inline: <<-SHELL
      set -e
      export DEBIAN_FRONTEND=noninteractive
      command -v pip3 >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y python3-pip; }
      pip3 show asyncua >/dev/null 2>&1 || pip3 install --no-cache-dir "asyncua==1.1.5"

      cat >/opt/opcua_sensor.py <<'PY'
#!/usr/bin/env python3
# Legitimate OPC UA field device: writes its temperature reading to the broker's
# OPC UA server on a loop. Insecure baseline: SecurityMode None + Anonymous.
import asyncio, math, time
from asyncua import Client, ua

URL = "opc.tcp://192.168.56.40:4840/lab/"

async def run():
    async with Client(URL) as c:
        temp = await c.nodes.root.get_child(["0:Objects", "2:Machine", "2:Temperature"])
        t0 = time.time()
        while True:
            value = round(20.0 + 5.0 * math.sin((time.time() - t0) / 30.0), 2)
            await temp.write_value(ua.DataValue(ua.Variant(value, ua.VariantType.Double)))
            await asyncio.sleep(2)

async def main():
    while True:
        try:
            await run()
        except Exception:
            await asyncio.sleep(3)   # retry until broker is up / on restart

asyncio.run(main())
PY
      cat >/etc/systemd/system/opcua-sensor.service <<'UNIT'
[Unit]
Description=Legitimate OPC UA sensor (writes temperature to broker)
After=network.target
[Service]
ExecStart=/usr/bin/python3 /opt/opcua_sensor.py
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
      systemctl daemon-reload
      systemctl enable opcua-sensor
      systemctl restart opcua-sensor
      echo "opcua-sensor ready: writing Temperature to 192.168.56.40:4840"
    SHELL

    # ===== OPC UA: Gehärtete Gegenprobe für den legitimen Sensor (nur auf Abruf) =====
    # vagrant provision opcua-sensor --provision-with harden-opcua    -> SignAndEncrypt + Login "sensor"
    # vagrant provision opcua-sensor --provision-with unharden-opcua  -> zurück zur Baseline
    s.vm.provision "harden-opcua", type: "shell", run: "never", inline: <<-'SHELL'
      set -e
      D=/etc/opcua-client && mkdir -p $D && cd $D
      if [ ! -f client.der ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
          -keyout client_key.pem -out client.pem -subj "/CN=Lab OPC UA Sensor" \
          -addext "subjectAltName=URI:urn:lab:opcua:sensor,IP:192.168.56.31" \
          -addext "keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment,keyCertSign" \
          -addext "extendedKeyUsage=serverAuth,clientAuth"
        openssl x509 -in client.pem -outform der -out client.der
      fi
      chmod 600 client_key.pem

      cat >/opt/opcua_sensor_hardened.py <<'PY'
#!/usr/bin/env python3
# Legitimer OPC-UA-Sensor, gehärtet: SignAndEncrypt + Benutzer "sensor" (Schreibrolle)
import asyncio, math, time
from asyncua import Client, ua

URL = "opc.tcp://192.168.56.40:4840/lab/"
SEC = "Basic256Sha256,SignAndEncrypt,/etc/opcua-client/client.der,/etc/opcua-client/client_key.pem"

async def run():
    c = Client(URL)
    c.application_uri = "urn:lab:opcua:sensor"
    await c.set_security_string(SEC)
    c.set_user("sensor")
    c.set_password("Sens0rPass")
    async with c:
        temp = await c.nodes.root.get_child(["0:Objects", "2:Machine", "2:Temperature"])
        t0 = time.time()
        while True:
            value = round(20.0 + 5.0 * math.sin((time.time() - t0) / 30.0), 2)
            await temp.write_value(ua.DataValue(ua.Variant(value, ua.VariantType.Double)))
            await asyncio.sleep(2)

async def main():
    while True:
        try:
            await run()
        except Exception:
            await asyncio.sleep(3)

asyncio.run(main())
PY

      mkdir -p /etc/systemd/system/opcua-sensor.service.d
      cat >/etc/systemd/system/opcua-sensor.service.d/hardened.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/opcua_sensor_hardened.py
UNIT
      systemctl daemon-reload
      systemctl restart opcua-sensor
      systemctl is-active opcua-sensor
      echo "opcua-sensor HARDENED: SignAndEncrypt, Benutzer sensor"
    SHELL

    s.vm.provision "unharden-opcua", type: "shell", run: "never", inline: <<-'SHELL'
      rm -f /etc/systemd/system/opcua-sensor.service.d/hardened.conf
      systemctl daemon-reload
      systemctl restart opcua-sensor
      systemctl is-active opcua-sensor
      echo "opcua-sensor BASELINE: SecurityMode None, anonym"
    SHELL
  end

  # ===== Attacker: Kali =====
  config.vm.define "attacker" do |attacker|
    attacker.vm.box = "kalilinux/rolling"
    attacker.vm.hostname = "kali-attacker"
    attacker.vm.network "private_network", ip: "192.168.56.20"

    attacker.vm.provider "virtualbox" do |vb|
      vb.gui    = true
      vb.memory = 4096
      vb.cpus   = 3
      vb.name   = "thesis-attacker-kali"
      vb.customize ["modifyvm", :id, "--nicpromisc2", "allow-all"]  # host-only NIC: see all segment traffic
    end
  end
end