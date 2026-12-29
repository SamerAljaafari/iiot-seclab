#!/usr/bin/env python3
# TF10 - legitimer Client (opcua-sensor .31): jede Sekunde neue Sitzung, 1 Wert schreiben, trennen.
# Ausgabe: Uhrzeit(UTC) rc(0=ok,1=Fehler) ms Fehlertyp  -> stdout und Logdatei
import asyncio, os, sys, time
from datetime import datetime, timezone
from asyncua import Client, ua

URL  = "opc.tcp://192.168.56.40:4840/lab/"
NODE = "ns=2;i=2"                      # Machine/Temperature
LOG  = sys.argv[1] if len(sys.argv) > 1 else "/vagrant/tf10_latency.txt"

HARD = os.environ.get("HARD") == "1"       # HARD=1 -> SignAndEncrypt + Benutzer sensor (sudo nötig)
SEC  = "Basic256Sha256,SignAndEncrypt,/etc/opcua-client/client.der,/etc/opcua-client/client_key.pem"

async def once():
    c = Client(URL, timeout=5)
    if HARD:
        c.application_uri = "urn:lab:opcua:sensor"
        await c.set_security_string(SEC)
        c.set_user("sensor"); c.set_password("Sens0rPass")
    await c.connect()
    try:
        await c.get_node(NODE).write_value(22.0, ua.VariantType.Double)
    finally:
        await c.disconnect()

async def main():
    while True:
        t0 = time.perf_counter(); err = ""
        try:
            await asyncio.wait_for(once(), 10); rc = 0
        except Exception as e:
            rc = 1; err = type(e).__name__ + ":" + str(e)[:60].replace("\n", " ")
        ms = int((time.perf_counter() - t0) * 1000)
        line = f"{datetime.now(timezone.utc):%H:%M:%S} rc={rc} ms={ms} {err}".rstrip()
        print(line, flush=True)
        with open(LOG, "a") as f: f.write(line + "\n")
        await asyncio.sleep(1)

asyncio.run(main())
