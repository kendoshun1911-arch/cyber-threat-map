import asyncio
from datetime import datetime, timezone, timedelta
import json
import os
import random
import re
import requests
from fastapi import FastAPI, WebSocket
from fastapi.responses import FileResponse
import geoip2.database

app = FastAPI()

CITY_DB = "GeoLite2-City.mmdb"
ASN_DB = "GeoLite2-ASN.mmdb"
JST = timezone(timedelta(hours=9))

GAS_URL = os.environ.get("GAS_WEBHOOK_URL", "")
buffer = []

def fetch_mmdb(path, filename):
    if os.path.exists(path) and os.path.getsize(path) < 500000:
        os.remove(path)
    if not os.path.exists(path):
        p1 = "https" + ":" + "/" + "/"
        p2 = "github" + "." + "com"
        p3 = "/P3TERX/GeoLite.mmdb/releases/latest/download/" + filename
        r = requests.get(p1 + p2 + p3, stream=True, timeout=60, allow_redirects=True)
        r.raise_for_status()
        with open(path, "wb") as f:
            for chunk in r.iter_content(8192):
                f.write(chunk)
    return geoip2.database.Reader(path)

city_db = fetch_mmdb(CITY_DB, CITY_DB)
asn_db = fetch_mmdb(ASN_DB, ASN_DB)

PROTO = "https" + ":" + "/" + "/"
BL_BASE = PROTO + "lists.blocklist.de" + "/lists/"
C2_URL = PROTO + "feodotracker.abuse.ch" + "/downloads/ipblocklist.txt"

SOURCES = [
    {"type": "SSH Attack", "url": BL_BASE + "ssh.txt", "color": ["#00ffff", "#0055ff"]},
    {"type": "Brute Force", "url": BL_BASE + "bruteforcelogin.txt", "color": ["#ff0055", "#ff8800"]},
    {"type": "Web/Apache Attack", "url": BL_BASE + "apache.txt", "color": ["#ff00ff", "#aa00ff"]},
    {"type": "Malware C2", "url": C2_URL, "color": ["#ffff00", "#ff3300"]}
]

CITIES = [
    {"name": "Tokyo", "lat": 35.6895, "lng": 139.6917},
    {"name": "New York", "lat": 40.7128, "lng": -74.0060},
    {"name": "London", "lat": 51.5074, "lng": -0.1278},
    {"name": "Frankfurt", "lat": 50.1109, "lng": 8.6821},
    {"name": "Singapore", "lat": 1.3521, "lng": 103.8198},
    {"name": "Sydney", "lat": -33.8688, "lng": 151.2093}
]

threats = []
IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

def update_feeds():
    global threats
    items = []
    for s in SOURCES:
        try:
            r = requests.get(s["url"], timeout=10)
            if r.status_code == 200:
                ips = [l.strip() for l in r.text.splitlines() if IP_RE.match(l.strip())]
                for ip in random.sample(ips, min(120, len(ips))):
                    items.append({"ip": ip, "type": s["type"], "color": s["color"]})
        except Exception as e:
            print(f"Fetch error ({s['type']}): {e}")
    if items:
        random.shuffle(items)
        threats = items

def push_gas(batch):
    if GAS_URL and batch:
        try:
            requests.post(GAS_URL, json=batch, timeout=15)
        except Exception as e:
            print(f"GAS error: {e}")

async def sync_loop():
    while True:
        await asyncio.to_thread(update_feeds)
        await asyncio.sleep(3600)

def lookup(ip):
    try:
        c = city_db.city(ip)
        if c.location.latitude is None:
            return None
        try:
            a = asn_db.asn(ip)
            asn_str = f"AS{a.autonomous_system_number} {a.autonomous_system_organization}"
        except Exception:
            asn_str = "Unknown ASN"
        return {
            "lat": c.location.latitude,
            "lng": c.location.longitude,
            "country": c.country.name or "Unknown",
            "city": c.city.name or "",
            "asn": asn_str
        }
    except Exception:
        return None

@app.on_event("startup")
async def on_start():
    asyncio.create_task(sync_loop())

@app.get("/")
async def index():
    return FileResponse("index.html")

@app.websocket("/ws")
async def ws_handler(ws: WebSocket):
    global buffer
    await ws.accept()
    try:
        while True:
            if not threats:
                await asyncio.sleep(1)
                continue
            t = random.choice(threats)
            loc = lookup(t["ip"])
            dst = random.choice(CITIES)
            if loc:
                loc_label = f"{loc['city']}, {loc['country']}" if loc['city'] else loc['country']
                msg = {
                    "timestamp": datetime.now(JST).strftime("%Y/%m/%d %H:%M:%S"),
                    "src_ip": t["ip"],
                    "src_asn": loc["asn"],
                    "src_country": loc["country"],
                    "src_location": loc_label,
                    "dst_city": dst["name"],
                    "attack_type": t["type"],
                    "startLat": loc["lat"],
                    "startLng": loc["lng"],
                    "endLat": dst["lat"],
                    "endLng": dst["lng"],
                    "color": t["color"]
                }
                await ws.send_text(json.dumps(msg))
                if GAS_URL:
                    buffer.append(msg)
                    if len(buffer) >= 20:
                        b = buffer[:]
                        buffer.clear()
                        asyncio.create_task(asyncio.to_thread(push_gas, b))
            await asyncio.sleep(0.5)
    except Exception:
        pass
