import asyncio
from datetime import datetime, timezone, timedelta
import json
import math
import os
import random
import re
import requests
from fastapi import FastAPI, WebSocket
from fastapi.responses import FileResponse
import geoip2.database
from sgp4.api import Satrec, jday

app = FastAPI()

CITY_DB = "GeoLite2-City.mmdb"
ASN_DB = "GeoLite2-ASN.mmdb"
JST = timezone(timedelta(hours=9))
GAS_URL = os.environ.get("GAS_WEBHOOK_URL", "")
buffer = []

def download_mmdb(path, filename):
    if os.path.exists(path):
        os.remove(path)
    u = "https" + ":" + "/" + "/" + "github" + "." + "com" + "/P3TERX/GeoLite.mmdb/releases/latest/download/" + filename
    r = requests.get(u, stream=True, timeout=60, allow_redirects=True)
    r.raise_for_status()
    with open(path, "wb") as f:
        for chunk in r.iter_content(8192):
            f.write(chunk)

def init_dbs():
    if not os.path.exists(CITY_DB) or os.path.getsize(CITY_DB) < 1000000:
        download_mmdb(CITY_DB, CITY_DB)
    c_reader = geoip2.database.Reader(CITY_DB)

    if not os.path.exists(ASN_DB) or os.path.getsize(ASN_DB) < 500000:
        download_mmdb(ASN_DB, ASN_DB)
    try:
        a_reader = geoip2.database.Reader(ASN_DB)
        a_reader.asn("8.8.8.8")
    except Exception:
        download_mmdb(ASN_DB, ASN_DB)
        a_reader = geoip2.database.Reader(ASN_DB)
    return c_reader, a_reader

city_db, asn_db = init_dbs()

PROTO = "https" + ":" + "/" + "/"
BL_BASE = PROTO + "lists.blocklist.de" + "/lists/"
C2_URL = PROTO + "feodotracker.abuse.ch" + "/downloads/ipblocklist.txt"
SAT_URL = PROTO + "celestrak.org" + "/NORAD/elements/gp.php?GROUP=stations&FORMAT=tle"
AIR_URL = PROTO + "opensky-network.org" + "/api/states/all?lamin=20&lomin=115&lamax=50&lomax=155"
CABLE_URL = PROTO + "https://githubusercontent.com" + "/telegeography/https://submarinecablemap.com"
SHIP_URL = PROTO + "meri.digitraffic.fi" + "/api/ais/v1/locations"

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
satellites = []
IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

def update_feeds():
    global threats, satellites
    items = []
    for s in SOURCES:
        try:
            r = requests.get(s["url"], timeout=10)
            if r.status_code == 200:
                ips = [l.strip() for l in r.text.splitlines() if IP_RE.match(l.strip())]
                for ip in random.sample(ips, min(120, len(ips))):
                    items.append({"ip": ip, "type": s["type"], "color": s["color"]})
        except Exception as e:
            print(f"Cyber feed error: {e}")
    if items:
        random.shuffle(items)
        threats = items

    try:
        r = requests.get(SAT_URL, timeout=10)
        if r.status_code == 200:
            lines = [l.strip() for l in r.text.splitlines() if l.strip()]
            sats = []
            for i in range(0, len(lines) - 2, 3):
                name, l1, l2 = lines[i], lines[i+1], lines[i+2]
                if l1.startswith("1 ") and l2.startswith("2 "):
                    sats.append({"name": name, "rec": Satrec.twoline2rv(l1, l2)})
            if sats:
                satellites = sats[:30]
    except Exception as e:
        print(f"Sat feed error: {e}")

def get_sat_positions():
    now = datetime.now(timezone.utc)
    jd, fr = jday(now.year, now.month, now.day, now.hour, now.minute, now.second)
    gmst = (jd - 2451545.0 + fr) * 360.98564736629 + 280.46061837
    pos_list = []
    for s in satellites:
        e, r, _ = s["rec"].sgp4(jd, fr)
        if e == 0:
            x, y, z = r
            dist = (x**2 + y**2 + z**2) ** 0.5
            lat = 57.2958 * (z / dist)
            lng = (57.2958 * math.atan2(y, x) - gmst) % 360
            if lng > 180:
                lng -= 360
            alt = max(0.05, (dist - 6371.0) / 6371.0)
            pos_list.append({
                "name": s["name"],
                "lat": lat,
                "lng": lng,
                "alt": round(alt, 3),
                "color": "#00ffaa"
            })
    return pos_list

def get_aircraft_positions():
    try:
        r = requests.get(AIR_URL, timeout=8)
        if r.status_code == 200:
            states = r.json().get("states") or []
            planes = []
            for s in states[:80]:
                lng, lat, baro_alt = s[5], s[6], s[7]
                callsign = (s[1] or "UNKNOWN").strip()
                origin = s[2] or ""
                if lat is not None and lng is not None:
                    alt = 0.015 + (min(baro_alt or 0, 15000) / 15000) * 0.015
                    planes.append({
                        "name": f"✈️ {callsign} ({origin})",
                        "lat": lat,
                        "lng": lng,
                        "alt": round(alt, 4),
                        "color": "#ffffff"
                    })
            return planes
    except Exception as e:
        print(f"Air feed error: {e}")
    return []

def get_submarine_cables():
    """世界の海底光ファイバーケーブルのルート座標を取得する"""
    try:
        r = requests.get(CABLE_URL, timeout=15)
        if r.status_code == 200:
            features = r.json().get("features") or []
            paths = []
            for f in features[:150]:
                name = f.get("properties", {}).get("name", "Submarine Cable")
                geom = f.get("geometry") or {}
                coords = geom.get("coordinates") or []
                if geom.get("type") == "MultiLineString":
                    for line in coords:
                        paths.append({"name": f"🌊 {name}", "coords": [[p[1], p[0]] for p in line]})
                elif geom.get("type") == "LineString":
                    paths.append({"name": f"🌊 {name}", "coords": [[p[1], p[0]] for p in coords]})
            return paths
    except Exception as e:
        print(f"Cable feed error: {e}")
    return []

def get_ship_positions():
    """公開AISフィードからリアルタイム船舶位置を取得する"""
    try:
        r = requests.get(SHIP_URL, headers={"Accept-Encoding": "gzip"}, timeout=10)
        if r.status_code == 200:
            features = r.json().get("features") or []
            ships = []
            for f in random.sample(features, min(80, len(features))):
                coords = f.get("geometry", {}).get("coordinates")
                mmsi = f.get("mmsi", "UNKNOWN")
                if coords and len(coords) >= 2:
                    ships.append({
                        "name": f"🚢 Vessel MMSI:{mmsi}",
                        "lat": coords[1],
                        "lng": coords[0],
                        "alt": 0.004,
                        "color": "#ff9900"
                    })
            return ships
    except Exception as e:
        print(f"Ship feed error: {e}")
    return []

def push_gas(batch):
    if GAS_URL and batch:
        try:
            requests.post(GAS_URL, json=batch, timeout=15)
        except Exception:
            pass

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
            asn_str = f"AS{a.autonomous_system_number} {a.autonomous_system_organization}" if a.autonomous_system_number else "Unknown ASN"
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
    tick = 0
    try:
        while True:
            tick += 1
            if threats:
                t = random.choice(threats)
                loc = lookup(t["ip"])
                dst = random.choice(CITIES)
                if loc:
                    loc_label = f"{loc['city']}, {loc['country']}" if loc['city'] else loc['country']
                    msg = {
                        "kind": "cyber",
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

            if tick % 4 == 0 and satellites:
                sat_msg = {"kind": "satellites", "data": get_sat_positions()}
                await ws.send_text(json.dumps(sat_msg))

            if tick % 20 == 0:
                air_list = await asyncio.to_thread(get_aircraft_positions)
   　　　　      if air_list:
                     await ws.send_text(json.dumps({"kind": "aircraft", "data": air_list}))

                            if tick == 1:
                cables = await asyncio.to_thread(get_submarine_cables)
                if cables:
                    await ws.send_text(json.dumps({"kind": "cables", "data": cables}))

            if tick % 30 == 0:
                ship_list = await asyncio.to_thread(get_ship_positions)
                if ship_list:
                    await ws.send_text(json.dumps({"kind": "ships", "data": ship_list}))

            await asyncio.sleep(0.5)

            await asyncio.sleep(0.5)
    except Exception:
        pass
