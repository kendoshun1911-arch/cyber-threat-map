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

DB_PATH = "GeoLite2-City.mmdb"
JST = timezone(timedelta(hours=9))

# Renderの環境変数からGASのWebhook URLを取得
GAS_WEBHOOK_URL = os.environ.get("GAS_WEBHOOK_URL", "")
log_buffer = []

def build_db_url():
    proto = "https" + ":" + "/" + "/"
    domain = "github" + "." + "com"
    path = "/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
    return proto + domain + path

def init_geoip():
    if os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) < 1000000:
        os.remove(DB_PATH)

    if not os.path.exists(DB_PATH):
        url = build_db_url()
        print(f"[初期化] GeoLite2-City.mmdb をダウンロード中... ({url})")
        res = requests.get(url, stream=True, timeout=60, allow_redirects=True)
        res.raise_for_status()
        with open(DB_PATH, "wb") as f:
            for chunk in res.iter_content(chunk_size=8192):
                f.write(chunk)
        print(f"[初期化完了] 保存完了 ({os.path.getsize(DB_PATH)} bytes)")
    return geoip2.database.Reader(DB_PATH)

reader = init_geoip()

BASE_URL = "https" + ":" + "/" + "/" + "lists.blocklist.de/lists/"

THREAT_FEEDS = [
    {"type": "SSH Attack", "url": BASE_URL + "ssh.txt", "color": ["#00ffff", "#0055ff"]},
    {"type": "Brute Force", "url": BASE_URL + "bruteforcelogin.txt", "color": ["#ff0055", "#ff8800"]},
    {"type": "Web/Apache Attack", "url": BASE_URL + "apache.txt", "color": ["#ff00ff", "#aa00ff"]}
]

TARGET_CITIES = [
    {"name": "Tokyo", "lat": 35.6895, "lng": 139.6917},
    {"name": "New York", "lat": 40.7128, "lng": -74.0060},
    {"name": "London", "lat": 51.5074, "lng": -0.1278},
    {"name": "Frankfurt", "lat": 50.1109, "lng": 8.6821},
    {"name": "Singapore", "lat": 1.3521, "lng": 103.8198},
    {"name": "Sydney", "lat": -33.8688, "lng": 151.2093}
]

live_threats = []
IPV4_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

def fetch_threat_feeds():
    global live_threats
    new_list = []
    print("[定期更新] 公開脅威フィードから最新IPを取得中...")

    for feed in THREAT_FEEDS:
        try:
            res = requests.get(feed["url"], timeout=10)
            if res.status_code == 200:
                ips = [line.strip() for line in res.text.splitlines() if IPV4_PATTERN.match(line.strip())]
                selected_ips = random.sample(ips, min(150, len(ips)))
                for ip in selected_ips:
                    new_list.append({
                        "ip": ip,
                        "type": feed["type"],
                        "color": feed["color"]
                    })
        except Exception as e:
            print(f"フィード取得エラー ({feed['type']}): {e}")

    if new_list:
        random.shuffle(new_list)
        live_threats = new_list
        print(f"[定期更新完了] 合計 {len(live_threats)} 件の有効なIPv4脅威データをロードしました！")

def send_logs_to_gas(batch):
    """溜まったログをGASのWebhookへPOST送信する"""
    if not GAS_WEBHOOK_URL or not batch:
        return
    try:
        res = requests.post(GAS_WEBHOOK_URL, json=batch, timeout=15)
        print(f"[GAS送信] {len(batch)}件送信完了 (Status: {res.status_code})")
    except Exception as e:
        print(f"[GAS送信エラー] {e}")

async def periodic_feed_updater():
    while True:
        await asyncio.to_thread(fetch_threat_feeds)
        await asyncio.sleep(3600)

def get_location(ip):
    try:
        response = reader.city(ip)
        lat = response.location.latitude
        lng = response.location.longitude
        if lat is None or lng is None:
            return None
        return {
            "lat": lat,
            "lng": lng,
            "country": response.country.name or "Unknown",
            "city": response.city.name or ""
        }
    except Exception:
        return None

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(periodic_feed_updater())

@app.get("/")
async def get_index():
    return FileResponse("index.html")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    global log_buffer
    await websocket.accept()
    print("ブラウザと接続しました")

    try:
        while True:
            if not live_threats:
                await asyncio.sleep(1)
                continue

            threat = random.choice(live_threats)
            src_loc = get_location(threat["ip"])
            target = random.choice(TARGET_CITIES)

            if src_loc:
                location_str = f"{src_loc['city']}, {src_loc['country']}" if src_loc['city'] else src_loc['country']
                now_str = datetime.now(JST).strftime("%Y/%m/%d %H:%M:%S")
                
                attack_data = {
                    "timestamp": now_str,
                    "src_ip": threat["ip"],
                    "src_country": src_loc["country"],
                    "src_location": location_str,
                    "dst_city": target["name"],
                    "attack_type": threat["type"],
                    "startLat": src_loc["lat"],
                    "startLng": src_loc["lng"],
                    "endLat": target["lat"],
                    "endLng": target["lng"],
                    "color": threat["color"]
                }
                await websocket.send_text(json.dumps(attack_data))

                # GAS送信用のバッファに追加し、20件溜まったらまとめて送信
                if GAS_WEBHOOK_URL:
                    log_buffer.append(attack_data)
                    if len(log_buffer) >= 20:
                        batch = log_buffer[:]
                        log_buffer.clear()
                        asyncio.create_task(asyncio.to_thread(send_logs_to_gas, batch))

            await asyncio.sleep(0.5)
    except Exception as e:
        print("切断されました:", e)
