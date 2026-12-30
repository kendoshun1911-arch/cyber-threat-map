# 🌍 Global Cyber Threat Intelligence SOC Dashboard

世界中の公開脅威インテリジェンス（Threat Intelligence）から悪意あるIPアドレスをリアルタイムに取得し、3D地球儀上に可視化するサイバー攻撃モニター（SOCダッシュボード）です。

## 🔗 Live Demo（公開URL）
* **Web App:** `https://cyber-threat-map.onrender.com/`  
  *(※無料クラウドインスタンスを使用しているため、スリープ状態からの初回アクセス時は起動に約50秒かかる場合があります)*

---

## ✨ 主な機能（Features）

* **3D地球儀によるリアルタイム脅威可視化**
  * 攻撃元（Source IP）から世界中の主要都市（Tokyo, New York, London, Frankfurt, Singapore, Sydney）への攻撃経路をアーク（放物線）アニメーションで描画。
  * 着弾地点での波紋（リング）エフェクトによる視覚的なインパクト表示。
* **公開脅威フィードとの自動連携・定期更新**
  * [Blocklist.de](https://blocklist.de) の公開ブラックリストから最新の攻撃IPv4アドレス（SSH Attack / Brute Force / Web・Apache Attack）を自動収集。
  * バックグラウンドタスクにより、1時間ごとに最新の脅威データを非同期で自動再取得。
* **GeoIPによる位置情報特定**
  * MaxMind社の **GeoLite2 City** データベースを使用し、IPアドレスから攻撃元の国名・都市名・緯度・経度を高速に変換。
* **SOCスタイルのリアルタイム集計UI**
  * 総検知イベント数のライブカウント
  * 攻撃元国ランキング（TOP 5）のリアルタイム集計・バー表示
  * 攻撃ベクター（種別）ごとの検知数カウント
  * タイムスタンプ付きの最新検知ログストリーミング表示

---

## 🛠️ システム構成・技術スタック（Architecture & Tech Stack）

```text
[Blocklist.de API] ──(HTTPS / 1h Sync)──▶ [Python / FastAPI Backend]
                                                  │
                                          (GeoLite2 Lookup)
                                                  ▼
[3D Globe UI (Globe.GL)] ◀──(WebSocket)── [JSON Event Stream]
```

* **Backend:** Python 3, FastAPI, Uvicorn, WebSockets
* **Threat Intelligence & GeoIP:** Requests, MaxMind GeoLite2 (`geoip2`)
* **Frontend:** HTML5, CSS3, Vanilla JavaScript, [Globe.GL](https://github.com) (Three.js)
* **Deployment:** GitHub, Render (Cloud PaaS)

---

## 🚀 ローカル環境での起動方法（Local Setup）

1. **リポジトリのクローン**
   ```bash
   git clone https://github.com/kendoshun1911-arch/cyber-threat-map.git
   cd cyber-threat-map
   ```

2. **依存ライブラリのインストール**
   ```bash
   pip install -r requirements.txt
   ```

3. **サーバーの起動**
   *(※初回起動時に `GeoLite2-City.mmdb` が自動的にダウンロードされます)*
   ```bash
   uvicorn server:app --reload
   ```

4. **ブラウザでアクセス**
   `http://127.0.0.1:8000` を開くとダッシュボードが表示されます。

---

## ⚠️ 免責事項（Disclaimer）
本ツールはセキュリティ学習および脅威インテリジェンスの可視化デモを目的として作成されています。表示される攻撃経路の着弾地点はシミュレーション上のターゲット都市であり、実際の特定組織への被害を示すものではありません。
