# Lappy Alert Notifier

Get a Telegram alert (Wi-Fi name, IP addresses, precise location, time, device info) whenever a Linux laptop connects to a network. A relay server on Render holds the Telegram bot token, so it never reaches user machines. Any number of users can use it; each only receives their own alerts.

## Repository layout

```
.
├── README.md
├── kali-alert-ctl        # client tool (Python 3, runs as a normal user)
├── render.yaml           # Render blueprint
└── relay/
    ├── server.js         # relay API + Telegram webhook + location lookup
    ├── package.json
    ├── .env.example
    └── public/index.html # download page + setup guide
```

## For users

1. Open the bot on Telegram (`@lappyalertnotifierbot`) and tap **Start**. It replies with your **Link Code**.
2. Download and run (no sudo):
   ```bash
   curl -fsSL https://lappy-alert-relay.onrender.com/download/kali-alert-ctl -o kali-alert-ctl
   python3 kali-alert-ctl
   ```
3. Paste the Link Code and answer **Y** to *Allow precise location?*. Setup then authorises the system location service (GeoClue) automatically; your password may be asked **once** for that step. Then send a test alert.
4. From then on, run `kali-alert-ctl` from any folder. Alerts are sent by a background service (systemd user service) that starts at boot/login.

Requires NetworkManager and Python 3 (both default on Kali).

### Upgrading from v2 (sudo version)
The old version installed a system-wide hook that would send duplicate alerts. Remove it once:
```bash
sudo python3 kali-alert-ctl --remove-legacy
```

### How precise location works
A terminal tool cannot show a browser-style popup, so setup asks for explicit consent and stores your choice (change it any time in menu option 2). With consent, the tool reads nearby Wi-Fi access points (MAC + signal strength) and sends them with each alert; the relay converts them to coordinates (Google Geolocation API if configured, otherwise Beacon DB), adds a street address (OpenStreetMap) and sends a map pin. Laptops have no GPS: expect roughly 20-100 m in cities, worse in rural areas. If you decline, only an approximate city from your IP is shown.

## For the host (deploy on Render)

1. Create a bot with @BotFather and copy the token.
2. Push this repo to GitHub.
3. On Render: **New > Blueprint** (uses `render.yaml`), or **New > Web Service** with Root Directory empty, build `cd relay && npm install`, start `node relay/server.js`.
4. Set environment variables: `BOT_TOKEN`, `LINK_SECRET` (never change later), `BOT_USERNAME`, `GITHUB_URL`, and optionally one location key. **Free, no billing:** `UNWIRED_TOKEN` (sign up for the Developer plan at https://locationapi.org). **Best accuracy, needs a billing account:** `GOOGLE_GEOLOCATION_KEY`. With neither, the relay uses Beacon DB (free, no key, community data - coverage varies by area). Providers are tried in the order Google, Unwired Labs, Beacon DB.
5. Deploy. The relay registers the Telegram webhook automatically.
6. If your Render URL differs from `https://lappy-alert-relay.onrender.com`, change the `RELAY` constant at the top of `kali-alert-ctl`.

## Security notes

- Bot token, `LINK_SECRET` and the Google key exist only as Render environment variables.
- A Link Code is `chat_id:HMAC(chat_id)`. Without it nobody can send alerts to a chat.
- The relay builds the message itself from validated fields; clients cannot send arbitrary text through your bot.
- Rate limits: 60 requests / 10 min per IP, 12 alerts / 10 min per chat. Nothing is stored.
