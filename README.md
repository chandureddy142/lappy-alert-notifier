# Lappy Alert Notifier

Get a Telegram alert (SSID, IP addresses, approximate location, time, device info) whenever a Linux laptop connects to a network. A relay server on Render holds the Telegram bot token, so it never reaches user machines. Any number of users can use it; each only receives their own alerts.

## Repository layout

```
.
├── README.md
├── kali-alert-ctl        # client tool users download and run (Python 3)
├── render.yaml           # Render blueprint
└── relay/
    ├── server.js         # relay API + Telegram webhook
    ├── package.json
    ├── .env.example
    └── public/index.html # download page + setup guide
```

## For users

1. Open the bot on Telegram (`@lappyalertnotifierbot`) and tap **Start**. It replies with your **Link Code**.
2. Install and run:
   ```bash
   curl -fsSL https://lappy-alert-relay.onrender.com/download/kali-alert-ctl -o kali-alert-ctl
   chmod +x kali-alert-ctl
   sudo ./kali-alert-ctl
   ```
   (or `git clone` this repo and run `sudo ./kali-alert-ctl`; it will ask for the relay URL)
3. Choose **1) Setup**, paste the Link Code, then **3) Send test alert**.

Requires NetworkManager and Python 3 (both are default on Kali).

## For the host (deploy on Render)

1. Create a bot with @BotFather and copy the token.
2. Push this repo to GitHub.
3. On Render: **New > Blueprint** (uses `render.yaml`), or **New > Web Service** with:
   - Root Directory: *(leave empty)*
   - Build: `cd relay && npm install`
   - Start: `node relay/server.js`
4. Set environment variables: `BOT_TOKEN`, `LINK_SECRET` (long random string; never change it later), `BOT_USERNAME`, `GITHUB_URL`.
5. Deploy. On start the relay registers the Telegram webhook automatically, so `/start` returns Link Codes.
6. Optional: ping `https://lappy-alert-relay.onrender.com/health` every 10 minutes (UptimeRobot) to avoid free-tier cold starts.

## Security notes

- Bot token and `LINK_SECRET` exist only as Render environment variables.
- A Link Code is `chat_id:HMAC(chat_id)`. Without it nobody can send alerts to a chat, even if they know the chat ID.
- The relay builds the message itself from validated fields, so clients cannot send arbitrary text through your bot.
- Rate limits: 60 requests / 10 min per IP, 12 alerts / 10 min per chat.
- Location comes from the request's public IP via ipwho.is (approximate, city level). Nothing is stored.
