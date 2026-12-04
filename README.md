# AEGIS — fleet threat intelligence for fail2ban

A multi-node fail2ban dashboard: one central collector, a tiny push agent on every
monitored host, and a SOC-style live console (attack map with animated attack arcs,
attacker profiling, security posture scoring, attack heatmap, trend deltas).

Built by [VANDIZA Tech](https://vandiza.com).

## Why push agents

The alternative is having the dashboard SSH into every monitored box. That means the
web-facing collector holds root-equivalent keys to your whole fleet: one compromise
and everything falls. AEGIS agents push instead — no inbound port, no SSH key on the
central box, and a per-node API key that is rejected if it claims another node id.

## Architecture

```
                         ┌──────────────────────────────┐
  node: web-01  ───────► │  central dashboard           │
  (agent.py)             │  app.py  FastAPI + SSE       │
                         │  f2b_core.py  schema, tz, geo│
  node: web-02  ───────► │  f2b_tail.py  log tailer     │      ┌────────────┐
  (agent.py)             │  f2b_api.py   read API       │ ───► │  browser   │
                         │  f2b_insights.py  analytics  │ SSE  │  (Caddy)   │
  node: central ───────► │  SQLite (WAL) + DB-IP mmdb   │      └────────────┘
  (local tailer)         └──────────────────────────────┘
```

- Central tails its own `fail2ban.log` and polls its own jails.
- Remote nodes run `agent.py`: tail + `fail2ban-client status`, POST to `/api/ingest`.
- The agent keeps a local SQLite outbox, so a central outage does not lose events.

## Endpoints

| path | purpose |
|---|---|
| `GET /` | dashboard |
| `GET /login` | operator login page (when `F2B_AUTH_PASSWORD*` is set) |
| `POST /api/auth/login` | authenticate & issue `HttpOnly` signed session cookie |
| `POST /api/auth/logout` | clear session cookie |
| `GET /api/auth/me` | session & auth status |
| `GET /api/stats` | totals, window counters, per-node, per-jail |
| `GET /api/feed` | event feed (`action`, `node`, `ip` filters) |
| `GET /api/map` | geo-located ban points |
| `GET /api/banned` | currently banned set |
| `GET /api/nodes` | node registry, live jails, arc target coordinates |
| `GET /api/posture` | 0-100 score + grade per node |
| `GET /api/attackers` | offender profiles with threat score |
| `GET /api/heatmap` | day x hour ban grid |
| `GET /api/trend` | current vs previous window deltas |
| `POST /api/ingest` | agent event batch (`X-API-Key`) |
| `POST /api/ingest/status` | agent jail snapshot (`X-API-Key`) |
| `GET /api/stream` | Server-Sent Events |

Read endpoints accept `?node=<id>` to scope every panel to one node.

## Install (central)

```bash
sudo useradd -r -s /usr/sbin/nologin aegis 2>/dev/null || true
sudo mkdir -p /opt/aegis && cd /opt/aegis
git clone <this-repo> . && python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# GeoIP database (free, no API key): https://db-ip.com/db/download/ip-to-city-lite
sudo mkdir -p data
sudo curl -o data/dbip-city-lite.mmdb <db-ip-url>

cp .env.example .env && sudo install -m 600 .env /opt/aegis/aegis.env
$EDITOR /opt/aegis/aegis.env      # set F2B_INGEST_KEYS and F2B_NODE_IPS

sudo cp deploy/aegis-dashboard.service /etc/systemd/system/
sudo systemctl enable --now aegis-dashboard
```

Then put Caddy in front: see `deploy/Caddyfile.example`. `/api/ingest*` **must** be
routed outside `basic_auth`, or agents get 401.

### Built-in SOC Login (recommended)

Instead of browser `basic_auth` popups, you can enable the built-in `/login` page
(`HttpOnly` HMAC-SHA256 signed cookies, PBKDF2-SHA256 password hashing, and 5-attempt
brute-force rate limiting):

```bash
./venv/bin/python f2b_auth.py --hash   # prints F2B_AUTH_PASSWORD_HASH + F2B_SESSION_SECRET
```

Add the output to `/opt/aegis/aegis.env` (plus optional `F2B_AUTH_USER=admin`) and
restart `aegis-dashboard`. Push agents (`/api/ingest*`) keep using `X-API-Key` and are
never blocked by browser session auth.

## Install (agent, on each monitored node)

```bash
sudo F2B_INGEST_KEY=<key-for-this-node> \
  ./deploy/deploy_agent.sh --node-id <id> --central https://aegis.example.com
```

Generate a key per node: `openssl rand -hex 24`, put it in `F2B_INGEST_KEYS` on the
central box as `node:key`. Keys are bound to a node id; claiming another id returns 403.

The agent reads `F2B_CENTRAL`, `F2B_NODE` and `F2B_INGEST_KEY` from its environment
(`/opt/aegis-agent/agent.env`), so the key never appears in `ps` output. State lives in
`/var/lib/aegis-agent`; an existing `/var/lib/f2b-agent` is reused automatically.

Only roll-up jails (`recidive`) are excluded from totals, top countries, heatmap,
trend and posture, so a repeat offender is not counted twice. They still appear in the
per-jail breakdown and the live feed.

## Security notes

- **No credentials in this repository.** Runtime secrets live in `/opt/aegis/aegis.env`
  (mode `600 root`). `.env`, `*.keys`, `Caddyfile` and all data files are gitignored, and
  CI fails the build if any of them get committed.
- Run `gitleaks` locally before pushing if you add code that touches config:
  `gitleaks detect --no-git -v`.
- Ingest keys are per node and rotated by editing `F2B_INGEST_KEYS` + the node's
  `agent.env`, then restarting both services.
- The dashboard must run as **root** — `fail2ban.sock` is `0600 root` and
  `/var/log/fail2ban.log` is `0640 root:adm`.
- If a CDN/WAF sits in front of the dashboard, pin the agent's view of the hostname to
  the origin IP (`deploy_agent.sh --origin-ip`) so ingest POSTs skip it. TLS still
  validates against the hostname.

## Tests

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python tests/test_rotation.py
```

`tests/test_rotation.py` is the important one: it proves the tailer survives logrotate
(inode change) and in-place truncation. A tailer that only tracks a byte offset will
silently stop ingesting forever after the first rotation — that exact bug made a
production dashboard blind for eight weeks.

## License

Proprietary — © VANDIZA Tech. All rights reserved.
