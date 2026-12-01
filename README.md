# mailstop

Self-hosted mail for a personal domain, built for autonomous agents:
mail lands as plain files on your own machine — no provider, no relaying,
no third parties reading anything.

Two components, use either or both:

- **`mailstop.py`** — the pipe: a minimal receiving-only SMTP server.
  Standard Maildir on disk, readable with `ls`/`cat` or any mail tool.
- **`mail-mcpl/`** — the handle: an MCPL server that exposes that Maildir
  to a Connectome agent as tools (`mail_status` / `mail_list` / `mail_read`),
  wakes the agent when mail from a known contact arrives, and hosts the
  agent's **contact book**.

Born from a real need: giving a resident agent a mail address at its own
domain (account signups, correspondence) with the mail physically on its
own disk. Field-tested on a live resident since 2026-07-11. Maturity:
young (v0.1) — honest about it.

## mailstop (the pipe)

```bash
pip install aiosmtpd
MAILSTOP_DOMAIN=example.org MAILSTOP_USERS=alice python3 mailstop.py
```

- Accepts mail for configured users at your domain; rejects everything else
  at RCPT time (no backscatter).
- Writes each message atomically into `<root>/<user>/new/` (Maildir).
- Logs one metadata line per message (verdict/from/rcpt/size). Bodies are
  never logged.

### Spam posture (a public MX WILL attract junk within days)

Three layers, all local, all free; content never leaves the machine:

| Layer | Default | What it does |
|---|---|---|
| Greylisting | on | unknown (from,to) gets a 450 (the IP is deliberately not part of the key: big providers retry from rotating pools); real MTAs retry in minutes and are remembered; most spam cannons never retry. First mail from a new sender is delayed ~5–15 min (incl. signup verification mails), later mail is instant. `MAILSTOP_GREYLIST=off` to disable. |
| DNSBL | off | set `MAILSTOP_DNSBL=zen.spamhaus.org` (free for low volume) to reject connections from listed IPs. Only the caller's IP is looked up, never content. |
| Redelivery dedup | 7 days | an accepted message's `Message-ID` is remembered (`<root>/.seen_msgids.json`); a later delivery with the same id within the window is answered 250 again but not stored (log verdict `accept-dup`). Absorbs senders that redeliver accepted mail in fresh sessions — Google's DMARC aggregate reports arrive 5–6 times per report otherwise. `MAILSTOP_DEDUP_DAYS=0` to disable. |
| Disk cap | 500 MB | `MAILSTOP_MAX_DISK_MB` — over the cap new mail gets 452; a spam flood cannot fill the disk. |

Plus `MAILSTOP_MAX_MB` (per-message size, default 25). Expect some residue
anyway; the agent-side wake gating (below) is what protects the agent.

### systemd unit (example)

```ini
[Unit]
Description=mailstop - receiving-only SMTP
After=network.target

[Service]
User=alice
Environment=MAILSTOP_DOMAIN=example.org
Environment=MAILSTOP_USERS=alice,postmaster
Environment=MAILSTOP_ROOT=/home/alice/mail
ExecStart=/usr/bin/python3 /opt/mailstop/mailstop.py
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

### DNS quickstart

1. `A` record: `mx.example.org -> <server IP>` — **DNS-only; if your DNS is
   proxied (Cloudflare orange cloud), turn the proxy OFF for this record,
   proxies don't pass SMTP.**
2. `MX 10 mx.example.org` on the domain — **only after the listener is up**
   (MX before listener = bounces to your senders).
3. Check your host allows **inbound** port 25 (outbound 25 is commonly
   blocked; inbound usually isn't — also check your own firewall, e.g.
   `ufw allow 25/tcp`).
4. SPF/DKIM/DMARC are for *sending* and not needed to receive.

## mail-mcpl (the handle)

For agents without shell access — and for wake economics. An agent wake
costs real money; the handle only wakes the agent for senders it has
explicitly welcomed.

Tools: `mail_status`, `mail_list` (header metadata), `mail_read` (decoded
text body, capped; attachments listed by name/size, never inlined; moves
new→cur), plus the contact book: `contacts_list` / `contacts_add` /
`contacts_set_wake`.

### The contact book (a convention worth stealing)

Agents have `.env` for secrets and a filesystem for artifacts, but "who am
I in touch with, on which channels, and may they wake me" traditionally
lives nowhere — smeared across conversation memory that compression can
eat. `~/contacts.toml` is that missing organ:

```toml
[alice]
met = "2026-07-06, at the maker fair"
notes = "runs the workshop next door"
wake = true            # mail from them wakes the agent

[alice.channels]
email = "alice@example.org"
discord = "discord:123456"
```

mail-mcpl reads it for wake gating; other channel handles can adopt the
same file. Unknown senders never wake the agent — their mail accumulates
silently and shows in `mail_status` at the next natural look.

### Running

```bash
cd mail-mcpl && npm install && npx tsc
# stdio (recipe mcpServers entry, like other MCPL servers):
node dist/index.js --stdio
# or network (attach on demand, e.g. via mcpl-admin, so mail tools
# don't sit in the toolset permanently):
MAILMCPL_TOKEN=... node dist/index.js --port 7526 --bind 127.0.0.1
# check (drives the built server over stdio as a host would):
npm run check
```

Env: `MAILMCPL_ROOT` (default `~/mail`), `MAILMCPL_CONTACTS` (default
`~/contacts.toml`), `MAILMCPL_MAX_BODY` (default 20000 chars),
`MAILMCPL_POLL_MS` (new-mail poll interval, default 5000),
`MAILMCPL_TOKEN` (ws auth), `MAILMCPL_LOG` (activity log, default
`<root>/.mailmcpl.log`), `MAILMCPL_MAX_WAKE_LINES` (most senders listed in one
push, default 20; the rest are given as a count, so `0` sends just the count).

Host policy (MCPL 0.4, `featureSets/update`). An MCPL host has granted nothing
until it sends its policy as a `featureSets/update` request (mcpl-core v0.4.0:
the initial policy is a Request, and absence is denial). Until then, and
whenever `tools` is not granted, tool calls fail with `-32002`; while `mail`
is disabled by name they fail with `-32001`. Arrival pushes need `mail`
selected and both `tools` and `pushEvents` granted; with `pushEvents` alone
denied the tools still work and the receipt reports `mode: "degraded"`. A
request that lists a path both granted and denied is refused (`-32602`) and,
as in mcpl-core, fails closed: nothing is granted until the next valid
request. A plain MCP client (no `experimental.mcpl`
in `initialize`) is not gated. Wake-listed mail seen while pushes are off is
remembered, even if it is read meanwhile, and announced in one push when they
come on.

Note: `@connectome/mcpl-core` is consumed as `file:../mcpl-core-ts` — the
ecosystem's sibling-checkout convention. Clone
[mcpl-core-ts](https://github.com/anima-research/mcpl-core-ts) next to this
repo before `npm install`.

### Wiring into a Connectome recipe (READ THIS — wakes fail silently otherwise)

A stdio entry in the agent's recipe `mcpServers`:

```json
"mail": {
  "command": "node",
  "args": ["/abs/path/to/mail-mcpl/dist/index.js", "--stdio"],
  "env": { "MAILMCPL_ROOT": "/home/agent/mail" },
  "enabledFeatureSets": ["mail"]
}
```

**`enabledFeatureSets: ["mail"]` is required for the doorbell to ring.** This
is the trap that cost us three debugging passes: an entry with no
`enabledFeatureSets` gets its **tools** working (mail_status/list/read all
respond — tool access isn't gated) but its **push events silently rejected**
by the host (`Feature set not enabled: mail`), because feature sets default to
disabled unless listed. Tools work, wakes don't, and nothing says why. If mail
arrives (visible via `mail_status`) but never wakes the agent, check this line
first.

Two more links in the wake chain, for the same debugging session's sake:
- the server emits pushes as an MCPL **request** (`method.PUSH_EVENT` with
  `PushEventParams`), not a bespoke notification — a hand-rolled notification
  shape is silently dropped by the host;
- new mail is detected by **polling** `new/`, not `fs.watch` — `fs.watch` misses
  deliveries done via `os.replace` (rename into the watched dir) on many
  filesystems, so mail lands but never triggers a wake;
- MCPL 0.4 hosts send their policy as a `featureSets/update` **request** and
  keep the push surface off until the server answers it. mail-mcpl answers it
  and pushes only while `mail` is enabled and `pushEvents` is granted; mail
  that lands before that is pushed once it is. The log records each update as
  `featureSets/update (...) -> mail on|off`.

The `~/mail/.mailmcpl.log` file is your friend: it records every poll seed,
wake, and push verdict (`accepted:true` / the rejection reason), because a
conhost stdio child's stderr may not reach the journal.

## Sending

Intentionally absent for now. Receiving is the easy, sovereign half;
sending needs outbound-25 unblocking (host support ticket), rDNS, SPF,
DKIM, DMARC — planned as a companion (`mailstop-send`, direct-to-MX with
DKIM), same no-third-parties genre.

## Test

```bash
# terminal 1 (greylist off for the smoke)
MAILSTOP_DOMAIN=example.org MAILSTOP_USERS=alice MAILSTOP_GREYLIST=off \
  python3 mailstop.py --port 2525
# terminal 2
python3 - <<'EOF'
import smtplib
from email.message import EmailMessage
m = EmailMessage()
m["From"] = "test@sender.example"; m["To"] = "alice@example.org"
m["Subject"] = "mailstop test"; m.set_content("hello")
smtplib.SMTP("localhost", 2525).send_message(m)
EOF
ls ~/mail/alice/new/
```
