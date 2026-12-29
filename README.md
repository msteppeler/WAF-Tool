# General Information

This tool is AI generated, but human verified. If you are unsure, please review the code.

# WAF Monitor

A web tool for operating the NetScaler Web App Firewall (WAF/AppFW) and Bot Management
(BOT) via the NITRO API: view policies and profiles, follow the WAF and BOT log live, create
exception rules directly from a logged WAF hit, and link new objects (policies, profiles,
signatures) via drag and drop. Policies can also be removed from a vServer again (unbind).

For what each individual file does, see [`readme_components.md`](readme_components.md).

## Disclaimer - please read first

- **Free, no warranty.** This tool is provided free of charge and "as is", without any
  warranty or guarantee, and without support. Use it at your own risk.
- **It changes your NetScaler.** The tool creates, edits, binds, unbinds and deletes WAF and
  BOT objects and saves the configuration (`save ns config`) after every change.
- **Test in a lab first.** Try the tool on a test NetScaler before you point it at a
  production system.
- **Back up first.** Create a backup of the NetScaler configuration before you make changes
  with the tool (GUI: System > Backup and Restore).
- **Not everything is verified.** Parts of the tool have not been verified against a real
  appliance (see "Not verified against a real appliance" below and `TECHNICAL_NOTES.md`).
- **Unofficial.** This is a community tool and is not affiliated with or endorsed by Cloud
  Software Group. NetScaler is a trademark of its owner.

## Setup

### Requirements

- Python 3.12 or newer recommended (3.10 works but is out of support since October 2026; the Docker image uses 3.12), or Docker/Docker Compose
- Network access from the tool to the NetScaler's NITRO API (HTTPS, port 443, by default; plain HTTP only if you choose it, see "Connecting to the NetScaler")
- A NetScaler user with sufficient rights for the AppFW/vServer/signature objects

### The `.env` file

`.env` is not part of the repository (it is listed in `.gitignore`). Create it once from the
template before the first start - **without it `docker compose up` aborts**, because
`docker-compose.yaml` references it via `env_file`:

```bash
cp .env.example .env
```

The file may stay as delivered (all values are optional) or be filled in as described below.

The tool reads the environment variables below, all optional (each has a sensible default).
**NetScaler credentials do NOT belong in `.env`** - IP, username and password are entered at
every login via the sign-in form and are kept only for the duration of the session.

```bash
# .env
SECRET_KEY=<see below>
NETSCALER_PROTOCOL=https
NETSCALER_VERIFY_TLS=true
NETSCALER_CA_BUNDLE=
NVD_API_KEY=<see below>
```

| Variable | Default | What it's for |
|---|---|---|
| `SECRET_KEY` | random, stored | Signs the session cookie. If empty, the tool generates a random key on first start and stores it in `.secret_key` next to the database (mode 0600), so logins survive restarts. There is no hard-coded fallback key any more. Set your own value if you run several instances or want to control the key. |
| `NETSCALER_PROTOCOL` | `https` | Protocol for a NetScaler address entered without a scheme: `https` or `http`. Per login it can be overridden by typing `http://10.0.0.1` or `https://10.0.0.1:8443`. |
| `NETSCALER_VERIFY_TLS` | `true` | Verifies the NetScaler's TLS certificate. `false` switches the check off (self-signed certificate in a lab) - not for production. |
| `NETSCALER_CA_BUNDLE` | empty | Path to a PEM file with the CA (or the self-signed certificate) the NetScaler certificate is checked against, e.g. your company CA. Takes precedence over `NETSCALER_VERIFY_TLS`. In Docker the file must be reachable inside the container (mount it, e.g. under `/certs`). |
| `WAF_MONITOR_DB_PATH` | next to `app.py` (Docker: `/data/waf_monitor.db`) | Path to the local SQLite database (signature categories, rule database). The directory is created automatically. In Docker it lives in the `waf-data` volume, otherwise the categories would be gone after a container is recreated. |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` as soon as the tool is served over HTTPS (reverse proxy): the browser then sends the session cookie only over HTTPS. |
| `SESSION_LIFETIME_MINUTES` | `480` | Idle time after which a login expires (the timer restarts with every request). |
| `HOST`, `PORT`, `FLASK_DEBUG` | `127.0.0.1`, `5000`, off | Only for `python3 app.py` (development start), see "Without Docker". |
| `NETSCALER_AUTO_SAVE` | `true` | After every request in which the tool changed the NetScaler configuration, it runs `save ns config` once, so changes survive a restart of the NetScaler. `false` turns this off (then you save yourself). |
| `NVD_API_KEY` | empty | Raises the request limit against the NVD (CVE search for signature categories) from 5 to 50 requests per 30 seconds. The search still works without a key, just more slowly when running many search terms back to back. |

**How to generate your own `SECRET_KEY` value (optional):** it needs to be a long, random
string that no one else knows - not a password you need to remember, generate it once and put
it in `.env`. Easiest directly via Python:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

This prints a 64-character string; enter it unchanged after `SECRET_KEY=`. Changing the
value later invalidates all existing sessions (everyone would need to log in again) - this
is harmless, no data is lost.

**How to get an `NVD_API_KEY`:** register for free at
<https://nvd.nist.gov/developers/request-an-api-key>. The key arrives by email; just enter
it after `NVD_API_KEY=`. The signature-category search works fine without this step too,
just with the lower request limit.

### With Docker Compose

```bash
cp .env.example .env        # once
docker compose build
docker compose up -d
```

As soon as the container is up, open the login page in your browser on port 8080 (the older
`docker-compose` command works the same way).

What the container setup does (see `Dockerfile` and `docker-compose.yaml`):

- Base image `python:3.12-slim`, dependencies pinned to exact versions in `requirements.txt`.
- The tool runs as an unprivileged user (UID 10001), not as root. The container file system is
  read-only; the source code is mounted read-only (`.:/app:ro`), all capabilities are dropped.
- The only writable place is the volume `waf-data`, mounted at `/data`: it holds
  `waf_monitor.db` and `.secret_key` and survives container restarts and rebuilds.
- gunicorn runs with **one** worker and four threads: the sessions (including the NITRO token)
  live in the memory of that process. Do not raise `--workers`.
- Port 8080 is published on all interfaces and speaks plain HTTP, see "Security notes".

Upgrading from an older setup that kept `waf_monitor.db` in the project folder: either let the
tool rebuild its data (categories and the rule database are re-created from the pages), or copy
the file into the new volume once, for example
`docker run --rm -v "$PWD":/old:ro -v <project>_waf-data:/data alpine cp /old/waf_monitor.db /data/`
and make it readable for UID 10001 (`chown 10001:10001 /data/waf_monitor.db`). The container
setup itself could not be built and run in the environment this was written in; if
something fails, `docker compose logs` shows why.

### Without Docker

Docker is optional - the tool is a plain Flask application (Python 3.12 or newer recommended). Unlike
Docker Compose, a direct start does **not** read the `.env` file: set the variables
(all optional, see above) in the shell that starts the tool. Common to all variants:

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Then start it in one of these ways (the login page is then at the shown address):

1. **Quick test with Flask's built-in server** - `flask --app app run --port 8080`
   (reachable only from your own computer at <http://127.0.0.1:8080>). Add `--host 0.0.0.0`
   to reach it from other machines on the network.
2. **`python3 app.py`** - starts the same built-in server on <http://127.0.0.1:5000>, without
   debug mode, reachable only from your own computer. `HOST=0.0.0.0` opens it to the network;
   `FLASK_DEBUG=1` turns on Flask's debug mode, which shows an interactive debugger (code
   execution!) in the browser on errors - only ever on your own computer, never combined with
   `HOST=0.0.0.0`.
3. **Production-like with gunicorn (Linux/macOS)** - the same server the Docker image uses:
   `gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 4 app:app`, then <http://localhost:8000> (always one worker, see "With Docker Compose"). To keep it running
   permanently, wrap it in a systemd service (or any other process manager) with the
   variables set as `Environment=` lines or an `EnvironmentFile=` pointing to your `.env`.
4. **Windows:** gunicorn does not run on Windows - use variant 1 or 2, or a Windows-capable
   WSGI server such as `waitress` (`pip install waitress`, then
   `waitress-serve --port 8080 app:app`; not tested in this project).

Notes: the local database `waf_monitor.db` is created next to `app.py` (or at
`WAF_MONITOR_DB_PATH`) and stays there between runs. The tool talks to the NetScaler via
NITRO from wherever it runs, so that machine needs network access to the NetScaler (see
Requirements). Without `SECRET_KEY` the tool creates and reuses `.secret_key` next to the database;
a changed key logs everyone out.

## Logging in

On first visit, the tool asks for the NetScaler IP, username and password. These are
checked directly against the NITRO API. The password is not stored; the NITRO session token is
kept on the server only (not in the browser cookie) for the current session. "Log out" also
ends the NITRO session on the NetScaler; a restart of the tool requires logging in again.

### Connecting to the NetScaler

The address field takes an IP or host name, optionally with scheme and port: `10.0.0.1`,
`https://ns.example.com:8443`, `http://10.0.0.1`. Without a scheme the tool uses HTTPS
(`NETSCALER_PROTOCOL`), and it verifies the NetScaler's certificate (`NETSCALER_VERIFY_TLS`,
`NETSCALER_CA_BUNDLE`). With the usual self-signed NetScaler certificate the login therefore
fails with a hint; fix it by pointing `NETSCALER_CA_BUNDLE` at the certificate or CA (best), or
in a lab by setting `NETSCALER_VERIFY_TLS=false`. If the NetScaler only offers HTTP for
management, enter `http://<IP>` (credentials and token then travel unencrypted - only on a
trusted management network).

The interface automatically appears in your browser's language (German, Italian, French,
English) - if none of those is set, it appears in English. Fully translated at the moment
are the login page, the navigation, and the Dashboard page; some labels on the Logging and
Configuration pages are still in German.

## What you can do

The navigation groups **WAF**, **BOT** and **SSL** can be collapsed (the state is remembered in the browser). The navigation has the entries **WAF** and **BOT** (each with a Dashboard and a Configuration
page), **SSL** (Configuration page) and **Logging**, which shows WAF and BOT entries together. The counters in the
navigation apply to both modules.

### WAF

The pages below describe WAF; BOT works the same way and is described in the section
"BOT (Bot Management)" further down.

### Dashboard

Overview of WAF policies as well as default and custom profiles.

- Clicking a policy shows details (bound vServers, rule expression, comment).
- Clicking a profile shows its security checks. For each check, Learning, Block, Stat and
  Log can be toggled directly - "Save" writes the change to the NetScaler immediately,
  "Discard" reverts the change without sending anything. Some checks don't support
  Learning according to NetScaler, so that checkbox is missing for them accordingly.

### Logging

The continuously updated view of `ns.log`.

- At the top you can search by keyword or transaction ID, filter by "Blocked"/"Not
  Blocked", and set the refresh interval.
- "Fetch now" retrieves new entries immediately; "Clear list" only hides the current
  display (without touching the actual `ns.log`).
- **CEF logging:** WAF entries only show up if CEF logging is on on the NetScaler (it is off by
  default; the WAF then writes the native format, which this tool does not read). The WAF
  Dashboard and the Logging page check this when they open. If CEF logging is off, a notice
  appears with a button "Enable CEF logging". After a confirmation it runs the equivalent of
  `set appfw settings -CEFLogging ON` (global, all WAF profiles; the user needs the right to
  change AppFW settings). Only new events are written in CEF; lines already in `ns.log` stay as
  they were. If NetScaler does not report the setting at all, no notice is shown.
- Each entry carries a WAF or BOT badge; the "Source" dropdown (All/WAF/BOT) filters by it
  and is remembered in the browser. BOT entries count as blocked for the "Blocked" filter when
  their action is drop, block, reset or redirect.
- The transaction ID of a WAF entry and the session ID of a BOT entry are links: a click sets
  them as the search filter, so you see everything that belongs to that transaction/session.
- Clicking an entry shows details. For many hit types (SQL/command injection, cookie
  consistency, CSRF, buffer overflow, start URL, deny URL) a button also appears that
  suggests, and on request creates, a matching exception rule (relaxation rule) directly
  from that one hit. BOT entries have no relaxation buttons.

### Configuration

Object-oriented management, all via drag and drop:

- **Signature categories**: use "+ Add" to create a category (e.g. IIS, Apache, OWA,
  SharePoint, WordPress, or a custom one). It collects CVEs from the NVD (the first 15 hits per
  search term) and additionally every CVE whose Citrix or Snort rule text mentions the search
  term, so the category also contains the CVEs the loaded rule sets actually cover (shown with a
  "Regeltext: <term>" badge in the details view).
  - "Update rule database" downloads the public Citrix signature file (which CVE belongs to
    which NetScaler rule ID) and, in the same step, four files of the free ET Open
    Snort/Suricata ruleset (web_specific_apps, web_server, exploit, current_events), used only
    to fill gaps the Citrix file does not cover.
  - "Create in NetScaler" builds a real signature object from the matching Citrix rules. For
    CVEs without a Citrix rule but with a simple enough Snort rule, the tool translates that
    rule into a native rule and adds it to the same object (search patterns in the URL, method,
    header, cookie or POST body, including startswith/endswith/depth/offset/distance/within,
    written as an extra regex pattern the way Citrix does it; not translated: pcre, threshold,
    bsize/urilen). Those rules block and log like Citrix's own - they come from a third-party
    ruleset and are not checked against your traffic, so watch the Logging page for false
    positives (a rule can be switched to log-only in the NetScaler GUI).
  - NetScaler validates the imported file against a schema and rejects all of it if one value
    does not fit. If that happens, the tool shows the reason from ns.log and repeats the import
    with the Citrix rules only, saying that the translated rules were left out.
  - The messages are kept short. The details (per-file counts, how many rules are translatable
    and why the rest is not, which CVEs got which kind of coverage) go to the server log
    (`docker logs`). Inside the container, `python3 find_gap_examples.py --reasons` (why Snort
    rules are not translated), `--category <name>` (per CVE of a category) and `--term <keyword>`
    (every Citrix/Snort rule mentioning a keyword) answer the same questions on demand.
- **Signatures**: the (custom) signature objects that actually exist on the NetScaler.
  Dragging one onto a profile assigns that signature to the profile.
- **WAF profiles**: your own profiles. "+ Add" creates a new one. Dragging one onto a
  vServer creates a new policy for it and binds it directly.
- **vServers**: LB and CS vServers with their backends and bound policies. Each bound policy
  has a "Remove" button that unbinds the policy from that vServer (after a confirmation). The
  policy and the profile stay on the NetScaler and can be bound again.

Every delete, create or unbind action asks for confirmation first and shows a clear success or
error message afterward - if NetScaler itself reports an error, its exact text is shown
unchanged so you can see directly what's wrong.

## BOT (Bot Management)

The **BOT** entries in the navigation mirror the WAF pages for bot profiles and bot policies.

### BOT Dashboard

Overview of BOT policies as well as default and custom bot profiles.

- Default profiles are the built-in ones (BOT_BYPASS, BOT_BLOCK, BOT_DROP, BOT_LOG,
  BOT_RESET, BOT_STATS, or any profile NetScaler marks as immutable); all others are custom.
- Clicking a profile lists its checks (Allow List, Block List, Rate Limit, Device Fingerprint,
  IP Reputation, Trap, TPS). The ON/OFF checkbox of a check is written to the NetScaler
  immediately (and reset if NetScaler rejects it).
- Each check opens to its settings, which are changed with "Save" and reverted with
  "Discard", as on the WAF Dashboard. Device Fingerprint and Trap have their action and URL
  fields; "General" holds the signature (a dropdown of the existing custom signatures - the
  built-in default signatures cannot be assigned, an empty option removes the assignment),
  error URL and comment.
- Block List, Allow List, Rate Limit and IP Reputation have editable entry lists, loaded when
  the check is opened: add an entry, delete an entry (changing = delete and add again). Not
  implemented: the entry lists for TPS, Captcha, Trap Insertion and Keyboard/Mouse.

### BOT Configuration

Same drag-and-drop principle as WAF, in the order Signatures, Profiles, vServers:

- **Signatures**: the bot signature objects on the NetScaler. Dragging a custom signature
  onto a profile assigns it to that profile (the profile card shows the assigned signature).
  The built-in default signatures cannot be bound or dragged.
  - "Clone" on a default signature creates a custom copy: the tool copies
    `/netscaler/default_bot_signatures.json` to `/var/tmp` on the NetScaler and imports it
    under the name you choose (max. 31 characters). "Delete" on a custom signature removes it;
    that is refused while a profile still uses it.
  - "Check for updates" compares your custom signatures with the newest Citrix signature
    version for the firmware release of the connected NetScaler (for example 13.1, 14.1 or
    15.1 - not simply the globally newest file) and updates all outdated ones on request. You
    choose who downloads the Citrix files: "NetScaler itself" (needs internet/DNS on the
    appliance) or "This tool" (for a NetScaler without internet access: the tool temporarily
    serves the files and points the NetScaler's signature URL to itself, then always restores
    the original URL).
- **BOT profiles**: your own bot profiles. "+ Add" creates one. Dragging a profile onto a
  vServer opens the same dialog as for WAF: policy name, rule type (host name, URL or free
  expression, with the expression generated for you) and a suggested priority (highest bound
  priority + 10, otherwise 100); it creates the bot policy and binds it.
- **vServers**: with their bound bot policies, each with a "Remove" button (unbind, see WAF).

The WAF signature rule database update and the BOT signature update both use the newest
signature file that matches the firmware release of the connected NetScaler. If there is no
file for that release yet, the next lower release is used and a note says so.

### Not verified against a real appliance

The NITRO field names for bot profiles and bindings follow the Citrix documentation and are
partly assumptions; so are the signature clone, the update via the tool's own download
server, the firmware-to-release matching and the unbind variants. If NetScaler rejects an
action, its exact error text is shown. Details and open points: `TECHNICAL_NOTES.md`,
section "BOT Management".

## SSL (SSL configuration)

**SSL > Dashboard** shows KPIs (profiles, custom profiles, back-end profiles, SSL vServers, vServers without profile / with TLS 1.0/1.1 / with PQC, SSL services, services without profile / with TLS 1.0/1.1), a table of all profiles (protocols, number of cipher suites, curves, PQC, usage), the SSL vServers and the SSL services with their profile and protocols. Clicking a KPI filters the page to the matching rows; "Clear filter" (or clicking the KPI again, or Esc) removes the filter. **SSL > Configuration** manages front-end SSL profiles of the NetScaler (enhanced profiles) and
works like the WAF/BOT configuration pages.

- **Default profile**: if `set ssl parameter -defaultProfile` is not enabled, a banner offers
  "Enable default profile". This is **irreversible** on the NetScaler (GUI/CLI cannot turn it
  off), converts legacy profiles and binds the default profiles to all SSL entities, so the
  dialog requires a confirmation that `ns.conf` was backed up.
- **New cipher groups** from a built-in catalog, named `<source>_<year>`: `BSI_2026` (BSI
  TR-02102-2), `NIST_2026` (NIST SP 800-52 Rev. 2) and `KOMPATIBEL_2026` (own, broader list for
  older clients). "Create" only creates the **cipher group** on the appliance (`add ssl cipher` +
  binding the catalog suites in order) - **no profile is created or changed and nothing is bound
  to a vServer**. Suites the appliance does not offer or rejects (for example the CCM suites BSI
  lists) are skipped and named in the message. An existing group is never overwritten; the
  "Delete" link on the card removes it (only while no profile uses it) so it can be recreated.
  The groups appear as cards in the "Cipher groups" section (below the palette), are draggable onto a profile, and "Add group" defines a custom group from individual ciphers (selection order = priority). Profile details also show the profile's settings.
  Curves and PQC (`X25519_MLKEM768`, TLS 1.3 only) belong to the profile and come from the palette.
  The **Update** button checks the public BSI and NIST pages for a newer edition than the one the
  catalog is based on (BSI TR-02102-2 2026-01, NIST SP 800-52 Rev. 2). It only reports "no change /
  new edition found / revision under way / source not reachable" - it does **not** change the
  catalog or read cipher lists from the PDFs. A new year (for example `BSI_2027`) means reviewing
  the source and adding one entry in `ssl_policies.py`.
- **Custom profiles**: "Create custom profile" creates a front-end or back-end profile with
  its own settings (protocols SSL 3.0 to TLS 1.3, deny renegotiation, session reuse and timeout,
  and for front end SNI and HSTS incl. max-age); values are validated server-side and a warning
  appears for SSL 3.0/TLS 1.0/1.1. By default the profile starts empty (the default cipher group
  and curves are removed). Names of default profiles are reserved.
- **Ciphers, groups and curves** (palette): all individual ciphers of the appliance, the cipher
  groups and the curves are listed (searchable, weak/outdated methods marked yellow). Drag an entry
  onto a non-built-in profile to bind it (appended at the end of the priority list, so the binding
  order is the priority); the profile details list the entries with a remove button. Every
  non-built-in profile card has a "Delete" link (confirmation dialog). Curves only for front-end profiles. A profile without any cipher cannot be
  bound to a vServer or service. If the appliance does not return its cipher list, the ciphers of
  the catalog are offered instead (with a notice). Built-in profiles are read-only.
- **Existing profiles**: all profiles are listed (front end draggable, back end view-only) with
  a read-only detail view of their ciphers and curves.
- **SSL vServers**: LB/CS vServers of type SSL/SSL_TCP with their current profile; each row expands. If a non-built-in profile is bound, a "Remove" button unbinds it (with the default profile enabled the vServer falls back to `ns_default_ssl_profile_frontend`, otherwise `unset ssl vserver -sslProfile`). Dragging a
  front-end profile onto a vServer opens a confirmation (with a warning if another profile is
  replaced) and runs `set ssl vserver <name> -sslProfile <profile>`.

**Back-end profiles** (NetScaler to the server) are created as custom profiles of type "Back End"
and filled with cipher groups/ciphers like front-end profiles (the catalog groups are neutral and
work for both; no curves/PQC on back-end profiles). They are dragged onto an SSL service or
service group (`set ssl service|servicegroup -sslProfile`); a "Remove" button unbinds a
non-built-in profile (with the default profile enabled the service falls back to
`ns_default_ssl_profile_backend`). Front-end profiles cannot be dropped on services and back-end
profiles not on vServers.

### Not verified against a real appliance

The NITRO field names for bot profiles and bindings follow the Citrix documentation and are
partly assumptions; so are the signature clone, the update via the tool's own download
server, the firmware-to-release matching and the unbind variants. If NetScaler rejects an
action, its exact error text is shown. Details and open points: `TECHNICAL_NOTES.md`,
section "BOT Management".

## SSL (SSL configuration)

**SSL > Dashboard** shows KPIs (profiles, custom profiles, back-end profiles, SSL vServers, vServers without profile / with TLS 1.0/1.1 / with PQC, SSL services, services without profile / with TLS 1.0/1.1), a table of all profiles (protocols, number of cipher suites, curves, PQC, usage), the SSL vServers and the SSL services with their profile and protocols. Clicking a KPI filters the page to the matching rows; "Clear filter" (or clicking the KPI again, or Esc) removes the filter. **SSL > Configuration** manages front-end SSL profiles of the NetScaler (enhanced profiles) and
works like the WAF/BOT configuration pages.

- **Default profile**: if `set ssl parameter -defaultProfile` is not enabled, a banner offers
  "Enable default profile". This is **irreversible** on the NetScaler (GUI/CLI cannot turn it
  off), converts legacy profiles and binds the default profiles to all SSL entities, so the
  dialog requires a confirmation that `ns.conf` was backed up.
- **New cipher groups** from a built-in catalog, named `<source>_<year>`: `BSI_2026` (BSI
  TR-02102-2), `NIST_2026` (NIST SP 800-52 Rev. 2) and `KOMPATIBEL_2026` (own, broader list for
  older clients). "Create" only creates the **cipher group** on the appliance (`add ssl cipher` +
  binding the catalog suites in order) - **no profile is created or changed and nothing is bound
  to a vServer**. Suites the appliance does not offer or rejects (for example the CCM suites BSI
  lists) are skipped and named in the message. An existing group is never overwritten; the
  "Delete" link on the card removes it (only while no profile uses it) so it can be recreated.
  The groups appear in the palette and are dragged onto a profile like any other cipher group.
  Curves and PQC (`X25519_MLKEM768`, TLS 1.3 only) belong to the profile and come from the palette.
  The **Update** button checks the public BSI and NIST pages for a newer edition than the one the
  catalog is based on (BSI TR-02102-2 2026-01, NIST SP 800-52 Rev. 2). It only reports "no change /
  new edition found / revision under way / source not reachable" - it does **not** change the
  catalog or read cipher lists from the PDFs. A new year (for example `BSI_2027`) means reviewing
  the source and adding one entry in `ssl_policies.py`.
- **Custom profiles**: "Create custom profile" creates a front-end or back-end profile with
  its own settings (protocols SSL 3.0 to TLS 1.3, deny renegotiation, session reuse and timeout,
  and for front end SNI and HSTS incl. max-age); values are validated server-side and a warning
  appears for SSL 3.0/TLS 1.0/1.1. By default the profile starts empty (the default cipher group
  and curves are removed). Names of default profiles are reserved.
- **Ciphers, groups and curves** (palette): all individual ciphers of the appliance, the cipher
  groups and the curves are listed (searchable, weak/outdated methods marked yellow). Drag an entry
  onto a non-built-in profile to bind it (appended at the end of the priority list, so the binding
  order is the priority); the profile details list the entries with a remove button. Every
  non-built-in profile card has a "Delete" link (confirmation dialog). Curves only for front-end profiles. A profile without any cipher cannot be
  bound to a vServer or service. If the appliance does not return its cipher list, the ciphers of
  the catalog are offered instead (with a notice). Built-in profiles are read-only.
- **Existing profiles**: all profiles are listed (front end draggable, back end view-only) with
  a read-only detail view of their ciphers and curves.
- **SSL vServers**: LB/CS vServers of type SSL/SSL_TCP with their current profile; each row expands. If a non-built-in profile is bound, a "Remove" button unbinds it (with the default profile enabled the vServer falls back to `ns_default_ssl_profile_frontend`, otherwise `unset ssl vserver -sslProfile`). Dragging a
  front-end profile onto a vServer opens a confirmation (with a warning if another profile is
  replaced) and runs `set ssl vserver <name> -sslProfile <profile>`.

**Back-end profiles** (NetScaler to the server) come from the same catalog as `BSI_2026_BACKEND`,
`NIST_2026_BACKEND` and `KOMPATIBEL_2026_BACKEND`: same protocols and cipher suites, but no
curve binding and no PQC (the hybrid group is documented for front-end profiles only). They are
dragged onto an SSL service or service group (`set ssl service|servicegroup -sslProfile`); a
"Remove" button unbinds a non-built-in profile (with the default profile enabled the service
falls back to `ns_default_ssl_profile_backend`). Front-end profiles cannot be dropped on
services and back-end profiles not on vServers.

### Not verified against a real appliance

The catalog lists were derived from public summaries of BSI TR-02102-2 (edition 2026-01) and
NIST SP 800-52 Rev. 2, **not** from the original documents - compare them before production
use. NetScaler cipher names differ by release and platform (the tool tries several candidates
per suite), and the NITRO field names, the PQC group name and enabling the default profile are
not verified. Test in a lab first.

## Saving the configuration

Every change the tool makes on the NetScaler (creating or editing profiles, policies, bindings,
relaxation rules, signatures, CEF logging, unbind, ...) is saved to the NetScaler's saved
configuration (`save ns config`). This happens once at the end of each action, even if the action
made several changes, and only if at least one change succeeded. Pure reads and file uploads
do not trigger a save. If saving fails (for example because the user lacks the right), the
action itself stays in effect and the message says that the change was **not** saved and would be
lost at the next restart. Saving can be turned off with `NETSCALER_AUTO_SAVE=false`. On an HA pair
the NetScaler synchronises the saved configuration to the secondary.

## Security notes

- **Tool to NetScaler:** HTTPS with certificate verification is the default (see "Connecting
  to the NetScaler"). Use `http://` or `NETSCALER_VERIFY_TLS=false` only in a lab.
- **Browser to tool:** the web interface itself speaks plain HTTP. The login form sends the
  NetScaler password, so do not use it across an untrusted network as is. Either bind it to the
  local machine only (Docker: `"127.0.0.1:8080:8000"` under `ports:`; without Docker the
  default already is `127.0.0.1`), or put a reverse proxy with TLS in front (nginx, Traefik,
  Caddy, ...), publish only the proxy, and set `SESSION_COOKIE_SECURE=true`. Minimal nginx
  `location` block for a tool running on the same host:

  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8080;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-Proto $scheme;
  }
  ```

  The tool has no user management of its own: whoever can open the page can try to log in to
  the NetScaler with their own credentials. Restrict network access to it accordingly.
- **Sessions:** the session lives on the server; the cookie holds only a random, signed
  session ID (HttpOnly, SameSite=Lax, optionally Secure) and is replaced at login and logout.
  Sessions expire after `SESSION_LIFETIME_MINUTES` of inactivity and are lost when the tool
  restarts. Because they sit in the memory of one process, run exactly one worker process.
- **`SECRET_KEY`:** never hard-coded; see the `.env` table. Keep `.env` and `.secret_key` out of
  version control (both are in `.gitignore`).
- **Third-party rules:** signature rules translated from the ET Open ruleset are created with
  the action `block,log`, like Citrix's own rules, but were not checked against your traffic.
  Watch the Logging page for false positives after creating such a signature object.
- **Container:** runs as an unprivileged user on a read-only file system, see "With Docker
  Compose".
