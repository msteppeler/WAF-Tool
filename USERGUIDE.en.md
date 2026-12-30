# WAF & BOT Monitor – User Guide

*Deutsche Version: [USERGUIDE.md](USERGUIDE.md)*

## 1. What is this about?

The WAF & BOT Monitor is a web interface for viewing and operating the Web Application Firewall (WAF) and Bot Management of your NetScaler – in the browser, without a command line.

The tool runs on a computer or server of its own and talks to the NetScaler through its management interface (NITRO). It does not store any NetScaler credentials.

**What you can do with it**

- **View:** WAF policies and profiles as well as bot policies and profiles, split into default and custom profiles.
- **Follow:** The WAF and bot log (`ns.log`) live, with search and filters.
- **Create exceptions:** Turn a blocked WAF hit into a matching exception rule (relaxation rule) in the profile with a few clicks.
- **Link by drag & drop:** Drag a profile onto a vServer to create the policy and bind it. Signatures can be assigned to a profile the same way.
- **Remove:** Detach a policy from a vServer again with one click (unbind).
- **Maintain signatures:** Check for updates, update, clone default signatures.
- **Save automatically:** Every change is saved on the NetScaler with `save ns config`.

**What the tool is not**

- Not a replacement for the NetScaler GUI: it covers WAF, BOT and SSL profiles, not the whole configuration.
- No user management of its own: anyone who can open the page can sign in with their own NetScaler credentials. Restrict network access accordingly (see section 10).

**Read this first:** The tool is free and provided "as is", without warranty or support. It changes your NetScaler. Try it on a test system first and back up the NetScaler configuration beforehand.

## 2. What you need beforehand

Allow about 15 minutes. Tick off this list before you start the installation.

| What | What for | How to check |
| --- | --- | --- |
| A computer or small VM (Linux, Windows or macOS) | The tool runs here. It has to stay on as long as you want to use the tool. | – |
| Docker with Docker Compose **or** Python 3.12 | Either one is enough (section 3 or 4). | `docker --version` or `python3 --version` |
| IP address or host name of your NetScaler (NSIP) | Target of the login | You can open the NetScaler's management interface in a browser. |
| NetScaler user with password | Login to the tool | The user may change WAF, bot, vServers and signatures in the NetScaler GUI. `nsroot` is fine in a lab; in production use a dedicated user. |
| Network path from the tool computer to the NetScaler, port 443 (HTTPS) | The tool talks to the NetScaler through the NITRO interface. | Linux/macOS: `curl -k -I https://<NSIP>`; Windows: `Test-NetConnection <NSIP> -Port 443` |
| Current browser (Chrome, Edge, Firefox) | Operating the tool | – |
| Internet access of the tool computer (optional) | For "Update rule database", the CVE search and the signature update "This tool" | – |

Put the project folder with the tool (the files `app.py`, `Dockerfile`, `docker-compose.yaml`, `requirements.txt` and more) on the tool computer, for example with `git clone` or as an unpacked ZIP. Run all following commands in this folder.

**Important:** The tool writes to the NetScaler. Try it in a test environment first, or take a backup of the NetScaler configuration beforehand (in the GUI under System > Backup and Restore).

## 3. Installation with Docker (recommended)

Docker packages the tool together with Python in a container. You do not have to install Python yourself, and the tool runs separately from the rest of the computer. In the end you open a web page in the browser.

### Step 1: Install Docker

- **Windows and macOS:** Install "Docker Desktop" from docker.com and start it. On Windows the installer sets up WSL 2; a restart may be needed.
- **Linux:** Install Docker Engine **and** the Compose plugin following the instructions for your distribution on docs.docker.com.

Then open a terminal (Windows: PowerShell) and check both:

```bash
docker --version
docker compose version
```

Both commands must print a version number. If not, Docker is not installed correctly or not started.

### Step 2: Change into the project folder

```bash
cd /path/to/project-folder
```

This folder contains `Dockerfile`, `docker-compose.yaml` and `.env.example`. Check with `ls` (Windows: `dir`) that you see them.

### Step 3: Create the settings file `.env`

Without this file `docker compose up` aborts with an error message. It is copied from the template:

```bash
cp .env.example .env
```

On Windows PowerShell: `copy .env.example .env`.

You can leave the file unchanged for now. The defaults are: connection over HTTPS, the NetScaler certificate is verified, the secret key is generated automatically. **Note:** If your NetScaler has a self-signed certificate (the normal case), the first login fails with a hint. How to solve that is in section 5. You can change the `.env` at any time later.

### Step 4: Build and start

```bash
docker compose build
docker compose up -d
```

The first build downloads the Python image and the packages and takes a few minutes. `-d` starts the tool in the background. Check that it is running:

```bash
docker compose ps
```

The list must show the container `waf-tool-container` with the status "Up" or "running".

### Step 5: Open it in the browser

- On the tool computer itself: <http://localhost:8080>
- From another computer on the network: `http://<IP-of-the-tool-computer>:8080`

You will see the login page. Continue with section 6. Take a look at section 5 first if your NetScaler uses its own certificate.

### Everyday use with Docker

| Goal | Command (in the project folder) |
| --- | --- |
| View logs (when something is wrong) | `docker compose logs -f` (stop with Ctrl+C) |
| Stop the tool | `docker compose down` |
| Start the tool again | `docker compose up -d` |
| Re-create after changing `.env` | `docker compose up -d` |
| Update to new program files | Put the new files into the folder, then `docker compose build` and `docker compose up -d` |

The local database (signature categories, rule database) and the automatically generated key live in the Docker volume `waf-data`. They survive restarts and updates.

### If something does not work

- **"env file .env not found":** Step 3 is missing. Create the `.env`.
- **"port is already allocated":** Port 8080 is in use. Open `docker-compose.yaml` and change `"8080:8000"` to `"8081:8000"`. You then reach the tool on port 8081.
- **Page cannot be opened:** Check `docker compose ps`. If no container is running, `docker compose logs` shows the reason. Also check the firewall of the tool computer for port 8080.
- **Folder permissions:** The tool runs in the container without administrator rights and writes only to the volume `waf-data`. You do not need to adjust anything in the folder for that.

The Docker setup was not built and started in the development environment. If something unexpected happens, `docker compose logs` helps.

## 4. Installation without Docker

The tool is a normal Python application (Flask). You install Python, set up an environment of its own for the tool and start it directly.

### Step 1: Install Python 3.12 or newer

- **Windows:** Download the installer from python.org. In the first window tick **"Add python.exe to PATH"**.
- **macOS:** Installer from python.org or `brew install python@3.12`.
- **Linux:** Package of your distribution, for example `sudo apt install python3 python3-venv python3-pip`.

Check the version in the terminal (Windows: PowerShell):

```bash
python3 --version
```

On Windows the command is usually `python --version` or `py --version`. It must show 3.12 or higher (3.10 works too but is no longer maintained).

### Step 2: Change into the project folder

```bash
cd /path/to/project-folder
```

### Step 3: Create an environment of its own for Python

This is called a "virtual environment". It keeps the tool's packages separate from the rest of the system.

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell instead:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell says scripts are blocked, run `Set-ExecutionPolicy -Scope Process Bypass` once and activate again. On success `(.venv)` appears in front of your input line. **Repeat this step in every new terminal before you start the tool.**

### Step 4: Install the packages

```bash
pip install -r requirements.txt
```

This installs Flask and the other packages in exactly the pinned versions.

### Step 5: Set settings (optional)

Without Docker the tool does **not** read the `.env` file. You set settings as environment variables in the terminal in which you start the tool. All values are optional. A typical one is a certificate for the NetScaler (section 5):

```bash
export NETSCALER_CA_BUNDLE=/path/to/ns-ca.pem
```

Windows PowerShell: `$env:NETSCALER_CA_BUNDLE="C:\certs\ns-ca.pem"`

These variables apply only to the current terminal. All available settings are listed in section 10.

### Step 6: Start

Choose one variant. For a first try, take the first.

| Variant | Command | Reachable at | When |
| --- | --- | --- | --- |
| A: Flask test server | `flask --app app run --port 8080` | http://127.0.0.1:8080, only from your own computer | Trying it out, single user |
| B: Direct start | `python3 app.py` | http://127.0.0.1:5000, only from your own computer | Development |
| C: gunicorn (Linux/macOS) | `gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 4 app:app` | http://localhost:8000 | Permanent operation |
| D: waitress (Windows) | `pip install waitress`, then `waitress-serve --port 8080 app:app` | http://localhost:8080 | Permanent operation on Windows (not tested) |

Important:

- To reach the tool from other computers, append `--host 0.0.0.0` in variant A, set `HOST=0.0.0.0` in B and use `--bind 0.0.0.0:8000` in C. The tool speaks plain HTTP only. Note the security remarks in section 10.
- With gunicorn **always use exactly one worker** (`--workers 1`). The logins live in the memory of this one process.
- In variant B never set `FLASK_DEBUG=1` together with `HOST=0.0.0.0`. Debug mode allows code execution in the browser.

Open the address from the table in the browser. You will see the login page. To stop: Ctrl+C in the terminal.

### Step 7: Next time

Open a terminal, change into the project folder, activate the environment (step 3, second line), set variables (step 5) and start (step 6). You do not have to install anything again.

### Permanent operation on Linux (optional)

So that the tool starts by itself after the computer restarts, create a systemd service, for example `/etc/systemd/system/waf-monitor.service` (not tested, adjust paths and user):

```ini
[Unit]
Description=WAF & BOT Monitor
After=network-online.target

[Service]
User=wafmonitor
WorkingDirectory=/opt/waf-monitor
EnvironmentFile=/opt/waf-monitor/.env
ExecStart=/opt/waf-monitor/.venv/bin/gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 4 app:app
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Then: `sudo systemctl daemon-reload` and `sudo systemctl enable --now waf-monitor`. An `EnvironmentFile` expects lines in the format `NAME=value` without quotation marks; the `.env.example` fits that.

### If something does not work

- **"flask: command not found" or "No module named flask":** The environment is not active (step 3) or the packages are missing (step 4).
- **"Address already in use":** The port is in use. Choose another one, for example `--port 8081`.
- **Page not reachable from another computer:** You are still bound to `127.0.0.1` (see table) or the firewall blocks the port.

The database `waf_monitor.db` and the key `.secret_key` are created automatically next to `app.py` and stay between starts.

## 5. Certificates: NetScaler's own certificate and your own CA

This section decides whether the login works. Read it before you sign in for the first time.

### What is this about?

The tool connects to the NetScaler over HTTPS and checks that the NetScaler is who it claims to be. Two things have to be right for that:

1. The NetScaler's certificate must come from an authority (CA) that the tool trusts. The tool trusts only the CAs you give it in a file.
2. The address you type at login must appear in the certificate. For an IP address it has to be entered as an IP SAN; the name in the CN field alone is not enough.

The NetScaler ships with a self-signed certificate. Every self-signed certificate is unknown to the tool at first, just as the browser shows a warning. The file you put the certificate or CA into is called the **CA bundle** in the tool. It has the PEM format, a text file with `-----BEGIN CERTIFICATE-----`.

### Which way fits you?

| Your situation | Your way | Security |
| --- | --- | --- |
| The NetScaler uses a certificate of your own CA (company CA) | **Way B**: store the CA chain as the bundle | high |
| The NetScaler still uses its own default certificate | **Way A**: store this certificate as the bundle | good, as long as the certificate fits |
| Lab without maintained certificates | **Way C**: switch the check off | none, lab only |
| Management of the NetScaler runs over HTTP only | **Way D**: use `http://` | no encryption, management network only |

The NetScaler's own certificates are the default server certificate `ns-server-certificate` (files `ns-server.cert` and `ns-server.key`) and the associated test root CA `ns-root.cert`. They are located on the NetScaler under `/nsconfig/ssl/`. The server certificate is served by the appliance's HTTPS management, so also by NITRO, which the tool talks to.

### Where the file goes (applies to ways A and B)

**With Docker:**

1. Create a subfolder `certs` in the project folder and copy the file into it, for example `certs/ns-ca.pem`. The project folder is visible in the container as `/app`, so the file is `/app/certs/ns-ca.pem`.
2. Open the `.env` and enter this line (the line `NETSCALER_CA_BUNDLE=` already exists, it is empty):

```
NETSCALER_CA_BUNDLE=/app/certs/ns-ca.pem
```

3. Re-create the container with the new setting: `docker compose up -d`. A plain `restart` does not re-read the `.env`.

**Without Docker:** Put the file anywhere, for example `/etc/waf-monitor/ns-ca.pem` or `C:\certs\ns-ca.pem`, set the variable `NETSCALER_CA_BUNDLE` to this path (section 4, step 5) and restart the tool.

If `NETSCALER_CA_BUNDLE` is set, the tool trusts **only** the certificates in this file for the NetScaler. Connections to Citrix and the NVD are not affected.

### Way A: use the NetScaler's own (self-signed) certificate

**Step A1: Get the certificate from the NetScaler.** On Linux, macOS or in WSL/Git Bash with `openssl`:

```bash
openssl s_client -connect <NSIP>:443 -showcerts </dev/null 2>/dev/null | openssl x509 -outform PEM > ns-ca.pem
```

Replace `<NSIP>` with the address of your NetScaler. This gives you exactly the certificate the NetScaler actually serves. Alternatively copy `ns-server.cert` from `/nsconfig/ssl/` via SFTP (for example with WinSCP) and rename the file to `ns-ca.pem`.

**Step A2: Check the content.** This is the most important step:

```bash
openssl x509 -in ns-ca.pem -noout -subject -issuer -dates -ext subjectAltName
```

Look at three things:

- **Dates:** The certificate must not have expired.
- **SAN list:** The address you will later sign in with (IP or host name) must be listed there. If it is missing, the check fails with a host name error, even with the right bundle. In that case you sign in with a name that is in the certificate (it must be resolvable from the tool computer), or you install a certificate of your own (way B).
- **Key length and signature:** Very old default certificates had extremely weak keys. For older versions Citrix mentions 512 bits and requires more than 1024 bits. Current software rejects such certificates even if they are in the bundle. `openssl x509 -in ns-ca.pem -noout -text` shows the key length.

**Step A3:** Put the file in place and enter the path (see above). **Step A4:** Sign in with exactly the address that is in the SAN list (section 6).

If the certificate is replaced on the NetScaler or expires, you have to fetch the file again.

### Way B: your own CA (company CA)

This is the clean permanent state: you replace the NetScaler's default certificate with a certificate from your CA and give the tool the CA. When a certificate is renewed you do not have to change anything on the tool as long as the CA stays the same.

**Step B1: Replace the certificate on the NetScaler.** Have your CA issue a server certificate for the NetScaler. It must contain the address under which you reach the NetScaler (SAN entry for the DNS name and, if you sign in by IP, also for the IP). Bind it on the NetScaler to the internal management interface. Citrix describes the procedure in the support article [CTX122521](https://support.citrix.com/external/article/CTX122521/how-to-replace-the-default-certificate-o.html) ("How to replace the default certificate of a NetScaler appliance with a trusted CA certificate").

**Step B2: Provide the CA chain as a PEM file.** You need the certificate of the root CA and, if present, of every intermediate CA, together in **one** file:

```bash
cat root-ca.pem intermediate-ca.pem > ns-ca.pem
```

Windows PowerShell: `Get-Content root-ca.pem, intermediate-ca.pem | Set-Content ns-ca.pem`. If you have the CA as `.cer` or `.crt` in binary format (DER), convert it first: `openssl x509 -inform der -in ca.cer -out ca.pem`. The finished file must begin with `-----BEGIN CERTIFICATE-----`.

**Step B3:** Put the file in place and enter the path (see above). **Step B4:** Sign in with the DNS name that is in the certificate.

### Way C: switch the check off (lab only)

Enter in the `.env`:

```
NETSCALER_VERIFY_TLS=false
```

Leave `NETSCALER_CA_BUNDLE` **empty** while doing so; a path that is set takes precedence. Then `docker compose up -d` (without Docker: set the variable and restart). The tool then does not check the certificate at all. Someone on the network could pose as the NetScaler and capture your credentials. Never use this in production.

### Way D: HTTP instead of HTTPS

If the NetScaler offers management over HTTP only, type the address with the scheme at login: `http://10.0.0.1`. Without a scheme the tool uses HTTPS. Alternatively set `NETSCALER_PROTOCOL=http` in the `.env`. User name, password and session token then travel unencrypted over the network. This is only acceptable in a sealed-off management network.

### Error messages at login

The messages appear in the language of the interface; the wording below describes their meaning.

| Message | Cause | Solution |
| --- | --- | --- |
| "The NetScaler's TLS certificate could not be verified…" | Certificate unknown, expired, weak, or the address is not in the certificate | Go through way A or B, check A2. Check that the path in `NETSCALER_CA_BUNDLE` exists in the container (`/app/certs/…`). In a lab way C. |
| "No connection to the NetScaler…" | Address wrong, port 443 blocked, or the NetScaler speaks HTTP only | Check reachability (section 2), otherwise way D |
| "Invalid address…" | The address contains a path, credentials or special characters | Only IP or host name, optionally with `http://`, `https://` and `:port` |
| "Login failed. Please check IP, user name and password." | Credentials wrong, or the user may not use NITRO | Test the credentials in the NetScaler GUI |

## 6. First login

Prerequisite: The tool is running (section 3 or 4) and you have sorted out the certificate topic (section 5).

1. Open the address of the tool in the browser, with Docker for example <http://localhost:8080>.
2. In the field for the NetScaler address enter the IP or host name, for example `10.0.0.1` or `ns.example.com`. Optionally with scheme and port: `https://ns.example.com:8443` or `http://10.0.0.1`. If you chose way A or B from section 5, use exactly the address that is in the certificate.
3. Enter the user name and password of the NetScaler user.
4. Click the login button.

On success you land on the WAF Dashboard. The tool checks the credentials directly against the NetScaler. The password is not stored; the session token lives only in the tool's memory, not in the browser.

**Language:** The interface follows the browser language (German, Italian, French, English, otherwise English). Navigation, page frames and labels of WAF, BOT, SSL and Hardening are available in all four languages. The texts of the individual Hardening checks exist in German and English (Italian and French show the English text). Dialogs and server messages of the WAF relaxation actions and of the BOT and SSL actions are still German-only.

**Logging out:** "Log out" also ends the session on the NetScaler. After a restart of the tool or after 8 hours without activity (`SESSION_LIFETIME_MINUTES`) you have to sign in again.

**Login fails?** Read the message and use the table at the end of section 5.

### How the interface is laid out

At the top there is the navigation with three areas:

| Entry | Content |
| --- | --- |
| **WAF** | Dashboard (viewing and the switches of the checks) and Configuration (linking by drag & drop) |
| **BOT** | The same for Bot Management |
| **SSL** | Create SSL profiles (BSI, NIST, Compatible) and bind them to vServers |
| **Logging** | Live log of WAF and BOT together |

The counters in the navigation apply to both modules.

## 7. Operation: WAF

The terms in brief first: A **profile** defines which attacks are checked. A **policy** says for which traffic a profile applies. A **vServer** is the virtual server that accepts the traffic. The policy is **bound** to the vServer.

### 7.1 First goal: check CEF logging

The WAF entries in the tool come from `ns.log` in CEF format. If CEF logging is off on the NetScaler (the default), nothing appears in the log.

1. Open **WAF > Dashboard**. The tool checks the setting when it opens.
2. If you see a message "CEF logging not active", click **Enable CEF logging** and confirm.
3. The tool does what `set appfw settings -CEFLogging ON` does. This applies globally to all WAF profiles; your user needs the right to change AppFW settings.

Only new events are written in CEF format. Old lines in `ns.log` stay as they are. If the NetScaler does not report the setting at all, the tool shows no notice. The same message with the button also exists on the Logging page.

### 7.2 Dashboard: view and switch checks

1. Open **WAF > Dashboard**. You see three areas: policies, default profiles and custom profiles.
2. Click a **policy**. You see the bound vServers, the rule expression and the comment.
3. Click a **profile**. You see its security checks.
4. For each check there are switches for **Learning**, **Block**, **Stat** and **Log**. If a check has no Learning, that box is missing because the NetScaler does not offer it there.
5. Click **Save** to write the change to the NetScaler immediately. **Discard** reverts it without sending anything.

Default profiles are predefined by the NetScaler and cannot be changed. To change things, use a custom profile.

### 7.3 Logging: view hits and create exceptions

1. Open **Logging**. The list refreshes itself; you set the interval at the top.
2. **Search:** Enter a keyword or a transaction ID. With "Blocked" / "Not blocked" you filter by action. The **Source** dropdown (All / WAF / BOT) filters by module and is remembered in the browser.
3. **Fetch now** retrieves new entries immediately. **Clear list** only hides the current display; `ns.log` itself is untouched.
4. Every entry has a badge **WAF** or **BOT**.
5. The transaction ID (WAF) and the session ID (BOT) are links. A click sets them as the search filter, and you see everything that belongs to them.
6. Click an entry for the details.

**Create an exception (relaxation rule) from a hit:** If the WAF blocks legitimate traffic (false positive), proceed like this:

1. Click the blocked hit in the log.
2. If a button for an exception appears in the details, click it. The tool first shows a suggestion.
3. Check the suggestion, then confirm. The tool creates the rule in the right profile.

The button exists for SQL injection, command injection, cookie consistency, CSRF, buffer overflow, start URL and deny URL. For cookie consistency you can alternatively switch to "Transform". There is no exception button for BOT entries.

The function is available only if the hit contains enough information. If the NetScaler rejects the rule, the tool shows its error text unchanged.

### 7.4 Configuration: drag & drop

Open **WAF > Configuration**. There are four columns: signature categories, signatures, WAF profiles, vServers. You work from left to right.

**Create a custom WAF profile**

1. In the WAF profiles column click **+ Add**.
2. Enter a name and confirm.

**Bind a profile to a vServer**

1. Drag the profile with the mouse onto a vServer (LB or CS).
2. A dialog opens. Give a policy name and choose the rule (by host name, URL or as a free expression). The tool generates the expression for you and suggests a priority.
3. Confirm. The tool creates the policy and binds it.

**Detach a policy from the vServer again (unbind)**

1. At the bound policy on the vServer click **Remove**.
2. Confirm the question.
3. The policy and the profile stay on the NetScaler and can be bound again.

**Assign signatures to a profile:** Drag a signature from the signatures column onto a profile.

**Signature categories and rule database**

1. **+ Add** in the categories column creates a category, for example IIS, Apache or WordPress. The tool collects matching CVEs from the NVD (the first 15 hits per search term) and from the loaded rule sets.
2. **Update rule database** downloads the public Citrix signature file and four files of the free ET Open rule set. The tool computer needs internet for this.
3. **Create in NetScaler** builds a signature object from the matching rules. For CVEs without a Citrix rule the tool translates a simple Snort rule into a native rule where possible. These rules block and log like Citrix's own, but have not been tested on your traffic. Watch the Logging page afterwards for false positives.
4. If the NetScaler rejects the import file, the tool repeats the import with the Citrix rules only and tells you.

### 7.5 Changes are saved automatically

Every change the tool makes on the NetScaler is saved at the end of the action with `save ns config`, once per action. Pure read actions do not trigger a save. If saving fails, for example because of missing rights, the change stays active, but the message warns that it is **not saved** and will be lost at the next restart of the NetScaler. The behavior can be switched off with `NETSCALER_AUTO_SAVE=false`; then you save yourself.

Every delete, create and unbind action asks first and reports success or error afterwards. If the NetScaler reports an error, you see its text unchanged.

## 8. Operation: BOT

Bot Management works like the WAF pages, only with bot profiles and bot policies. The steps from section 7 apply accordingly. Here is what is different.

### 8.1 BOT > Dashboard

1. Open **BOT > Dashboard**: policies, default profiles and custom profiles.
2. Default profiles are the built-in ones (BOT_BYPASS, BOT_BLOCK, BOT_DROP, BOT_LOG, BOT_RESET, BOT_STATS and anything the NetScaler marks as immutable). All others are custom profiles.
3. Click a profile. You see the checks: Allow List, Block List, Rate Limit, Device Fingerprint, IP Reputation, Trap and TPS.
4. The **ON/OFF** checkbox of a check is written to the NetScaler immediately. If the NetScaler rejects it, it jumps back.
5. Open a check to see its settings. There you change with **Save** and revert with **Discard**.
6. Device Fingerprint and Trap have fields for action and URL. Under **General** you find the signature (dropdown of your own signatures; an empty choice removes the assignment; the built-in default signatures cannot be assigned), the error URL and the comment.
7. Block List, Allow List, Rate Limit and IP Reputation have lists with entries. You can add and delete entries; changing means deleting and adding again.

Not implemented are the entry lists for TPS, Captcha, Trap Insertion and Keyboard/Mouse.

### 8.2 BOT > Configuration

The columns are signatures, profiles, vServers.

**Create a bot signature (clone)**

1. The built-in default signatures are read-only. For one, click **Clone**.
2. Enter a name (at most 31 characters).
3. The tool copies the default file `/netscaler/default_bot_signatures.json` to `/var/tmp` on the NetScaler and imports it under your name.

**Delete a custom signature:** **Delete** on a custom signature. The NetScaler refuses it as long as a profile still uses it.

**Check for updates**

1. Click **Check for updates**. The tool compares your custom signatures with the newest Citrix version that matches the firmware release of your NetScaler (for example 13.1, 14.1 or 15.1).
2. Choose who downloads the files: **NetScaler itself** (the appliance needs internet and DNS) or **This tool** (for a NetScaler without internet: the tool serves the files briefly, gives the NetScaler its own address as the signature URL and then always restores the original URL).
3. Confirm the update. Outdated signatures are updated.

If there is no file for your release yet, the tool takes the next lower release and tells you.

**Assign a signature to a profile:** Drag a custom signature onto a bot profile by drag & drop. The profile card then shows the assigned signature.

**Create a bot profile and bind it to a vServer**

1. **+ Add** at the bot profiles creates a profile.
2. Drag the profile onto a vServer. The dialog is the same as for WAF: policy name, rule type (host name, URL or free expression) and suggested priority (highest existing plus 10, otherwise 100).
3. Confirm. The tool creates the bot policy and binds it.

**Remove (unbind):** As with WAF, with **Remove** at the bound bot policy on the vServer.

### 8.3 BOT in the log

Bot entries appear on the Logging page with the badge **BOT**. With the "Blocked" filter they count as blocked if their action is drop, block, reset or redirect. A click on the session ID shows all entries of that session. There are no exception buttons for bot entries.

### Note on verification

The field names of the bot profiles, the cloning of signatures, the update through the tool's own download server and the removal (unbind) were not verified on a real NetScaler. If you try any of it for the first time, do so in a test environment. The NetScaler's error text is shown unchanged if it rejects an action.

## 9. Operation: SSL

The page **SSL > Configuration** sets up SSL profiles for the front end of the NetScaler. It works like the WAF configuration: profiles are cards, vServers are the targets you drag them onto.

### 9.0 Dashboard

**SSL > Dashboard** shows key figures (profiles, SSL vServers, vServers without profile, with TLS 1.0/1.1 enabled, with PQC), the profiles (split into default and custom profiles), the SSL vServers and the SSL services. As on the WAF and BOT dashboards, rows expand: a profile shows type, protocols, curves, settings, cipher suites and the targets that use it; vServers and services show state, IP/port and profile. Names are links: from a profile to its vServers/services and back, and **Open in configuration** jumps to the matching place on the configuration page. Legacy protocols are marked in yellow. Clicking a key figure filters the page to the matching rows. **Clear filter** (or clicking the key figure again, or the Esc key) shows everything again.

### 9.1 Enable the default profile

If the SSL default profile is not enabled on the NetScaler, the page shows a notice at the top with the button **Enable default profile**. Note: this **cannot be undone** (neither in the GUI nor via CLI). All SSL vServers and services get the default profiles, and custom backend settings may be lost. Back up `ns.conf` first. The dialog requires a checkbox for that. Afterwards the tool saves the configuration automatically.

### 9.2 New cipher groups: BSI, NIST, Compatible

The area **New cipher groups** offers three templates. The name follows the scheme `<source>_<year>`:

| Cipher group | Content |
| --- | --- |
| `BSI_2026` | After BSI TR-02102-2: TLS 1.2 and 1.3 only, forward secrecy only, AES-GCM/ChaCha20 |
| `NIST_2026` | After NIST SP 800-52 Rev. 2: TLS 1.2 and 1.3, AES-GCM only (no ChaCha20) |
| `KOMPATIBEL_2026` | Broader choice for older clients: additionally ChaCha20 and CBC-SHA2, no TLS 1.0/1.1 |

**Details** shows the cipher suites in their order. Struck-through suites (for example the CCM suites that BSI also lists) are not offered by the NetScaler. **Create cipher group + profiles** creates the **cipher group** plus a **front-end** and a **back-end profile** (`<name>_FRONTEND` / `<name>_BACKEND`, for example `BSI_2026_FRONTEND`). The group is bound to both profiles, and the front-end profile also gets the recommended curves (including PQC `X25519_MLKEM768`, TLS 1.3 only). The dialog shows the recommended settings beforehand: TLS 1.2 and 1.3 on, SSL 3.0/TLS 1.0/1.1 off, deny client-initiated renegotiation (front end) or insecure renegotiation (back end), session reuse on with a 300 s timeout; **HSTS** is on in the front-end profile (`max-age` 31536000 = 1 year, without `includeSubDomains`/`preload`; this is a practical recommendation, not a BSI requirement – first check that all services behind the vServer will keep serving HTTPS). SNI stays off (depends on the vServer). Also set: front end `ersa` off, `strictsigdigestcheck` on, `dhekeyexchangewithpsk` NO; back end `strictsigdigestcheck` on. Deliberately not set: `includeSubDomains`/`preload`, `serverauth` (needs a CA binding on the back end), `clientauth`, `ocspstapling` (needs an OCSP responder). If the appliance rejects an extra field it is named in the message and skipped. **Nothing is bound to a vServer or service.** Existing profiles with the same name are never changed. Whatever the appliance rejects is skipped and listed in the message. An existing group is never overwritten. Use the **Delete** link on the card to remove it again (only while no profile uses it), for example to recreate it after a catalog update.

The created groups appear as cards in the area **Cipher groups** (below "Ciphers and curves", catalog groups with a coloured edge) and are dragged onto a custom profile (see 9.3a). **Details** shows the group's ciphers, **Delete** removes a group that is not predefined. **Add group** defines your own group: enter a name and tick ciphers (the order of selection is the priority; a search box filters the list). It can also be bound to profiles by drag and drop. Curves and PQC (`X25519_MLKEM768`, effective with TLS 1.3 only) belong to the profile and also come from the palette.

**Update:** The **Update** button looks at the public BSI and NIST pages for a newer edition than the one the catalog is based on (BSI TR-02102-2 2026-01, NIST SP 800-52 Rev. 2). It reports "no newer edition", "new edition found", "under revision" or "source not reachable". It does **not** change the catalog and does not read cipher lists from the PDFs. On "new edition" you review the document and add a new entry to the catalog (`ssl_policies.py`). The dialog suggests a name, for example `BSI_2027`. **Naming rule:** `<source>_<year of the edition>`. If we correct an entry within the same edition (cipher name, order), a new entry `<source>_<year>_r2` (`_r3` …) is created; the card shows the catalog revision. An existing group is never overwritten. To switch over, create the new group and swap it on the profile by drag and drop with "Replace" (9.3a). The tool needs internet access to bsi.bund.de and csrc.nist.gov for this.

> **Note on the settings:** BSI and NIST name topics (protocols, renegotiation, session reuse), not ready-made NetScaler parameters. The values are my translation and have not been verified on an appliance. Adjust them in the profile details or the GUI if needed.

> **Important:** The lists are derived from public summaries. The original BSI PDF could not be retrieved when this was written. Compare them with the original documents before production use.

### 9.3 Bind a profile to a vServer

**Existing SSL profiles** lists all profiles on the appliance. Drag a front-end profile onto an SSL vServer (LB or CS) in the list below. The dialog shows profile and vServer and warns if the vServer already uses another profile (it will be replaced). New connections use the profile immediately. Clients that only support older methods can then no longer connect, so try it on a test vServer first.

### 9.3a Create custom profiles and bind ciphers

1. In the area **Existing SSL profiles** click **Create custom profile**. Choose name, type (front end or back end) and settings: protocols, deny renegotiation, session reuse and timeout, and for front end also SNI and HSTS. A warning appears for SSL 3.0, TLS 1.0 and TLS 1.1. The option "Remove the default assignment" is on by default, so the profile starts empty.
2. The area **Ciphers, groups and curves** lists all individual ciphers of the appliance, the cipher groups (including `BSI_2026` & co. from 9.2) and the curves (search box on top). Entries marked yellow are considered outdated. Drag an entry onto your profile's card and confirm. It is appended to the end of the priority list, so the order of binding is the priority. Curves exist for front-end profiles only. **For a cipher group**, the tool asks if the profile already has entries: **Append at the end** (default, the group gets the next priority after the existing ones) or **Replace** (the group is bound first, then the old entries are unbound; if the profile is already bound to vServers/services, the new selection applies immediately).
3. **Details** on the profile card shows the profile's settings (protocols, renegotiation, session parameters, SNI, HSTS etc., as far as the NetScaler returns them) and the bound entries. Use ✕ to unbind an entry. Use the **Delete** link on the card to remove the profile (only while it is not bound anywhere).
4. Then drag the profile onto a vServer (front end) or service (back end). A profile without ciphers cannot be bound because no handshake would be possible.

**Custom cipher groups:** Use **+ Add group** to pick ciphers and give a name. If not a single cipher can be bound, the empty group is removed again and the NetScaler's reply is shown in the message. To add another single cipher, drag it from the list onto the card of your **own** group and confirm; it is appended at the end. Predefined and catalog groups cannot be changed this way.

Built-in default profiles are read-only. If the appliance cannot return its cipher list, the page shows the catalog ciphers instead and says so.

### 9.4 Back-end profiles for services

Profiles are shown in two separate areas: **SSL profiles – front end** and **SSL profiles – back end**. The button for creating a custom profile is in both areas and presets the type.

Create back-end profiles (connection from the NetScaler to the server) as a custom profile of type **Back End** (9.3a) and fill them with cipher groups or ciphers. The catalog groups from 9.2 work for front end and back end. Curves and PQC exist for front-end profiles only. Drag the profile onto a service or service group in the area **SSL services (back end)**. Front-end profiles cannot be dropped there, and back-end profiles cannot be dropped on vServers. If the server does not support the ciphers, the handshake fails, so try a test service first.

### 9.5 Remove a profile from a vServer or service

Each vServer and service row can be expanded. If a profile that is not built-in is bound there, a **Remove** button appears. It unbinds the profile. With the default profile enabled the vServer then uses `ns_default_ssl_profile_frontend` again (a service uses `ns_default_ssl_profile_backend`), otherwise it has no profile. The profile itself is kept.

### Note on verification (SSL)

The NITRO object and field names, the cipher names (they differ by NetScaler version and platform), the name of the PQC group and enabling the default profile have not been verified on a real NetScaler. Test in a test environment.

## 9a. Operation: Hardening

**Hardening** in the sidebar checks the running NetScaler configuration against established hardening recommendations, including the Citrix Secure Deployment Guide and Carl Stalhood. It reads the current configuration through NITRO, not the text of `ns.conf` (which omits default values).

The page shows KPIs at the top and below them **only the findings**, grouped by area and with a risk level (high, medium, low).

0. **Filter:** Clicking a tile (Findings, High/Medium/Low risk, Fixable, Notice only) shows only the matching items. Clicking again clears the filter. "Select recommended" and "Select none" only affect visible items.
1. **Expand a row:** description, affected objects, a CLI preview and input fields, for example syslog server, NTP server, thresholds or hostname. The CLI preview updates while you type. Fields marked * are required.
2. **"Apply" checkbox:** A ticked item is applied when you run, an unticked one is ignored. No box is ticked at the start, so you decide each item yourself. The "Select recommended" button ticks only items that need no input and carry no "Lock-out risk" or "Traffic impact" badge. Rows labelled "Notice" have no checkbox because they cannot be applied automatically (for example architecture, ACLs).
3. **Run** (bottom): a dialog lists the exact commands. Risky items must be confirmed one by one. The result then shows what worked per item and step. Items that are already compliant are skipped. The configuration is saved automatically.

   **Undo file:** The confirmation dialog offers "Download undo commands first", and after running there is "Download undo commands (.txt)". The text file contains NetScaler CLI commands that restore the values read beforehand, most recently applied items first, ending with `save ns config`. Because the configuration is saved automatically, download the file before risky changes: if the connection drops afterwards, you will not receive it after running. Items without an automatic way back (for example saving the configuration) are marked in the file.

Important: **management GUI over HTTPS only**, **restrictAccess** and disabling management access on SNIPs can lock you or this tool out if you are connected through them. Check how you manage the appliance first. **HA fail-safe** is not synchronized and applies only to the node you are logged in to.

The collapsed section "Not automatically checkable" lists items, for example SSH hardening, that cannot be checked through NITRO. Checks whose object could not be read are reported as "not evaluable" and never counted as compliant.

The NITRO object and field names have not been verified on a real appliance. Test in a lab first.

## 10. Good to know: security and settings

### Security at a glance

- **Tool to NetScaler:** HTTPS with certificate verification is the default. `http://` or `NETSCALER_VERIFY_TLS=false` only in a lab.
- **Browser to tool:** The web interface speaks plain HTTP only, and the login form sends the NetScaler password. Do not use it across an insecure network. Two ways: make the tool reachable locally only (Docker: enter `"127.0.0.1:8080:8000"` under `ports:` in `docker-compose.yaml`; without Docker `127.0.0.1` is already the default), or put a reverse proxy with TLS in front (nginx, Traefik, Caddy), publish only the proxy and set `SESSION_COOKIE_SECURE=true`.
- **Who gets in?** The tool has no user management of its own. Anyone who can reach the page and has valid NetScaler credentials can sign in and make changes with the rights of that user. Restrict access with a firewall and use a user with minimal rights on the NetScaler.
- **Credentials:** They never belong in the `.env`. You type IP, user and password at every login.
- **Sessions:** The session token lives only in the tool's memory. The browser only gets a signed cookie without a password.
- **Container:** It runs without administrator rights and with a read-only file system.

### All settings (`.env` or environment variables)

| Setting | Default | What for |
| --- | --- | --- |
| `SECRET_KEY` | random, is stored | Signs the session cookie. Leaving it empty is fine: the tool generates a key on first start (`.secret_key` next to the database). |
| `NETSCALER_PROTOCOL` | `https` | Protocol for an address without a scheme (`https` or `http`). |
| `NETSCALER_VERIFY_TLS` | `true` | `false` switches the certificate check off (lab only). |
| `NETSCALER_CA_BUNDLE` | empty | Path to the PEM file with the CA or certificate of the NetScaler. Takes precedence over `NETSCALER_VERIFY_TLS`. |
| `NETSCALER_AUTO_SAVE` | `true` | `save ns config` after every change. |
| `WAF_MONITOR_DB_PATH` | next to `app.py` (Docker: `/data/waf_monitor.db`) | Location of the local database. |
| `SESSION_COOKIE_SECURE` | `false` | `true` as soon as the tool is reachable over HTTPS (reverse proxy). |
| `SESSION_LIFETIME_MINUTES` | `480` | Idle time until the login expires. |
| `HOST`, `PORT`, `FLASK_DEBUG` | `127.0.0.1`, `5000`, off | Only for the direct start `python3 app.py`. |
| `NVD_API_KEY` | empty | Raises the request limit of the CVE search from 5 to 50 per 30 seconds. Free at nvd.nist.gov/developers/request-an-api-key. |

You create the `.env` with `cp .env.example .env`. An entry has the form `NAME=value`, one line per setting, without quotation marks. After every change with Docker: `docker compose up -d`.

**Generate your own `SECRET_KEY` (optional):**

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Enter the 64 characters unchanged after `SECRET_KEY=`. If the value changes later, everyone has to sign in again; no data is lost.

### Data and cleaning up

- The local database (signature categories, rule database) and the key live in the volume `waf-data` with Docker, next to `app.py` without Docker.
- To remove everything safely (Docker): `docker compose down -v` also deletes the volume and with it the local database. Everything the tool created on the NetScaler stays there.
- The tool runs with **one** worker; this is intentional. Do not raise this number.

## 11. Troubleshooting and glossary

### Troubleshooting

| Problem | Likely cause | Solution |
| --- | --- | --- |
| Login page does not load | Container not running, wrong port, firewall | `docker compose ps`, `docker compose logs`; check port 8080 (section 3) |
| `docker compose up` aborts: `.env` missing | File not created | `cp .env.example .env` |
| Login: certificate cannot be verified | Self-signed or unknown certificate, address not in the certificate | Section 5 |
| Login: no connection | Address wrong, port 443 blocked, only HTTP active | Test reachability, if needed `http://<IP>` |
| Login: credentials wrong | User, password or NITRO right | Test in the NetScaler GUI |
| You are suddenly logged out | Idle time expired or tool restarted | Sign in again; time via `SESSION_LIFETIME_MINUTES` |
| No WAF entries appear in Logging | CEF logging off on the NetScaler | Section 7.1; also check whether WAF traffic arrives at all |
| "Change not saved" | The user lacks the right for `save ns config` | Save on the NetScaler or extend the rights |
| NetScaler rejects an action | Missing rights, name conflict, object in use | The NetScaler's error text is in the message |
| "Update rule database" fails | The tool computer has no internet | Allow access to the download servers |
| Signature update "NetScaler itself" fails | Appliance without internet or DNS | Choose the option "This tool" |
| With several gunicorn workers logins are gone | Sessions live in the memory of one process | Exactly `--workers 1` |

For anything unclear the logs help: `docker compose logs -f` (Docker) or the output in the terminal (without Docker).

### Glossary

| Term | Meaning |
| --- | --- |
| **NetScaler** | Application delivery controller from Citrix / Cloud Software Group. Distributes and protects web traffic. |
| **NSIP** | Management IP address of the NetScaler. |
| **NITRO** | REST interface of the NetScaler. The tool uses it for everything. |
| **WAF / AppFW** | Web Application Firewall: detects and blocks attacks such as SQL injection. |
| **BOT** | Bot management: detects automated access. |
| **Profile** | Set of checks that defines what is checked. |
| **Policy** | Rule that says for which traffic a profile applies. |
| **vServer** | Virtual server (LB or CS) that accepts requests. |
| **Bind / unbind** | Link a policy to a vServer or detach it again. |
| **Signature** | Collection of detection rules, for example for known vulnerabilities (CVE). |
| **CVE** | Identifier of a known security vulnerability, for example CVE-2024-12345. |
| **Relaxation rule** | Exception rule that allows a particular hit in the future. |
| **False positive** | Harmless traffic that is blocked by mistake. |
| **CEF** | Log format that the WAF writes and this tool reads. |
| **ns.log** | Log file of the NetScaler. |
| **PEM** | Text format for certificates (`-----BEGIN CERTIFICATE-----`). |
| **CA** | Certificate authority that issues certificates and vouches for their authenticity. |
| **SAN** | List of names and IPs a certificate is valid for. |
| **Self-signed** | Certificate that vouches for itself and has no CA. |
| **CA bundle** | File with the CAs the tool trusts. |
| **Docker / container** | Packaging in which the tool runs together with Python. |
| **Volume** | Permanent storage of a container (`waf-data`). |
| **venv** | Python environment of its own for the tool. |
| **Reverse proxy** | Server in front of the tool that takes over HTTPS (nginx, Traefik, Caddy). |
