# WAF & BOT Monitor – Benutzerhandbuch

*English version: [USERGUIDE.en.md](USERGUIDE.en.md)*

## 1. Worum geht es?

Der WAF & BOT Monitor ist eine Web-Oberfläche, mit der du die Web Application Firewall (WAF) und das Bot-Management deines NetScalers ansiehst und bedienst – im Browser, ohne Kommandozeile.

Das Tool läuft auf einem eigenen Rechner oder Server und spricht mit dem NetScaler über dessen Verwaltungsschnittstelle (NITRO). Es speichert keine NetScaler-Zugangsdaten.

**Was du damit tun kannst**

- **Ansehen:** WAF-Policies und -Profile sowie Bot-Policies und -Profile, getrennt nach Standard- und eigenen Profilen.
- **Mitlesen:** Das WAF- und Bot-Log (`ns.log`) live, mit Suche und Filter.
- **Ausnahmen anlegen:** Aus einem blockierten WAF-Treffer wird mit wenigen Klicks eine passende Ausnahmeregel (Relaxation Rule) im Profil.
- **Verknüpfen per Drag & Drop:** Ein Profil auf einen vServer ziehen, um die Policy anzulegen und zu binden. Auch Signaturen lassen sich so einem Profil zuweisen.
- **Entfernen:** Eine Policy mit einem Klick wieder vom vServer lösen (Unbind).
- **Signaturen pflegen:** Auf Updates prüfen, aktualisieren, Standard-Signaturen klonen.
- **Automatisch speichern:** Jede Änderung wird am NetScaler mit `save ns config` gespeichert.

**Was das Tool nicht ist**

- Kein Ersatz für die NetScaler-GUI: Es deckt WAF, BOT und SSL-Profile ab, nicht die gesamte Konfiguration.
- Keine eigene Benutzerverwaltung: Jeder, der die Seite öffnen kann, kann sich mit eigenen NetScaler-Zugangsdaten anmelden. Beschränke den Netzwerkzugriff entsprechend (siehe Abschnitt 10).

**Zuerst lesen:** Das Tool ist kostenlos und wird so bereitgestellt, wie es ist, ohne Garantie und ohne Support. Es verändert deinen NetScaler. Probiere es zuerst an einem Testsystem aus und sichere vorher die NetScaler-Konfiguration.

## 2. Was du vorher brauchst

Plane etwa 15 Minuten ein. Hake diese Liste ab, bevor du mit der Installation beginnst.

| Was | Wofür | So prüfst du es |
| --- | --- | --- |
| Ein Rechner oder eine kleine VM (Linux, Windows oder macOS) | Hier läuft das Tool. Er muss durchlaufen, solange du es nutzen willst. | – |
| Docker mit Docker Compose **oder** Python 3.12 | Eines von beiden reicht (Abschnitt 3 oder 4). | `docker --version` bzw. `python3 --version` |
| IP-Adresse oder Hostname deines NetScalers (NSIP) | Ziel der Anmeldung | Du kannst die Verwaltungsoberfläche des NetScalers im Browser öffnen. |
| NetScaler-Benutzer mit Passwort | Anmeldung am Tool | Er darf in der NetScaler-GUI WAF, Bot, vServer und Signaturen ändern. Im Lab reicht `nsroot`; in Produktion besser ein eigener Benutzer. |
| Netzwerkweg vom Tool-Rechner zum NetScaler, Port 443 (HTTPS) | Das Tool spricht über die NITRO-Schnittstelle mit dem NetScaler. | Linux/macOS: `curl -k -I https://<NSIP>`; Windows: `Test-NetConnection <NSIP> -Port 443` |
| Aktueller Browser (Chrome, Edge, Firefox) | Bedienung des Tools | – |
| Internetzugang des Tool-Rechners (optional) | Für „Regeldatenbank aktualisieren“, die CVE-Suche und das Signatur-Update „Dieses Tool“ | – |

Den Projektordner mit dem Tool (die Dateien `app.py`, `Dockerfile`, `docker-compose.yaml`, `requirements.txt` und weitere) legst du auf dem Tool-Rechner ab, zum Beispiel per `git clone` oder als entpacktes ZIP. Alle folgenden Befehle führst du in diesem Ordner aus.

**Wichtig:** Das Tool schreibt am NetScaler. Probiere es zuerst in einer Testumgebung aus oder lege vorher ein Backup der NetScaler-Konfiguration an (in der GUI unter System > Backup and Restore).

## 3. Installation mit Docker (empfohlen)

Docker verpackt das Tool samt Python in einen Container. Du musst Python nicht selbst installieren, und das Tool läuft getrennt vom Rest des Rechners. Am Ende öffnest du eine Webseite im Browser.

### Schritt 1: Docker installieren

- **Windows und macOS:** Installiere „Docker Desktop“ von docker.com und starte es. Unter Windows richtet der Installer WSL 2 ein; ein Neustart kann nötig sein.
- **Linux:** Installiere Docker Engine **und** das Compose-Plugin nach der Anleitung für deine Distribution auf docs.docker.com.

Öffne danach ein Terminal (Windows: PowerShell) und prüfe beides:

```bash
docker --version
docker compose version
```

Beide Befehle müssen eine Versionsnummer ausgeben. Sonst ist Docker nicht richtig installiert oder nicht gestartet.

### Schritt 2: In den Projektordner wechseln

```bash
cd /pfad/zum/projektordner
```

In diesem Ordner liegen `Dockerfile`, `docker-compose.yaml` und `.env.example`. Prüfe mit `ls` (Windows: `dir`), dass du sie siehst.

### Schritt 3: Die Einstellungsdatei `.env` anlegen

Ohne diese Datei bricht `docker compose up` mit einer Fehlermeldung ab. Sie wird aus der Vorlage kopiert:

```bash
cp .env.example .env
```

Unter Windows PowerShell: `copy .env.example .env`.

Die Datei kannst du zunächst unverändert lassen. Die Standardwerte sind: Verbindung per HTTPS, Zertifikat des NetScalers wird geprüft, geheimer Schlüssel wird automatisch erzeugt. **Beachte:** Hat dein NetScaler ein selbstsigniertes Zertifikat (der Normalfall), schlägt die erste Anmeldung mit einem Hinweis fehl. Wie du das löst, steht in Abschnitt 5. Du kannst die `.env` jederzeit nachträglich ändern.

### Schritt 4: Bauen und starten

```bash
docker compose build
docker compose up -d
```

Der erste Build lädt das Python-Image und die Pakete herunter und dauert einige Minuten. `-d` startet das Tool im Hintergrund. Prüfe, ob es läuft:

```bash
docker compose ps
```

In der Liste muss der Container `waf-tool-container` mit dem Status „Up“ bzw. „running“ stehen.

### Schritt 5: Im Browser öffnen

- Auf dem Tool-Rechner selbst: <http://localhost:8080>
- Von einem anderen Rechner im Netz: `http://<IP-des-Tool-Rechners>:8080`

Du siehst die Anmeldeseite. Weiter geht es mit Abschnitt 6. Zuvor ein Blick auf Abschnitt 5, wenn dein NetScaler ein eigenes Zertifikat nutzt.

### Alltag mit Docker

| Ziel | Befehl (im Projektordner) |
| --- | --- |
| Logs ansehen (bei Fehlern) | `docker compose logs -f` (beenden mit Strg+C) |
| Tool stoppen | `docker compose down` |
| Tool wieder starten | `docker compose up -d` |
| Nach Änderung der `.env` neu anlegen | `docker compose up -d` |
| Auf neue Programmdateien aktualisieren | Neue Dateien in den Ordner legen, dann `docker compose build` und `docker compose up -d` |

Die lokale Datenbank (Signaturkategorien, Regeldatenbank) und der automatisch erzeugte Schlüssel liegen im Docker-Volume `waf-data`. Sie bleiben bei Neustarts und Updates erhalten.

### Wenn etwas nicht klappt

- **„env file .env not found“:** Schritt 3 fehlt. Lege die `.env` an.
- **„port is already allocated“:** Port 8080 ist belegt. Öffne `docker-compose.yaml` und ändere `"8080:8000"` in `"8081:8000"`. Dann erreichst du das Tool auf Port 8081.
- **Seite lässt sich nicht öffnen:** `docker compose ps` prüfen. Steht dort kein laufender Container, zeigt `docker compose logs` den Grund. Prüfe auch die Firewall des Tool-Rechners für Port 8080.
- **Ordner-Berechtigung:** Das Tool läuft im Container ohne Administratorrechte und schreibt nur in das Volume `waf-data`. Eigene Anpassungen am Ordner sind dafür nicht nötig.

Der Docker-Aufbau wurde in der Entwicklungsumgebung nicht gebaut und gestartet. Falls etwas Unerwartetes passiert, hilft `docker compose logs` weiter.

## 4. Installation ohne Docker

Das Tool ist eine normale Python-Anwendung (Flask). Du installierst Python, richtest eine eigene Umgebung für das Tool ein und startest es direkt.

### Schritt 1: Python 3.12 oder neuer installieren

- **Windows:** Lade den Installer von python.org. Setze im ersten Fenster den Haken **„Add python.exe to PATH“**.
- **macOS:** Installer von python.org oder `brew install python@3.12`.
- **Linux:** Paket deiner Distribution, zum Beispiel `sudo apt install python3 python3-venv python3-pip`.

Prüfe die Version im Terminal (Windows: PowerShell):

```bash
python3 --version
```

Unter Windows heißt der Befehl meist `python --version` oder `py --version`. Es muss 3.12 oder höher erscheinen (3.10 läuft auch, ist aber nicht mehr gepflegt).

### Schritt 2: In den Projektordner wechseln

```bash
cd /pfad/zum/projektordner
```

### Schritt 3: Eine eigene Python-Umgebung anlegen

Das heißt „virtuelle Umgebung“. Sie hält die Pakete des Tools getrennt vom Rest des Systems.

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Unter Windows PowerShell stattdessen:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Meldet PowerShell, Skripte seien gesperrt, führe einmalig `Set-ExecutionPolicy -Scope Process Bypass` aus und aktiviere erneut. Bei Erfolg steht `(.venv)` vor deiner Eingabezeile. **Diesen Schritt wiederholst du in jedem neuen Terminal, bevor du das Tool startest.**

### Schritt 4: Pakete installieren

```bash
pip install -r requirements.txt
```

Das lädt Flask und die weiteren Pakete in exakt den festgelegten Versionen.

### Schritt 5: Einstellungen setzen (optional)

Ohne Docker liest das Tool die Datei `.env` **nicht**. Einstellungen setzt du als Umgebungsvariable in dem Terminal, in dem du das Tool startest. Alle Werte sind optional. Typisch ist ein Zertifikat für den NetScaler (Abschnitt 5):

```bash
export NETSCALER_CA_BUNDLE=/pfad/zu/ns-ca.pem
```

Windows PowerShell: `$env:NETSCALER_CA_BUNDLE="C:\certs\ns-ca.pem"`

Diese Variablen gelten nur für das aktuelle Terminal. Alle verfügbaren Einstellungen stehen in Abschnitt 10.

### Schritt 6: Starten

Wähle eine Variante. Für den Einstieg nimm die erste.

| Variante | Befehl | Erreichbar unter | Wann |
| --- | --- | --- | --- |
| A: Flask-Testserver | `flask --app app run --port 8080` | http://127.0.0.1:8080, nur vom eigenen Rechner | Ausprobieren, Einzelplatz |
| B: Direktstart | `python3 app.py` | http://127.0.0.1:5000, nur vom eigenen Rechner | Entwicklung |
| C: gunicorn (Linux/macOS) | `gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 4 app:app` | http://localhost:8000 | Dauerbetrieb |
| D: waitress (Windows) | `pip install waitress`, dann `waitress-serve --port 8080 app:app` | http://localhost:8080 | Dauerbetrieb unter Windows (nicht getestet) |

Wichtig dabei:

- Um das Tool von anderen Rechnern aus zu erreichen, hängst du bei Variante A `--host 0.0.0.0` an, bei B setzt du `HOST=0.0.0.0` und bei C nimmst du `--bind 0.0.0.0:8000`. Das Tool spricht nur HTTP. Beachte die Sicherheitshinweise in Abschnitt 10.
- Verwende bei gunicorn **immer genau einen Worker** (`--workers 1`). Die Anmeldungen liegen im Speicher dieses einen Prozesses.
- Setze bei Variante B niemals `FLASK_DEBUG=1` zusammen mit `HOST=0.0.0.0`. Der Debug-Modus erlaubt Codeausführung im Browser.

Offne die Adresse aus der Tabelle im Browser. Du siehst die Anmeldeseite. Beenden: im Terminal Strg+C.

### Schritt 7: Beim nächsten Mal

Terminal öffnen, in den Projektordner wechseln, Umgebung aktivieren (Schritt 3, zweite Zeile), Variablen setzen (Schritt 5) und starten (Schritt 6). Neu installieren musst du nichts.

### Dauerbetrieb unter Linux (optional)

Damit das Tool nach einem Neustart des Rechners von selbst läuft, legst du einen systemd-Dienst an, zum Beispiel `/etc/systemd/system/waf-monitor.service` (nicht getestet, Pfade und Benutzer anpassen):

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

Danach: `sudo systemctl daemon-reload` und `sudo systemctl enable --now waf-monitor`. Eine `EnvironmentFile` erwartet Zeilen im Format `NAME=wert` ohne Anführungszeichen; die `.env.example` passt dazu.

### Wenn etwas nicht klappt

- **„flask: command not found“ oder „No module named flask“:** Die Umgebung ist nicht aktiv (Schritt 3) oder die Pakete fehlen (Schritt 4).
- **„Address already in use“:** Der Port ist belegt. Wähle einen anderen, zum Beispiel `--port 8081`.
- **Seite nicht erreichbar von anderem Rechner:** Du hast noch auf `127.0.0.1` gebunden (siehe Tabelle) oder die Firewall sperrt den Port.

Die Datenbank `waf_monitor.db` und der Schlüssel `.secret_key` entstehen automatisch neben `app.py` und bleiben zwischen den Starts erhalten.

## 5. Zertifikate: NetScaler-eigenes Zertifikat und eigene CA

Dieser Abschnitt entscheidet, ob die Anmeldung gelingt. Lies ihn, bevor du dich zum ersten Mal anmeldest.

### Worum geht es?

Das Tool verbindet sich mit dem NetScaler über HTTPS und prüft dabei, ob der NetScaler der ist, für den er sich ausgibt. Dazu muss zweierlei stimmen:

1. Das Zertifikat des NetScalers muss von einer Stelle (CA) stammen, der das Tool vertraut. Das Tool vertraut nur den CAs, die du ihm in einer Datei gibst.
2. Die Adresse, die du bei der Anmeldung eintippst, muss im Zertifikat stehen. Bei einer IP-Adresse muss sie als IP-SAN eingetragen sein; der Name im Feld CN allein genügt nicht.

Der NetScaler liefert ab Werk ein selbstsigniertes Zertifikat mit. Jedes selbstsignierte Zertifikat ist für das Tool zunächst unbekannt, genau wie der Browser eine Warnung zeigt. Die Datei, in die du das Zertifikat oder die CA legst, heißt im Tool **CA-Bundle**. Sie hat das Format PEM, eine Textdatei mit `-----BEGIN CERTIFICATE-----`.

### Welcher Weg passt zu dir?

| Deine Situation | Dein Weg | Sicherheit |
| --- | --- | --- |
| Der NetScaler nutzt ein Zertifikat deiner eigenen CA (Unternehmens-CA) | **Weg B**: CA-Kette als Bundle hinterlegen | hoch |
| Der NetScaler nutzt noch sein eigenes Standardzertifikat | **Weg A**: dieses Zertifikat als Bundle hinterlegen | gut, solange das Zertifikat passt |
| Lab ohne gepflegte Zertifikate | **Weg C**: Prüfung ausschalten | keine, nur im Lab |
| Die Verwaltung des NetScalers läuft nur per HTTP | **Weg D**: `http://` verwenden | keine Verschlüsselung, nur im Management-Netz |

Die NetScaler-eigenen Zertifikate sind das Standard-Serverzertifikat `ns-server-certificate` (Dateien `ns-server.cert` und `ns-server.key`) und die zugehörige Test-Root-CA `ns-root.cert`. Sie liegen auf dem NetScaler unter `/nsconfig/ssl/`. Das Serverzertifikat liefert die HTTPS-Verwaltung der Appliance aus, also auch NITRO, mit dem das Tool spricht.

### Wo die Datei hinkommt (gilt für Weg A und B)

**Mit Docker:**

1. Lege im Projektordner einen Unterordner `certs` an und kopiere die Datei hinein, zum Beispiel `certs/ns-ca.pem`. Der Projektordner ist im Container als `/app` sichtbar, die Datei also als `/app/certs/ns-ca.pem`.
2. Öffne die `.env` und trage diese Zeile ein (die Zeile `NETSCALER_CA_BUNDLE=` gibt es schon, sie ist leer):

```
NETSCALER_CA_BUNDLE=/app/certs/ns-ca.pem
```

3. Lege den Container mit der neuen Einstellung neu an: `docker compose up -d`. Ein einfaches `restart` liest die `.env` nicht neu ein.

**Ohne Docker:** Lege die Datei irgendwo ab, zum Beispiel `/etc/waf-monitor/ns-ca.pem` oder `C:\certs\ns-ca.pem`, setze die Variable `NETSCALER_CA_BUNDLE` auf diesen Pfad (Abschnitt 4, Schritt 5) und starte das Tool neu.

Ist `NETSCALER_CA_BUNDLE` gesetzt, vertraut das Tool für den NetScaler **nur** den Zertifikaten in dieser Datei. Die Verbindungen zu Citrix und zur NVD sind davon nicht betroffen.

### Weg A: das NetScaler-eigene (selbstsignierte) Zertifikat nutzen

**Schritt A1: Zertifikat vom NetScaler holen.** Auf Linux, macOS oder in WSL/Git Bash mit `openssl`:

```bash
openssl s_client -connect <NSIP>:443 -showcerts </dev/null 2>/dev/null | openssl x509 -outform PEM > ns-ca.pem
```

Ersetze `<NSIP>` durch die Adresse deines NetScalers. Das liefert genau das Zertifikat, das der NetScaler tatsächlich ausliefert. Alternativ kopierst du `ns-server.cert` per SFTP (zum Beispiel mit WinSCP) aus `/nsconfig/ssl/` und benennst die Datei in `ns-ca.pem` um.

**Schritt A2: Inhalt prüfen.** Das ist der wichtigste Schritt:

```bash
openssl x509 -in ns-ca.pem -noout -subject -issuer -dates -ext subjectAltName
```

Achte auf drei Dinge:

- **Daten:** Das Zertifikat darf nicht abgelaufen sein.
- **SAN-Liste:** Die Adresse, mit der du dich später anmeldest (IP oder Hostname), muss dort stehen. Fehlt sie, schlägt die Prüfung mit einem Hostname-Fehler fehl, auch mit dem richtigen Bundle. Dann meldest du dich mit einem Namen an, der im Zertifikat steht (er muss vom Tool-Rechner auflösbar sein), oder du setzt ein eigenes Zertifikat ein (Weg B).
- **Schlüssellänge und Signatur:** Sehr alte Standardzertifikate hatten extrem schwache Schlüssel. Citrix nennt für ältere Versionen 512 Bit und verlangt mehr als 1024 Bit. Aktuelle Software lehnt solche Zertifikate ab, auch wenn sie im Bundle stehen. `openssl x509 -in ns-ca.pem -noout -text` zeigt die Schlüssellänge.

**Schritt A3:** Lege die Datei ab und trage den Pfad ein (siehe oben). **Schritt A4:** Melde dich mit genau der Adresse an, die in der SAN-Liste steht (Abschnitt 6).

Wird das Zertifikat auf dem NetScaler getauscht oder läuft es ab, musst du die Datei neu holen.

### Weg B: eigene CA (Unternehmens-CA)

Das ist der saubere Dauerzustand: Du ersetzt das Standardzertifikat des NetScalers durch ein Zertifikat deiner CA und gibst dem Tool die CA. Bei einer Zertifikatserneuerung musst du am Tool nichts ändern, solange die CA gleich bleibt.

**Schritt B1: Zertifikat auf dem NetScaler ersetzen.** Lass dir von deiner CA ein Serverzertifikat für den NetScaler ausstellen. Es muss die Adresse enthalten, unter der du den NetScaler ansprichst (SAN-Eintrag für den DNS-Namen und, falls du per IP anmeldest, auch für die IP). Binde es auf dem NetScaler an die interne Verwaltungs-Schnittstelle. Citrix beschreibt das Vorgehen im Support-Artikel [CTX122521](https://support.citrix.com/external/article/CTX122521/how-to-replace-the-default-certificate-o.html) („How to replace the default certificate of a NetScaler appliance with a trusted CA certificate“).

**Schritt B2: CA-Kette als PEM-Datei bereitstellen.** Du brauchst das Zertifikat der Root-CA und, falls vorhanden, jeder Zwischen-CA (Intermediate), zusammen in **einer** Datei:

```bash
cat root-ca.pem intermediate-ca.pem > ns-ca.pem
```

Windows PowerShell: `Get-Content root-ca.pem, intermediate-ca.pem | Set-Content ns-ca.pem`. Hast du die CA als `.cer` oder `.crt` im binären Format (DER), wandelst du sie vorher um: `openssl x509 -inform der -in ca.cer -out ca.pem`. Die fertige Datei muss mit `-----BEGIN CERTIFICATE-----` beginnen.

**Schritt B3:** Lege die Datei ab und trage den Pfad ein (siehe oben). **Schritt B4:** Melde dich mit dem DNS-Namen an, der im Zertifikat steht.

### Weg C: Prüfung abschalten (nur im Lab)

Trage in der `.env` ein:

```
NETSCALER_VERIFY_TLS=false
```

Lasse `NETSCALER_CA_BUNDLE` dabei **leer**; ein gesetzter Pfad hat Vorrang. Danach `docker compose up -d` (ohne Docker: Variable setzen und neu starten). Das Tool prüft das Zertifikat dann gar nicht mehr. Jemand im Netz könnte sich als NetScaler ausgeben und deine Zugangsdaten abfangen. Nutze das nie in Produktion.

### Weg D: HTTP statt HTTPS

Bietet der NetScaler die Verwaltung nur per HTTP an, tippst du bei der Anmeldung die Adresse mit Schema ein: `http://10.0.0.1`. Ohne Schema verwendet das Tool HTTPS. Alternativ setzt du `NETSCALER_PROTOCOL=http` in der `.env`. Benutzername, Passwort und Sitzungstoken laufen dann unverschlüsselt über das Netz. Das ist nur in einem abgeschotteten Management-Netz vertretbar.

### Fehlermeldungen bei der Anmeldung

| Meldung | Ursache | Lösung |
| --- | --- | --- |
| „TLS-Zertifikat des NetScalers konnte nicht geprüft werden…“ | Zertifikat unbekannt, abgelaufen, schwach, oder die Adresse steht nicht im Zertifikat | Weg A oder B durchgehen, A2 prüfen. Prüfe, ob der Pfad in `NETSCALER_CA_BUNDLE` im Container existiert (`/app/certs/…`). Im Lab Weg C. |
| „Keine Verbindung zum NetScaler…“ | Adresse falsch, Port 443 gesperrt, oder der NetScaler spricht nur HTTP | Erreichbarkeit prüfen (Abschnitt 2), sonst Weg D |
| „Ungültige Adresse…“ | Die Adresse enthält einen Pfad, Zugangsdaten oder Sonderzeichen | Nur IP oder Hostname, optional mit `http://`, `https://` und `:Port` |
| „Anmeldung fehlgeschlagen. Bitte IP, Benutzername und Passwort prüfen.“ | Zugangsdaten falsch, oder der Benutzer darf NITRO nicht nutzen | Zugangsdaten in der NetScaler-GUI testen |

## 6. Erste Anmeldung

Voraussetzung: Das Tool läuft (Abschnitt 3 oder 4) und du hast das Zertifikat-Thema geklärt (Abschnitt 5).

1. Öffne die Adresse des Tools im Browser, mit Docker zum Beispiel <http://localhost:8080>.
2. Trage im Feld für die NetScaler-Adresse die IP oder den Hostnamen ein, zum Beispiel `10.0.0.1` oder `ns.example.com`. Optional mit Schema und Port: `https://ns.example.com:8443` oder `http://10.0.0.1`. Hast du Weg A oder B aus Abschnitt 5 gewählt, nimm genau die Adresse, die im Zertifikat steht.
3. Trage Benutzername und Passwort des NetScaler-Benutzers ein.
4. Klicke auf die Anmelde-Schaltfläche.

Bei Erfolg landest du im WAF-Dashboard. Das Tool prüft die Zugangsdaten direkt am NetScaler. Das Passwort wird nicht gespeichert; das Sitzungstoken liegt nur im Arbeitsspeicher des Tools, nicht im Browser.

**Sprache:** Die Oberfläche richtet sich nach der Browsersprache (Deutsch, Italienisch, Französisch, Englisch, sonst Englisch). Navigation, Seitenrahmen und Beschriftungen von WAF, BOT, SSL und Hardening sind in allen vier Sprachen vorhanden. Die Texte der einzelnen Hardening-Prüfpunkte gibt es auf Deutsch und Englisch (Italienisch und Französisch zeigen den englischen Text). Dialoge und Servermeldungen der WAF-Relaxation-Aktionen sowie der BOT- und SSL-Aktionen sind noch deutsch.

**Abmelden:** Mit „Abmelden“ beendest du auch die Sitzung am NetScaler. Nach einem Neustart des Tools oder nach 8 Stunden ohne Aktivität (`SESSION_LIFETIME_MINUTES`) musst du dich neu anmelden.

**Schlägt die Anmeldung fehl?** Lies die Meldung und nutze die Tabelle am Ende von Abschnitt 5.

### Der Aufbau der Oberfläche

Oben gibt es die Navigation mit drei Bereichen, die du per Klick auf WAF, BOT oder SSL ein- und ausklappen kannst (der Browser merkt sich das):

| Eintrag | Inhalt |
| --- | --- |
| **WAF** | Dashboard (Ansehen und Schalter der Prüfungen) und Konfiguration (Verknüpfen per Drag & Drop) |
| **BOT** | Dasselbe für das Bot-Management |
| **SSL** | SSL-Profile (BSI, NIST, Kompatibel) anlegen und an vServer binden |
| **Logging** | Live-Log von WAF und BOT zusammen |

Die Zähler in der Navigation gelten für beide Module.

## 7. Bedienung: WAF

Die Begriffe kurz vorab: Ein **Profil** legt fest, welche Angriffe geprüft werden. Eine **Policy** sagt, für welchen Verkehr ein Profil gilt. Ein **vServer** ist der virtuelle Server, der den Verkehr entgegennimmt. Die Policy wird an den vServer **gebunden**.

### 7.1 Erstes Ziel: CEF-Logging prüfen

Die WAF-Einträge im Tool kommen aus `ns.log` im CEF-Format. Ist CEF-Logging am NetScaler aus (Standard), erscheint im Log nichts.

1. Öffne **WAF > Dashboard**. Das Tool prüft die Einstellung beim Öffnen.
2. Siehst du eine Meldung „CEF-Logging nicht aktiv“, klicke auf **CEF-Logging aktivieren** und bestätige.
3. Das Tool setzt, was `set appfw settings -CEFLogging ON` tut. Das gilt global für alle WAF-Profile; dein Benutzer braucht das Recht, AppFW-Einstellungen zu ändern.

Nur neue Ereignisse werden im CEF-Format geschrieben. Alte Zeilen in `ns.log` bleiben, wie sie sind. Meldet der NetScaler die Einstellung gar nicht, zeigt das Tool keinen Hinweis. Dieselbe Meldung mit Schaltfläche gibt es auf der Seite Logging.

### 7.2 Dashboard: ansehen und Prüfungen schalten

1. Öffne **WAF > Dashboard**. Du siehst drei Bereiche: Policies, Standardprofile und eigene Profile.
2. Klicke eine **Policy**. Du siehst die gebundenen vServer, den Regelausdruck und den Kommentar.
3. Klicke ein **Profil**. Du siehst seine Sicherheitsprüfungen (Security Checks).
4. Pro Prüfung gibt es Schalter für **Learning**, **Block**, **Stat** und **Log**. Hat eine Prüfung kein Learning, fehlt dieses Kästchen, weil der NetScaler es dort nicht anbietet.
5. Klicke **Speichern**, um die Änderung sofort am NetScaler zu schreiben. **Verwerfen** nimmt sie zurück, ohne etwas zu senden.

Standardprofile sind vom NetScaler vorgegeben und nicht änderbar. Zum Verändern nutzt du ein eigenes Profil.

### 7.3 Logging: Treffer ansehen und Ausnahmen anlegen

1. Öffne **Logging**. Die Liste aktualisiert sich selbst; das Intervall stellst du oben ein.
2. **Suche:** Gib ein Stichwort oder eine Transaktions-ID ein. Mit „Blockiert“ / „Nicht blockiert“ filterst du nach Aktion. Das Auswahlfeld **Quelle** (Alle / WAF / BOT) filtert nach Modul und wird im Browser gemerkt.
3. **Jetzt abrufen** holt sofort neue Einträge. **Liste leeren** blendet nur die aktuelle Anzeige aus; `ns.log` selbst bleibt unberührt.
4. Jeder Eintrag hat ein Abzeichen **WAF** oder **BOT**.
5. Die Transaktions-ID (WAF) und die Sitzungs-ID (BOT) sind Links. Ein Klick setzt sie als Suchfilter, und du siehst alles, was dazugehört.
6. Klicke einen Eintrag für die Details.

**Ausnahme (Relaxation Rule) aus einem Treffer erzeugen:** Blockiert die WAF legitimen Verkehr (False Positive), hilft das so:

1. Klicke im Log den blockierten Treffer an.
2. Erscheint im Detail eine Schaltfläche für eine Ausnahme, klicke darauf. Das Tool zeigt zuerst einen Vorschlag.
3. Prüfe den Vorschlag, dann bestätige. Das Tool legt die Regel im richtigen Profil an.

Die Schaltfläche gibt es bei SQL-Injection, Command-Injection, Cookie-Konsistenz, CSRF, Buffer Overflow, Start-URL und Deny-URL. Bei der Cookie-Konsistenz kannst du alternativ auf „Transform“ umstellen. Bei BOT-Einträgen gibt es keine Ausnahme-Schaltfläche.

Verfügbar ist die Funktion nur, wenn der Treffer genug Information enthält. Schlägt der NetScaler die Regel ab, zeigt das Tool seinen Fehlertext unverändert an.

### 7.4 Konfiguration: Drag & Drop

Öffne **WAF > Konfiguration**. Es gibt vier Spalten: Signaturkategorien, Signaturen, WAF-Profile, vServer. Gearbeitet wird von links nach rechts.

**Ein eigenes WAF-Profil anlegen**

1. Klicke in der Spalte WAF-Profile auf **+ Hinzufügen**.
2. Gib einen Namen ein und bestätige.

**Ein Profil an einen vServer binden**

1. Ziehe das Profil mit der Maus auf einen vServer (LB oder CS).
2. Es öffnet sich ein Dialog. Vergib einen Policy-Namen und wähle die Regel (nach Hostname, URL oder als freier Ausdruck). Das Tool erzeugt den Ausdruck für dich und schlägt eine Priorität vor.
3. Bestätige. Das Tool legt die Policy an und bindet sie.

**Eine Policy wieder vom vServer lösen (Unbind)**

1. Bei der gebundenen Policy am vServer klickst du auf **Entfernen**.
2. Bestätige die Nachfrage.
3. Die Policy und das Profil bleiben am NetScaler und können erneut gebunden werden.

**Signaturen einem Profil zuweisen:** Ziehe eine Signatur aus der Spalte Signaturen auf ein Profil.

**Signaturkategorien und Regeldatenbank**

1. **+ Hinzufügen** in der Spalte Kategorien legt eine Kategorie an, zum Beispiel IIS, Apache oder WordPress. Das Tool sammelt passende CVEs aus der NVD (die ersten 15 Treffer je Suchbegriff) und aus den geladenen Regelsammlungen.
2. **Regeldatenbank aktualisieren** lädt die öffentliche Citrix-Signaturdatei und vier Dateien des freien ET-Open-Regelsatzes. Dafür braucht der Tool-Rechner Internet.
3. **Im NetScaler erstellen** baut aus den passenden Regeln ein Signaturobjekt. Für CVEs ohne Citrix-Regel übersetzt das Tool, wenn möglich, eine einfache Snort-Regel in eine eigene Regel. Diese Regeln blocken und loggen wie die von Citrix, wurden aber nicht an deinem Verkehr getestet. Beobachte danach die Seite Logging auf False Positives.
4. Lehnt der NetScaler die Importdatei ab, wiederholt das Tool den Import nur mit den Citrix-Regeln und sagt es dir.

### 7.5 Änderungen werden automatisch gespeichert

Jede Änderung des Tools am NetScaler wird am Ende der Aktion mit `save ns config` gespeichert, einmal pro Aktion. Reine Leseaktionen lösen kein Speichern aus. Schlägt das Speichern fehl, etwa wegen fehlender Rechte, bleibt die Änderung aktiv, aber die Meldung warnt, dass sie **nicht gespeichert** ist und beim nächsten Neustart des NetScalers verloren geht. Das Verhalten lässt sich mit `NETSCALER_AUTO_SAVE=false` abschalten; dann speicherst du selbst.

Jede Lösch-, Anlege- und Unbind-Aktion fragt vorher nach und meldet danach Erfolg oder Fehler. Meldet der NetScaler einen Fehler, siehst du seinen Text unverändert.

## 8. Bedienung: BOT

Das Bot-Management funktioniert wie die WAF-Seiten, nur mit Bot-Profilen und Bot-Policies. Die Schritte aus Abschnitt 7 gelten sinngemäß. Hier steht, was anders ist.

### 8.1 BOT > Dashboard

1. Öffne **BOT > Dashboard**: Policies, Standardprofile und eigene Profile.
2. Standardprofile sind die eingebauten (BOT\_BYPASS, BOT\_BLOCK, BOT\_DROP, BOT\_LOG, BOT\_RESET, BOT\_STATS und alles, was der NetScaler als unveränderlich markiert). Alle anderen sind eigene Profile.
3. Klicke ein Profil. Du siehst die Prüfungen: Allow List, Block List, Rate Limit, Device Fingerprint, IP Reputation, Trap und TPS.
4. Das Kontrollkästchen **EIN/AUS** einer Prüfung wird sofort am NetScaler geschrieben. Lehnt der NetScaler ab, springt es zurück.
5. Klicke eine Prüfung auf, um ihre Einstellungen zu sehen. Dort änderst du mit **Speichern** und nimmst mit **Verwerfen** zurück.
6. Device Fingerprint und Trap haben Felder für Aktion und URL. Unter **Allgemein** findest du die Signatur (Auswahlliste der eigenen Signaturen; eine leere Auswahl entfernt die Zuordnung; die eingebauten Standardsignaturen lassen sich nicht zuweisen), die Fehler-URL und den Kommentar.
7. Bei Block List, Allow List, Rate Limit und IP Reputation gibt es Listen mit Einträgen. Du kannst Einträge hinzufügen und löschen; ändern heißt löschen und neu anlegen.

Nicht umgesetzt sind die Eintragslisten für TPS, Captcha, Trap-Insertion und Tastatur/Maus.

### 8.2 BOT > Konfiguration

Die Spalten lauten Signaturen, Profile, vServer.

**Eine Bot-Signatur anlegen (Klonen)**

1. Die eingebauten Standardsignaturen sind schreibgeschützt. Klicke bei einer auf **Klonen**.
2. Gib einen Namen ein (höchstens 31 Zeichen).
3. Das Tool kopiert die Standarddatei `/netscaler/default_bot_signatures.json` nach `/var/tmp` am NetScaler und importiert sie unter deinem Namen.

**Eine eigene Signatur löschen:** **Löschen** bei einer eigenen Signatur. Der NetScaler verweigert das, solange ein Profil sie noch nutzt.

**Auf Updates prüfen**

1. Klicke **Auf Updates prüfen**. Das Tool vergleicht deine eigenen Signaturen mit der neuesten Citrix-Version, die zum Firmware-Release deines NetScalers passt (zum Beispiel 13.1, 14.1 oder 15.1).
2. Wähle, wer die Dateien lädt: **NetScaler selbst** (die Appliance braucht Internet und DNS) oder **Dieses Tool** (für einen NetScaler ohne Internet: Das Tool stellt die Dateien kurz bereit, zeigt dem NetScaler dazu seine eigene Adresse als Signatur-URL und stellt danach immer die ursprüngliche URL wieder her).
3. Bestätige die Aktualisierung. Veraltete Signaturen werden aktualisiert.

Gibt es für dein Release noch keine Datei, nimmt das Tool das nächstniedrigere Release und sagt es dir.

**Signatur einem Profil zuweisen:** Eine eigene Signatur per Drag & Drop auf ein Bot-Profil ziehen. Die Profilkarte zeigt dann die zugewiesene Signatur.

**Ein Bot-Profil anlegen und an einen vServer binden**

1. **+ Hinzufügen** bei den Bot-Profilen legt ein Profil an.
2. Ziehe das Profil auf einen vServer. Der Dialog ist derselbe wie bei der WAF: Policy-Name, Regeltyp (Hostname, URL oder freier Ausdruck) und vorgeschlagene Priorität (höchste vorhandene plus 10, sonst 100).
3. Bestätige. Das Tool legt die Bot-Policy an und bindet sie.

**Entfernen (Unbind):** Wie bei der WAF mit **Entfernen** bei der gebundenen Bot-Policy am vServer.

### 8.3 BOT im Logging

Bot-Einträge erscheinen auf der Seite Logging mit dem Abzeichen **BOT**. Beim Filter „Blockiert“ zählen sie als blockiert, wenn ihre Aktion drop, block, reset oder redirect ist. Ein Klick auf die Sitzungs-ID zeigt alle Einträge dieser Sitzung. Ausnahme-Schaltflächen gibt es für Bot-Einträge nicht.

### Hinweis zur Prüfung

Die Feldnamen der Bot-Profile, das Klonen von Signaturen, das Update über den eigenen Download-Server und das Entfernen (Unbind) wurden nicht an einem echten NetScaler geprüft. Testest du etwas davon zum ersten Mal, dann in einer Testumgebung. Der NetScaler-Fehlertext wird unverändert angezeigt, falls er eine Aktion ablehnt.

## 9. Bedienung: SSL

Die Seite **SSL > Konfiguration** richtet SSL-Profile für die Eingangsseite (Front End) des NetScalers ein. Sie ist wie die WAF-Konfiguration aufgebaut: Profile sind Karten, vServer sind die Ziele, auf die du sie ziehst.

### 9.0 Dashboard

**SSL > Dashboard** zeigt Kennzahlen (Profile, SSL-vServer, vServer ohne Profil, vServer mit aktivem TLS 1.0/1.1, vServer mit PQC), die Profile (getrennt nach Default- und Custom-Profilen), die SSL-vServer und die SSL-Services. Wie im WAF- und BOT-Dashboard sind die Zeilen aufklappbar: Ein Profil zeigt Typ, Protokolle, Kurven, Einstellungen, Cipher-Suiten und die Ziele, die es nutzen; vServer und Services zeigen Status, IP/Port und Profil. Die Namen sind Links: vom Profil zum vServer/Service und zurück, außerdem öffnet **In der Konfiguration öffnen** die passende Stelle auf der Konfigurationsseite. Veraltete Protokolle sind gelb markiert. Ein Klick auf eine Kennzahl filtert die Seite auf die passenden Zeilen. Mit **Filter löschen** (oder erneutem Klick auf die Kennzahl oder der Esc-Taste) siehst du wieder alles.

### 9.1 Default-Profil aktivieren

Ist das SSL-Default-Profil auf dem NetScaler nicht aktiv, zeigt die Seite oben einen Hinweis mit dem Knopf **Default-Profil aktivieren**. Beachte: Das **lässt sich nicht rückgängig machen** (weder in der GUI noch per CLI). Alle SSL-vServer und -Services erhalten dabei die Standardprofile, eigene Backend-Einstellungen können verloren gehen. Sichere vorher die `ns.conf`. Der Dialog verlangt dazu einen Haken. Danach speichert das Tool die Konfiguration automatisch.

### 9.2 Neue CipherGroups: BSI, NIST, Kompatibel

Im Bereich **Neue CipherGroups** gibt es drei Vorlagen. Der Name folgt dem Schema `<Quelle>_<Jahr>`:

| CipherGroup | Inhalt |
| --- | --- |
| `BSI_2026` | Nach BSI TR-02102-2: nur TLS 1.2 und 1.3, nur Forward Secrecy und AES-GCM/ChaCha20 |
| `NIST_2026` | Nach NIST SP 800-52 Rev. 2: TLS 1.2 und 1.3, nur AES-GCM (kein ChaCha20) |
| `KOMPATIBEL_2026` | Breitere Auswahl für ältere Clients: zusätzlich ChaCha20 und CBC-SHA2, kein TLS 1.0/1.1 |

**Details** zeigt die Cipher-Suiten in ihrer Reihenfolge. Durchgestrichene Suiten (zum Beispiel CCM-Suiten, die das BSI auch nennt) bietet der NetScaler nicht an. **CipherGroup + Profile anlegen** erstellt die **CipherGroup** und dazu je ein **Front-End-** und ein **Back-End-Profil** (`<Name>_FRONTEND` / `<Name>_BACKEND`, zum Beispiel `BSI_2026_FRONTEND`). Die Gruppe wird an beide Profile gebunden, das Front-End-Profil bekommt zusätzlich die empfohlenen Kurven (auch PQC `X25519_MLKEM768`, nur mit TLS 1.3). Die empfohlenen Einstellungen zeigt der Dialog vorab: TLS 1.2 und 1.3 an, SSL 3.0/TLS 1.0/1.1 aus, Renegotiation durch den Client verweigern (Front End) bzw. unsichere Renegotiation verweigern (Back End), Session-Wiederverwendung an mit 300 s Timeout; **HSTS** ist im Front-End-Profil an (`max-age` 31536000 = 1 Jahr, ohne `includeSubDomains`/`preload`; das ist eine Praxisempfehlung, keine BSI-Vorgabe – vorher prüfen, ob alle Dienste hinter dem vServer dauerhaft HTTPS sprechen). SNI bleibt aus (hängt vom vServer ab). Zusätzlich gesetzt: Front End `ersa` aus, `strictsigdigestcheck` an, `dhekeyexchangewithpsk` NO; Back End `strictsigdigestcheck` an. Bewusst nicht gesetzt: `includeSubDomains`/`preload`, `serverauth` (braucht CA-Bindung am Back End), `clientauth`, `ocspstapling` (braucht OCSP-Responder). Lehnt die Appliance ein Zusatzfeld ab, wird es in der Meldung genannt und übersprungen. **Nichts wird an einen vServer oder Service gebunden.** Vorhandene Profile mit gleichem Namen werden nie verändert. Was die Appliance ablehnt, wird übersprungen und in der Meldung aufgezählt. Eine vorhandene Gruppe wird nie überschrieben. Mit dem Link **Löschen** auf der Karte entfernst du sie wieder (nur, solange kein Profil sie nutzt), zum Beispiel um sie nach einem Katalog-Update neu anzulegen.

Die angelegten Gruppen erscheinen als Karten im Bereich **Cipher-Gruppen** (unterhalb von „Cipher und Kurven“, Katalog-Gruppen mit farbigem Rand) und werden per Drag & Drop auf ein eigenes Profil gezogen (siehe 9.3a). **Details** zeigt die Cipher der Gruppe, **Löschen** entfernt eine nicht vordefinierte Gruppe. Mit **Gruppe hinzufügen** definierst du eine eigene Gruppe: Namen vergeben, Cipher anhaken (die Reihenfolge der Auswahl ist die Priorität, ein Suchfeld filtert die Liste). Auch sie ist per Drag & Drop an Profile bindbar. Kurven und PQC (`X25519_MLKEM768`, wirkt nur mit TLS 1.3) gehören zum Profil und kommen ebenfalls aus der Palette.

**Update:** Der Knopf **Update** schaut auf den öffentlichen Seiten von BSI und NIST nach, ob es eine neuere Ausgabe gibt als die, auf der der Katalog beruht (BSI TR-02102-2 2026-01, NIST SP 800-52 Rev. 2). Er meldet „keine neuere Ausgabe“, „neue Ausgabe gefunden“, „wird überarbeitet“ oder „Quelle nicht erreichbar“. Er ändert den Katalog **nicht** und liest keine Cipher-Listen aus den PDFs. Bei „neue Ausgabe“ prüfst du das Dokument und ergänzt den Katalog (`ssl_policies.py`) um einen neuen Eintrag. Der Dialog nennt dazu einen Namensvorschlag, zum Beispiel `BSI_2027`. **Namensregel:** `<Quelle>_<Jahr der Ausgabe>`. Korrigieren wir einen Eintrag bei gleicher Ausgabe (Cipher-Name, Reihenfolge), entsteht ein neuer Eintrag `<Quelle>_<Jahr>_r2` (`_r3` …); die Karte zeigt die Katalog-Revision. Eine bestehende Gruppe wird nie überschrieben. Zum Umstellen legst du die neue Gruppe an und tauschst sie am Profil per Drag & Drop mit „Ersetzen“ (9.3a). Das Tool braucht dafür Internetzugang zu bsi.bund.de und csrc.nist.gov.

> **Hinweis zu den Einstellungen:** BSI und NIST nennen Themen (Protokolle, Renegotiation, Session-Wiederverwendung), keine fertigen NetScaler-Parameter. Die Werte sind meine Übertragung und nicht an einer Appliance geprüft. Passe sie bei Bedarf in den Profildetails bzw. in der GUI an.

> **Wichtig:** Die Listen sind aus öffentlichen Zusammenfassungen abgeleitet. Das Original-PDF des BSI war beim Erstellen nicht abrufbar. Vergleiche sie vor dem Produktiveinsatz mit den Originaldokumenten.

### 9.3 Profil an einen vServer binden

Unter **Vorhandene SSL-Profile** stehen alle Profile der Appliance. Front-End-Profile ziehst du auf einen SSL-vServer (LB oder CS) in der Liste darunter. Der Dialog zeigt Profil und vServer und warnt, wenn der vServer schon ein anderes Profil nutzt (es wird ersetzt). Neue Verbindungen nutzen das Profil sofort. Clients, die nur ältere Verfahren beherrschen, können dann nicht mehr verbinden. Probiere es deshalb zuerst an einem Test-vServer.

### 9.3a Eigene Profile erstellen und Cipher binden

1. Im Bereich **Vorhandene SSL-Profile** auf **Eigenes Profil erstellen** klicken. Name, Typ (Front End oder Back End) und Einstellungen wählen: Protokolle, Renegotiation verweigern, Session-Wiederverwendung und -Timeout, bei Front End zusätzlich SNI und HSTS. Für SSL 3.0, TLS 1.0 und TLS 1.1 erscheint eine Warnung. Die Option „Vorbelegung entfernen“ ist standardmäßig an, das Profil startet also leer.
2. Im Bereich **Cipher, Gruppen und Kurven** stehen alle Einzel-Cipher der Appliance, die Cipher-Gruppen (auch `BSI_2026` & Co. aus 9.2) und die Kurven (Suchfeld oben). Gelb markierte Einträge gelten als veraltet. Ziehe einen Eintrag auf die Karte deines Profils und bestätige. Er wird am Ende der Prioritätenliste angehängt, die Reihenfolge des Bindens ist also die Priorität. Kurven gibt es nur bei Front-End-Profilen. **Bei einer Cipher-Gruppe** fragt das Tool, falls das Profil schon Einträge hat: **Unten anhängen** (Standard, die Gruppe bekommt die nächste Priorität nach den vorhandenen) oder **Ersetzen** (die Gruppe wird zuerst gebunden, danach werden die alten Einträge gelöst; ist das Profil schon an vServern/Services gebunden, gilt die neue Auswahl sofort).
3. **Details** auf der Profilkarte zeigt die Einstellungen des Profils (Protokolle, Renegotiation, Session-Parameter, SNI, HSTS usw., soweit der NetScaler sie liefert) und die gebundenen Einträge. Mit ✕ löst du einen Eintrag. Mit dem Link **Löschen** auf der Karte entfernst du das Profil (nur, solange es nirgends gebunden ist).
4. Ziehe das Profil danach auf einen vServer (Front End) oder Service (Back End). Ein Profil ohne Cipher lässt sich nicht binden, weil dann kein Handshake möglich wäre.

**Eigene Cipher-Gruppen:** Mit **+ Gruppe hinzufügen** wählst du Cipher aus und gibst einen Namen an. Kann kein einziger Cipher gebunden werden, wird die leere Gruppe wieder entfernt und die Antwort des NetScalers in der Meldung gezeigt. Einen weiteren Einzel-Cipher fügst du per Drag & Drop hinzu: Ziehe ihn aus der Liste auf die Karte deiner **eigenen** Gruppe und bestätige; er wird unten angehängt. Vordefinierte und Katalog-Gruppen lassen sich so nicht verändern.

Eingebaute Default-Profile sind nur lesbar. Kann die Appliance ihre Cipher-Liste nicht liefern, zeigt die Seite stattdessen die Cipher des Katalogs und weist darauf hin.

### 9.4 Back-End-Profile für Services

Die Profile stehen in zwei getrennten Bereichen: **SSL-Profile – Front End** und **SSL-Profile – Back End**. Der Knopf zum Erstellen eines eigenen Profils steht in beiden Bereichen und setzt den Typ passend vor.

Back-End-Profile (Verbindung vom NetScaler zum Server) legst du als eigenes Profil vom Typ **Back End** an (9.3a) und füllst sie mit Cipher-Gruppen oder Cipher. Die Katalog-Gruppen aus 9.2 eignen sich für Front End und Back End. Kurven und PQC gibt es nur bei Front-End-Profilen. Ziehe das Profil im Bereich **SSL-Services (Back End)** auf einen Service oder eine ServiceGroup. Front-End-Profile lassen sich dort nicht ablegen, Back-End-Profile nicht auf vServer. Unterstützt der Server die Cipher nicht, schlägt der Handshake fehl. Prüfe das zuerst an einem Test-Service.

### 9.5 Profil von einem vServer oder Service entfernen

Jede vServer- und Service-Zeile lässt sich aufklappen. Ist dort ein Profil gebunden, das nicht eingebaut ist, gibt es den Knopf **Entfernen**. Er löst das Profil. Ist das Default-Profil aktiv, nutzt der vServer danach wieder `ns_default_ssl_profile_frontend` (ein Service `ns_default_ssl_profile_backend`), sonst hat er kein Profil. Das Profil selbst bleibt erhalten.

### Hinweis zur Prüfung (SSL)

Die NITRO-Objekt- und Feldnamen, die Cipher-Namen (sie unterscheiden sich je nach NetScaler-Version und Plattform), der Name der PQC-Gruppe und das Aktivieren des Default-Profils wurden nicht an einem echten NetScaler geprüft. Teste in einer Testumgebung.

## 9a. Bedienung: Hardening

**Hardening** in der Seitenleiste prüft die laufende Konfiguration des NetScalers gegen bewährte Härtungsempfehlungen, unter anderem aus dem Citrix Secure Deployment Guide und von Carl Stalhood. Gelesen wird die aktuelle Konfiguration über die NITRO-Schnittstelle, nicht der Text der `ns.conf` (dort fehlen Standardwerte).

Die Seite zeigt oben Kennzahlen und darunter **nur die gefundenen Abweichungen**, gruppiert nach Bereich und mit Risikostufe (hoch, mittel, niedrig).

0. **Filtern:** Ein Klick auf eine Kachel (Befunde, Risiko hoch/mittel/niedrig, Umsetzbar, Nur Hinweis) zeigt nur die passenden Punkte. Ein zweiter Klick hebt den Filter auf. „Empfohlene auswählen“ und „Keine auswählen“ wirken nur auf die sichtbaren Punkte.
1. **Zeile aufklappen:** Beschreibung, betroffene Objekte, Befehlsvorschau (CLI) und Eingabefelder, zum Beispiel Syslog-Server, NTP-Server, Schwellwerte oder Hostname. Die Befehlsvorschau aktualisiert sich beim Tippen. Felder mit * sind Pflicht.
2. **Checkbox „Umsetzen“:** Mit Häkchen wird der Punkt beim Ausführen umgesetzt, ohne Häkchen ignoriert. Zu Beginn ist keine Checkbox gesetzt, du entscheidest also jeden Punkt selbst. Der Knopf „Empfohlene auswählen“ setzt nur bei Punkten ohne Eingabebedarf und ohne Hinweis „Aussperr-Risiko“ oder „Auswirkung auf Verkehr“ ein Häkchen. Zeilen mit „Hinweis“ haben keine Checkbox, weil sie sich nicht automatisch umsetzen lassen (zum Beispiel Architektur, ACLs).
3. **Ausführen** (unten): Es öffnet sich ein Dialog mit den genauen Befehlen. Riskante Punkte müssen einzeln bestätigt werden. Danach zeigt das Ergebnis pro Punkt und Schritt, was geklappt hat. Bereits erfüllte Punkte werden übersprungen. Die Konfiguration wird automatisch gespeichert.

   **Rücknahme-Datei:** Im Bestätigungsdialog gibt es „Rücknahme-Befehle vorab herunterladen“, nach dem Ausführen „Rücknahme-Befehle herunterladen (.txt)“. Die Textdatei enthält NetScaler-CLI-Befehle, die die vorher gelesenen Werte wiederherstellen, zuletzt umgesetzte Punkte zuerst, am Ende `save ns config`. Da die Konfiguration automatisch gespeichert wird, lade die Datei vor riskanten Änderungen herunter: Bricht danach die Verbindung ab, bekommst du die Datei nach dem Ausführen nicht mehr. Punkte ohne automatischen Rückweg (zum Beispiel das Speichern der Konfiguration) sind in der Datei vermerkt.

Wichtig: **Management-GUI nur HTTPS**, **restrictAccess** und das Abschalten von Management-Zugriff auf SNIPs können dich oder dieses Tool aussperren, wenn du darüber verbunden bist. Prüfe vorher, worüber du verwaltest. **HA-Failsafe** wird nicht synchronisiert und gilt nur für den Knoten, an dem du angemeldet bist.

Der eingeklappte Abschnitt „Nicht automatisch prüfbar“ listet Punkte, zum Beispiel SSH-Härtung, die sich nicht über NITRO prüfen lassen. Prüfungen, deren Objekt sich nicht lesen ließ, werden als „nicht beurteilbar“ gemeldet und nie als in Ordnung gewertet.

Die NITRO-Objekt- und Feldnamen wurden nicht an einem echten NetScaler geprüft. Teste in einer Testumgebung.

## 10. Gut zu wissen: Sicherheit und Einstellungen

### Sicherheit im Überblick

- **Tool zum NetScaler:** HTTPS mit Zertifikatsprüfung ist Standard. `http://` oder `NETSCALER_VERIFY_TLS=false` nur im Lab.
- **Browser zum Tool:** Die Weboberfläche spricht nur HTTP, und das Anmeldeformular sendet das NetScaler-Passwort. Nutze sie nicht über ein unsicheres Netz. Zwei Wege: das Tool nur lokal erreichbar machen (Docker: in `docker-compose.yaml` unter `ports:` `"127.0.0.1:8080:8000"` eintragen; ohne Docker ist `127.0.0.1` schon Standard), oder einen Reverse-Proxy mit TLS davorsetzen (nginx, Traefik, Caddy), nur den Proxy veröffentlichen und `SESSION_COOKIE_SECURE=true` setzen.
- **Wer darf rein?** Das Tool hat keine eigene Benutzerverwaltung. Wer die Seite erreicht und gültige NetScaler-Zugangsdaten hat, kann sich anmelden und mit den Rechten dieses Benutzers ändern. Beschränke den Zugriff per Firewall und nutze am NetScaler einen Benutzer mit minimalen Rechten.
- **Zugangsdaten:** Sie gehören nie in die `.env`. IP, Benutzer und Passwort tippst du bei jeder Anmeldung ein.
- **Sitzungen:** Das Sitzungstoken liegt nur im Speicher des Tools. Der Browser bekommt nur ein signiertes Cookie ohne Passwort.
- **Container:** Er läuft ohne Administratorrechte, mit schreibgeschütztem Dateisystem.

### Alle Einstellungen (`.env` oder Umgebungsvariablen)

| Einstellung | Standard | Wofür |
| --- | --- | --- |
| `SECRET_KEY` | zufällig, wird gespeichert | Signiert das Sitzungscookie. Leer lassen ist in Ordnung: Das Tool erzeugt beim ersten Start einen Schlüssel (`.secret_key` neben der Datenbank). |
| `NETSCALER_PROTOCOL` | `https` | Protokoll für eine Adresse ohne Schema (`https` oder `http`). |
| `NETSCALER_VERIFY_TLS` | `true` | `false` schaltet die Zertifikatsprüfung ab (nur Lab). |
| `NETSCALER_CA_BUNDLE` | leer | Pfad zur PEM-Datei mit CA oder Zertifikat des NetScalers. Hat Vorrang vor `NETSCALER_VERIFY_TLS`. |
| `NETSCALER_AUTO_SAVE` | `true` | `save ns config` nach jeder Änderung. |
| `WAF_MONITOR_DB_PATH` | neben `app.py` (Docker: `/data/waf_monitor.db`) | Ort der lokalen Datenbank. |
| `SESSION_COOKIE_SECURE` | `false` | `true`, sobald das Tool über HTTPS (Reverse-Proxy) erreichbar ist. |
| `SESSION_LIFETIME_MINUTES` | `480` | Leerlaufzeit bis zum Ablauf der Anmeldung. |
| `HOST`, `PORT`, `FLASK_DEBUG` | `127.0.0.1`, `5000`, aus | Nur für den Direktstart `python3 app.py`. |
| `NVD_API_KEY` | leer | Erhöht das Abfragelimit der CVE-Suche von 5 auf 50 pro 30 Sekunden. Kostenlos unter nvd.nist.gov/developers/request-an-api-key. |

Die `.env` legst du mit `cp .env.example .env` an. Ein Eintrag hat die Form `NAME=wert`, eine Zeile pro Einstellung, ohne Anführungszeichen. Nach jeder Änderung mit Docker: `docker compose up -d`.

**Einen eigenen `SECRET_KEY` erzeugen (optional):**

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Die 64 Zeichen trägst du unverändert hinter `SECRET_KEY=` ein. Ändert sich der Wert später, müssen sich alle neu anmelden; Daten gehen nicht verloren.

### Daten und Aufräumen

- Die lokale Datenbank (Signaturkategorien, Regeldatenbank) und der Schlüssel liegen mit Docker im Volume `waf-data`, ohne Docker neben `app.py`.
- Sicher alles entfernen (Docker): `docker compose down -v` löscht auch das Volume und damit die lokale Datenbank. Am NetScaler bleibt alles, was das Tool dort angelegt hat.
- Das Tool läuft mit **einem** Worker; das ist Absicht. Erhöhe diese Zahl nicht.

## 11. Fehlersuche und Glossar

### Fehlersuche

| Problem | Wahrscheinliche Ursache | Lösung |
| --- | --- | --- |
| Anmeldeseite lädt nicht | Container läuft nicht, falscher Port, Firewall | `docker compose ps`, `docker compose logs`; Port 8080 prüfen (Abschnitt 3) |
| `docker compose up` bricht ab: `.env` fehlt | Datei nicht angelegt | `cp .env.example .env` |
| Anmeldung: Zertifikat nicht prüfbar | Selbstsigniertes oder unbekanntes Zertifikat, Adresse nicht im Zertifikat | Abschnitt 5 |
| Anmeldung: keine Verbindung | Adresse falsch, Port 443 gesperrt, nur HTTP aktiv | Erreichbarkeit testen, ggf. `http://<IP>` |
| Anmeldung: Zugangsdaten falsch | Benutzer, Passwort oder NITRO-Recht | In der NetScaler-GUI testen |
| Du wirst plötzlich abgemeldet | Leerlaufzeit abgelaufen oder Tool neu gestartet | Neu anmelden; Zeit über `SESSION_LIFETIME_MINUTES` |
| Im Logging erscheinen keine WAF-Einträge | CEF-Logging am NetScaler aus | Abschnitt 7.1; außerdem prüfen, ob überhaupt WAF-Verkehr ankommt |
| „Änderung nicht gespeichert“ | Dem Benutzer fehlt das Recht für `save ns config` | Am NetScaler speichern oder Rechte erweitern |
| NetScaler lehnt eine Aktion ab | Fehlende Rechte, Namenskonflikt, Objekt in Benutzung | Der Fehlertext des NetScalers steht in der Meldung |
| „Regeldatenbank aktualisieren“ schlägt fehl | Der Tool-Rechner hat kein Internet | Zugang zu den Download-Servern freigeben |
| Signatur-Update „NetScaler selbst“ schlägt fehl | Appliance ohne Internet oder DNS | Die Option „Dieses Tool“ wählen |
| Mit mehreren gunicorn-Workern sind Anmeldungen weg | Sitzungen liegen im Speicher eines Prozesses | Genau `--workers 1` |

Bei allem Unklaren helfen die Logs: `docker compose logs -f` (Docker) oder die Ausgabe im Terminal (ohne Docker).

### Glossar

| Begriff | Bedeutung |
| --- | --- |
| **NetScaler** | Application Delivery Controller von Citrix/Cloud Software Group. Verteilt und schützt Webverkehr. |
| **NSIP** | Verwaltungs-IP-Adresse des NetScalers. |
| **NITRO** | REST-Schnittstelle des NetScalers. Das Tool nutzt sie für alles. |
| **WAF / AppFW** | Web Application Firewall: erkennt und blockt Angriffe wie SQL-Injection. |
| **BOT** | Bot-Management: erkennt automatisierte Zugriffe. |
| **Profil** | Satz von Prüfungen, der festlegt, was geprüft wird. |
| **Policy** | Regel, die sagt, für welchen Verkehr ein Profil gilt. |
| **vServer** | Virtueller Server (LB oder CS), der Anfragen annimmt. |
| **Binden / Unbind** | Policy mit einem vServer verknüpfen bzw. wieder lösen. |
| **Signatur** | Sammlung von Erkennungsregeln, zum Beispiel für bekannte Schwachstellen (CVE). |
| **CVE** | Kennung einer bekannten Sicherheitslücke, zum Beispiel CVE-2024-12345. |
| **Relaxation Rule** | Ausnahmeregel, die einen bestimmten Treffer künftig erlaubt. |
| **False Positive** | Harmloser Verkehr, der fälschlich blockiert wird. |
| **CEF** | Logformat, das die WAF schreibt und das dieses Tool liest. |
| **ns.log** | Logdatei des NetScalers. |
| **PEM** | Textformat für Zertifikate (`-----BEGIN CERTIFICATE-----`). |
| **CA** | Zertifizierungsstelle, die Zertifikate ausstellt und deren Echtheit bestätigt. |
| **SAN** | Liste der Namen und IPs, für die ein Zertifikat gilt. |
| **Selbstsigniert** | Zertifikat, das sich selbst beglaubigt und keine CA hat. |
| **CA-Bundle** | Datei mit den CAs, denen das Tool vertraut. |
| **Docker / Container** | Verpackung, in der das Tool samt Python läuft. |
| **Volume** | Dauerhafter Speicher eines Containers (`waf-data`). |
| **venv** | Eigene Python-Umgebung für das Tool. |
| **Reverse-Proxy** | Server vor dem Tool, der HTTPS übernimmt (nginx, Traefik, Caddy). |

