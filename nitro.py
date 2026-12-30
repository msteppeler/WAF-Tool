"""
NITRO-API-Client für NetScaler.

Kapselt Login, Requests und alle lesenden/schreibenden Zugriffe auf
appfwpolicy / appfwprofile. Enthält keine Flask- oder UI-Logik.
"""
import base64
import os
import re
import threading
from urllib.parse import quote
import requests

# ---------------------------------------------------------------------------
# Verbindung zum NetScaler (alle per Umgebungsvariable einstellbar)
#   NETSCALER_PROTOCOL    "https" (Standard) oder "http" - gilt fuer eine IP ohne Schema.
#                         Pro Anmeldung ueberschreibbar: "http://10.0.0.1" bzw. "https://10.0.0.1:8443".
#   NETSCALER_VERIFY_TLS  "true" (Standard) prueft das Zertifikat des NetScalers; "false" schaltet die
#                         Pruefung ab (Selbstsigniert-Zertifikat im Lab) - nicht fuer Produktion.
#   NETSCALER_CA_BUNDLE   Pfad zu einer CA-Datei (PEM), gegen die geprueft wird (z.B. die eigene
#                         Unternehmens-CA oder das selbstsignierte Zertifikat). Hat Vorrang vor VERIFY_TLS.
# Die Werte werden bei JEDEM Request gelesen (ohne Neustart aenderbar), die Kosten sind vernachlaessigbar.
# ---------------------------------------------------------------------------
_FALSE_VALUES = {"0", "false", "no", "off", "nein"}
_SCHEME_RE = re.compile(r"^(https?)://", re.IGNORECASE)
# Erlaubt: [Schema://]Host[:Port] - Host = Name, IPv4 oder [IPv6]. Kein Pfad, keine Zugangsdaten (user@), kein Query.
NSIP_RE = re.compile(r"^(https?://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?)(:\d{1,5})?$", re.IGNORECASE)


def default_protocol():
    value = os.environ.get("NETSCALER_PROTOCOL", "https").strip().lower()
    return value if value in ("http", "https") else "https"


def _base_url(nsip):
    """Basis-URL zum NetScaler: "<schema>://<host[:port]>". Hat die Eingabe kein Schema, gilt NETSCALER_PROTOCOL."""
    nsip = (nsip or "").strip().rstrip("/")
    if _SCHEME_RE.match(nsip):
        scheme, rest = nsip.split("://", 1)
        return f"{scheme.lower()}://{rest}"
    return f"{default_protocol()}://{nsip}"


def _verify():
    """Wert fuer requests' verify=: Pfad zur CA-Datei, True oder False."""
    bundle = os.environ.get("NETSCALER_CA_BUNDLE", "").strip()
    if bundle:
        return bundle
    if os.environ.get("NETSCALER_VERIFY_TLS", "true").strip().lower() in _FALSE_VALUES:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass
        return False
    return True


def describe_login_error(exc):
    """Nutzerlesbarer Hinweis zu einem Verbindungs-/TLS-Fehler beim Login (ohne Zugangsdaten)."""
    if isinstance(exc, requests.exceptions.SSLError):
        return ("TLS-Zertifikat des NetScalers konnte nicht geprüft werden. Entweder die CA per "
                "NETSCALER_CA_BUNDLE hinterlegen oder (nur im Lab) NETSCALER_VERIFY_TLS=false setzen.")
    if isinstance(exc, requests.exceptions.ConnectionError):
        return ("Keine Verbindung zum NetScaler. Erreichbarkeit und Protokoll prüfen - "
                "ohne Angabe wird HTTPS verwendet, für HTTP \"http://<IP>\" eingeben.")
    if isinstance(exc, requests.exceptions.Timeout):
        return "Zeitüberschreitung bei der Verbindung zum NetScaler."
    return None


# ---------------------------------------------------------------------------
# Schreibzugriffe zaehlen -> "save ns config"
# Jede erfolgreiche Konfigurationsaenderung (POST/PUT/DELETE, ausser Login/Logout und Datei-Uploads)
# erhoeht einen Zaehler pro Thread/Request. Die Flask-App speichert am Ende des Requests EINMAL die
# Konfiguration (save_ns_config), wenn der Zaehler > 0 ist - nicht nach jedem einzelnen Aufruf.
# ---------------------------------------------------------------------------
_write_state = threading.local()


def reset_write_counter():
    _write_state.count = 0


def pending_writes():
    return getattr(_write_state, "count", 0)


def _send(method, url, **kwargs):
    """requests.<method>(url, **kwargs); zaehlt erfolgreiche Konfigurationsaenderungen."""
    response = getattr(requests, method)(url, **kwargs)
    if method in ("post", "put", "delete") and response.ok and "/config/systemfile" not in url:
        _write_state.count = pending_writes() + 1
    return response


def save_ns_config(nsip, token):
    """
    Speichert die laufende Konfiguration (CLI: save ns config; NITRO: POST nsconfig?action=save).
    Gibt (True, None) oder (False, Fehlertext) zurueck. Zaehlt nicht als Schreibzugriff.
    """
    url = f"{_base_url(nsip)}/nitro/v1/config/nsconfig?action=save"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = requests.post(url, headers=headers, cookies=cookies, json={"nsconfig": {}},
                                 verify=_verify(), timeout=30)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (save ns config): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (save ns config): {error}")
    return False, error


def nitro_login_detail(nsip, username, password):
    """Meldet am NetScaler an. Gibt (token, hinweis) zurueck: token None bei Misserfolg, hinweis = lesbare
    Ursache bei Verbindungs-/TLS-Fehlern (sonst None, z.B. bei falschen Zugangsdaten)."""
    url = f"{_base_url(nsip)}/nitro/v1/config/login"
    payload = {"login": {"username": username, "password": password}}
    try:
        response = requests.post(url, json=payload, verify=_verify(), timeout=10)
        response.raise_for_status()
        data = response.json()
        return (data.get("sessionid") or data.get("nitro_auth_token")), None
    except Exception as e:
        print(f"Login-Fehler: {type(e).__name__}")   # bewusst ohne Details (URL/Antwort) im Log
        return None, describe_login_error(e)


def nitro_login(nsip, username, password):
    """Wie nitro_login_detail(), liefert aber nur den Token (oder None)."""
    return nitro_login_detail(nsip, username, password)[0]


def nitro_logout(nsip, token):
    """Beendet die NITRO-Session auf dem NetScaler (POST logout). Best effort: Fehler werden nur geloggt."""
    try:
        response = requests.post(f"{_base_url(nsip)}/nitro/v1/config/logout",
                                 headers={"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token},
                                 cookies={"NITRO_AUTH_TOKEN": token}, json={"logout": {}},
                                 verify=_verify(), timeout=5)
        return response.ok
    except Exception as e:
        print(f"Logout-Fehler: {type(e).__name__}")
        return False

def get_ns_role(nsip, token):
    """
    Rolle des Knotens, an dem man angemeldet ist: 'standalone', 'primary', 'secondary' oder der rohe Master-State
    in Kleinbuchstaben (z. B. 'claim', 'inactive'); None, wenn nicht lesbar.
    ANNAHME (nicht an einer Appliance verifiziert): GET hanode liefert den lokalen Knoten mit id 0; ohne HA-Partner
    gibt es nur diesen einen Eintrag bzw. hastatus "NOT CONFIGURED" -> standalone. Cluster-Knoten werden nicht erkannt.
    """
    result = nitro_request(nsip, token, "/nitro/v1/config/hanode")
    if not result:
        return None
    nodes = [x for x in _as_list(result.get("hanode")) if isinstance(x, dict)]
    if not nodes:
        return None
    local = next((x for x in nodes if str(x.get("id")) == "0"), nodes[0])
    if len(nodes) <= 1 or "NOT CONFIGURED" in str(local.get("hastatus", "")).upper():
        return "standalone"
    state = str(local.get("masterstate") or "").strip().lower()
    return state or None


def get_ns_version(nsip, token):
    """
    Liest die NetScaler-Versionsnummer (GET nsversion) und formt daraus
    "<Release>.<Build>", z.B. "14.1.60.73" - vom Nutzer gewünschtes Format
    (Major.Minor.Build.Subbuild in einer Zeichenkette).

    Format des rohen "version"-Feldes (an einem echten NITRO-Beispiel
    verifiziert - Ansible-Collection-Debug-Log):
      "NetScaler NS13.1: Build 49.13.nc, Date: Jul 10 2023, 12:00:59 (64-bit)"
    Daraus wird per Regex "NS(<release>): Build (<build>)" herausgelesen; ein
    Suffix wie ".nc" (non-classic build) an der Build-Zahl wird ignoriert
    (nur die numerischen, punktgetrennten Anteile werden übernommen).

    Gibt die zusammengesetzte Versionszeichenkette zurück, oder None, wenn
    das Feld fehlt, das Format nicht erkannt wird, oder der Request fehlschlägt.
    """
    result = nitro_request(nsip, token, "/nitro/v1/config/nsversion")
    if not result:
        return None
    obj = _as_list(result.get("nsversion"))
    if not obj or not isinstance(obj[0], dict):
        return None
    raw = obj[0].get("version", "")
    match = re.search(r'NS([\d.]+):\s*Build\s*(\d+(?:\.\d+)*)', raw)
    if not match:
        return None
    release, build = match.group(1), match.group(2)
    return f"{release}.{build}"


def nitro_request(nsip, token, endpoint, method='GET', data=None):
    url = f"{_base_url(nsip)}{endpoint}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        if method.upper() == 'GET':
            response = requests.get(url, headers=headers, cookies=cookies, verify=_verify(), timeout=10)
        elif method.upper() == 'POST':
            response = _send('post', url, headers=headers, cookies=cookies, json=data, verify=_verify(), timeout=10)
        elif method.upper() == 'PUT':
            response = _send('put', url, headers=headers, cookies=cookies, json=data, verify=_verify(), timeout=10)
        elif method.upper() == 'DELETE':
            response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=10)
        else:
            raise ValueError(f"Unsupported method: {method}")
        response.raise_for_status()
        # NITRO liefert bei manchen Config-Updates (PUT/DELETE) einen leeren
        # Body mit HTTP 200/204 zurück. response.json() würde dabei eine
        # Exception werfen und faelschlich als Fehler durchgehen - daher
        # wird ein leerer Erfolg hier explizit als {} behandelt (truthy,
        # aber von None bei echten Fehlern unterscheidbar).
        if not response.content or not response.content.strip():
            return {}
        return response.json()
    except Exception as e:
        print(f"FEHLER bei NITRO-Request ({endpoint}): {e}")
        return None

def _as_list(value):
    """
    Normalisiert ein NITRO-Ergebnisfeld auf eine Liste. NITRO liefert bei
    GENAU EINEM Treffer - egal ob bei einer nach Name abgefragten Bindung
    (z.B. lbvserver_service_binding/<name>) oder einer normalen Auflistung
    (z.B. appfwsignatures mit nur einem Objekt) - ein einzelnes Objekt statt
    eines Arrays mit einem Element. Real aufgetreten (siehe README) für
    appfwsignatures; um denselben Fehler nicht an jeder weiteren Stelle
    einzeln nachzuvollziehen, wird JEDE Listen-Rückgabe aus NITRO über diese
    Funktion normalisiert. Ohne sie würde über die Dict-Keys (Strings) statt
    über das eigentliche Objekt iteriert (AttributeError -> 500).
    """
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def get_waf_policies(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/appfwpolicy")
    return _as_list(result.get("appfwpolicy")) if result else []

def get_waf_profiles(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/appfwprofile")
    return _as_list(result.get("appfwprofile")) if result else []

def get_appfw_profile(nsip, token, profile_name):
    """Liest ein einzelnes appfwprofile-Objekt (Read-Modify-Write vor einem Update)."""
    result = nitro_request(nsip, token, f"/nitro/v1/config/appfwprofile/{quote(profile_name, safe='')}")
    if not result:
        return None
    profiles = result.get("appfwprofile", [])
    if not profiles:
        return None
    return profiles[0] if isinstance(profiles, list) else profiles

def _put_object(nsip, token, object_type, name, updates):
    """
    Gemeinsamer PUT fuer benannte NITRO-Objekte (appfwprofile, botprofile).
    Gibt (True, None) oder (False, Fehlertext) zurueck.
    """
    url = f"{_base_url(nsip)}/nitro/v1/config/{object_type}/{quote(name, safe='')}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    data = {object_type: {"name": name, **updates}}
    try:
        response = _send('put', url, headers=headers, cookies=cookies, json=data, verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (PUT {object_type} {name}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (PUT {object_type} {name}): {error}")
    return False, error


def update_appfw_profile(nsip, token, profile_name, updates):
    """
    Aktualisiert ein appfwprofile per PUT mit den in 'updates' übergebenen
    Feldern (z.B. {'bufferoverflowmaxurllength': 960}). 'updates' sollte
    bereits alle zu erhaltenden Werte enthalten (z.B. bestehende Action-
    Tokens), da NITRO PUT das jeweilige Feld ersetzt, nicht zusammenführt.

    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext) - baut den
    Request bewusst selbst auf (statt über das generische nitro_request(),
    das einen Fehler nur serverseitig loggt und nach außen nur None zurückgibt),
    damit der tatsächliche NITRO-Fehlertext bis in die Oberfläche durchgereicht
    werden kann, statt nur einer generischen "Details ggf. im NetScaler-Log"-
    Meldung, die dem Nutzer (und bei der Fehlersuche: uns) nichts verrät.
    """
    return _put_object(nsip, token, "appfwprofile", profile_name, updates)

def get_policy_vserver_bindings(nsip, token, policy_name):
    """
    Ermittelt, an welche vServer (LB/CS) eine WAF-Policy gebunden ist.
    Nutzt den NITRO-Endpunkt appfwpolicy_binding, der u.a. die
    Unterobjekte appfwpolicy_lbvserver_binding, appfwpolicy_csvserver_binding
    und appfwpolicy_appfwglobal_binding liefert.
    """
    endpoint = f"/nitro/v1/config/appfwpolicy_binding/{quote(policy_name, safe='')}"
    result = nitro_request(nsip, token, endpoint)
    if not result:
        return []

    entries = result.get("appfwpolicy_binding", [])
    if not entries:
        return []
    entry = entries[0] if isinstance(entries, list) else entries

    vservers = []
    # Tokens, die NITRO im "boundto"-Feld als Bindepunkt-/Typinfo voranstellt
    # z.B. "REQ VSERVER lb-juice" -> der eigentliche vServer-Name ist "lb-juice"
    boundto_keywords = {
        "REQ", "RESP", "VSERVER", "POLICYLABEL", "GLOBAL",
        "OVERRIDE", "DEFAULT", "OTHERTCP", "REQUEST", "RESPONSE"
    }
    for key in ("appfwpolicy_lbvserver_binding", "appfwpolicy_csvserver_binding"):
        for b in _as_list(entry.get(key)):
            boundto = b.get("boundto") or b.get("name") or ""
            tokens = [t for t in boundto.split() if t.upper() not in boundto_keywords]
            vserver_name = tokens[-1] if tokens else None
            if vserver_name and vserver_name not in vservers:
                vservers.append(vserver_name)

    if entry.get("appfwpolicy_appfwglobal_binding"):
        vservers.append("Global gebunden")

    return vservers

def get_policy_stats(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/stat/appfwpolicy")
    stats_list = _as_list(result.get("appfwpolicy")) if result else []
    stats_dict = {}
    for s in stats_list:
        name = s.get('name')
        if name:
            stats_dict[name] = s
    return stats_dict

def get_system_file(nsip, token, filelocation, filename):
    """
    Liest eine Datei über den NITRO-Endpunkt "systemfile" (z.B. ns.log aus
    /var/log). Die Datei wird von NITRO Base64-kodiert und IMMER
    VOLLSTÄNDIG zurückgegeben - es gibt kein Offset/Tail-Lesen über diese
    API. Bei einer aktiven Appliance kann das mehrere MB umfassen; das
    ist bei häufigem Polling zu bedenken (siehe get_appfw_log_entries).
    Gibt den dekodierten Text zurück, oder None bei Fehler
    (z.B. fehlende Berechtigung oder Datei nicht vorhanden).
    """
    endpoint = (
        "/nitro/v1/config/systemfile?args=filelocation:"
        f"{quote(filelocation, safe='')},filename:{quote(filename, safe='')}"
    )
    result = nitro_request(nsip, token, endpoint)
    if not result:
        return None
    files = result.get("systemfile", [])
    if not files:
        return None
    file_obj = files[0] if isinstance(files, list) else files
    content_b64 = file_obj.get("filecontent")
    if not content_b64:
        return None
    try:
        return base64.b64decode(content_b64).decode("utf-8", errors="replace")
    except Exception as e:
        print(f"FEHLER beim Dekodieren von {filename}: {e}")
        return None

def get_system_file_bytes(nsip, token, filelocation, filename):
    """
    Liest eine Datei ueber NITRO systemfile als Rohbytes (Base64-dekodiert).
    Gibt (bytes, None) oder (None, Fehlertext) zurueck.
    """
    url = (f"{_base_url(nsip)}/nitro/v1/config/systemfile?args=filelocation:"
           f"{quote(filelocation, safe='')},filename:{quote(filename, safe='')}")
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = requests.get(url, headers=headers, cookies=cookies, verify=_verify(), timeout=60)
    except Exception as e:
        return None, f"Verbindungsfehler zum NetScaler: {e}"
    if not response.ok:
        return None, _extract_nitro_error(response)
    try:
        files = response.json().get("systemfile", [])
        file_obj = files[0] if isinstance(files, list) else files
        content = base64.b64decode(file_obj.get("filecontent") or "")
    except Exception as e:
        return None, f"Antwort nicht lesbar: {e}"
    if not content:
        return None, "Die Datei ist leer oder wurde nicht geliefert."
    return content, None


def get_appfw_log_text(nsip, token, filelocation='/var/log', filename='ns.log'):
    """Liest die komplette Logdatei (siehe get_system_file) und gibt den
    Rohtext zurück, oder None bei Fehler."""
    return get_system_file(nsip, token, filelocation, filename)

def add_appfw_starturl_binding(nsip, token, profile_name, starturl_pattern, comment=None):
    """
    Fügt eine neue Start-URL-Relaxation-Regel zu einem Profil hinzu
    (POST auf appfwprofile_starturl_binding). 'starturl_pattern' ist ein
    regulärer Ausdruck (PCRE) - im Unterschied zu Cookie/Field Consistency
    gibt es für Start URL kein separates isRegex-Flag, der Wert wird immer
    als Regex interpretiert. Gibt (True, None) bzw. (False, NITRO-Fehlertext) zurück.
    """
    binding = {"name": profile_name, "starturl": starturl_pattern}
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_starturl_binding", binding)

def _extract_nitro_error(response):
    """Liest die Fehlermeldung aus einer NITRO-Fehlerantwort
    (z.B. {"errorcode": 273, "message": "Resource already exists"}).
    Fällt auf den HTTP-Status zurück, wenn kein JSON geliefert wird (oder das
    JSON kein Objekt ist, z.B. bei einem HTTP 500 ganz ohne Antworttext -
    reale NetScaler-Fehler sind nicht immer ein JSON-Objekt mit "message")."""
    try:
        body = response.json()
        if isinstance(body, dict):
            message = body.get("message")
            if message:
                code = body.get("errorcode")
                return f"{message} (NITRO {code})" if code else str(message)
    except ValueError:
        pass
    return f"HTTP {response.status_code}"

def add_appfw_binding(nsip, token, binding_type, binding):
    """
    Legt ein Binding-Objekt (z.B. appfwprofile_sqlinjection_binding) per POST
    an. Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext) - der
    Fehlertext stammt direkt von NetScaler (z.B. "Resource already exists"
    oder eine Regex-Fehlermeldung), damit die UI die Ursache anzeigen kann.
    """
    url = f"{_base_url(nsip)}/nitro/v1/config/{binding_type}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post',
            url, headers=headers, cookies=cookies,
            json={binding_type: binding}, verify=_verify(), timeout=10
        )
    except Exception as e:
        print(f"FEHLER bei NITRO-Request ({binding_type}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request ({binding_type}): {error}")
    return False, error

def add_appfw_sqlinjection_binding(nsip, token, profile_name, field_name, action_url_regex,
                                   location='FORMFIELD', value_type=None, value_expr=None,
                                   comment=None):
    """
    HTML-SQL-Injection-Relaxation (appfwprofile_sqlinjection_binding), an
    Feldname UND Form-Action-URL gebunden. Der Feldname wird als Literal
    angelegt (isregex_sql=NOTREGEX), die URL ist wie bei NetScaler-Learning
    ein verankerter Regex.

    Mit value_type + value_expr (fein granulare Regel) wird NUR dieses eine
    Muster freigegeben; alle übrigen SQL-Muster werden für Feld + URL weiter
    geprüft. value_type: Keyword | SpecialString | Wildchar; value_expr wird
    als Literal angelegt (isvalueregex_sql=NOTREGEX). Ohne value_type/-expr
    würde das ganze Feld von ALLEN SQL-Prüfungen ausgenommen - das nutzt die
    App bewusst nicht mehr für HTML.
    location: FORMFIELD | HEADER | COOKIE.
    """
    binding = {
        "name": profile_name,
        "sqlinjection": field_name,
        "isregex_sql": "NOTREGEX",
        "formactionurl_sql": action_url_regex,
        "as_scan_location_sql": location,
        "state": "ENABLED",
    }
    if value_type and value_expr:
        binding["as_value_type_sql"] = value_type
        binding["as_value_expr_sql"] = value_expr
        binding["isvalueregex_sql"] = "NOTREGEX"
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_sqlinjection_binding", binding)

def add_appfw_xmlsqlinjection_binding(nsip, token, profile_name, element_name,
                                      location='ELEMENT', comment=None):
    """
    XML-SQL-Injection-Relaxation (appfwprofile_xmlsqlinjection_binding).
    ACHTUNG: Diese Regel hat in NetScaler keinen URL-Bezug - sie gilt für
    das genannte Element/Attribut im gesamten Profil.
    location: ELEMENT | ATTRIBUTE.
    """
    binding = {
        "name": profile_name,
        "xmlsqlinjection": element_name,
        "isregex_xmlsql": "NOTREGEX",
        "as_scan_location_xmlsql": location,
        "state": "ENABLED",
    }
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_xmlsqlinjection_binding", binding)

def add_appfw_jsonsqlurl_binding(nsip, token, profile_name, url_regex, comment=None):
    """
    JSON-SQL-Injection-Relaxation (appfwprofile_jsonsqlurl_binding), an die
    URL gebunden. ACHTUNG: Es wird nur das URL-Feld gesetzt - die SQL-Prüfung
    entfällt damit für ALLE Keys dieser URL (nicht nur den gemeldeten).
    """
    binding = {
        "name": profile_name,
        "jsonsqlurl": url_regex,
        "state": "ENABLED",
    }
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_jsonsqlurl_binding", binding)

def add_appfw_denyurl_binding(nsip, token, profile_name, url_regex, comment=None):
    """
    Legt eine Deny-URL-Regel an (appfwprofile_denyurl_binding). Anders als die
    meisten Relaxations ist das eine Ergänzung (Regel), keine Ausnahme: Zugriffe
    auf URLs, die 'url_regex' (PCRE) treffen, werden gemäß denyurlaction des
    Profils abgewiesen. Deny URL hat Vorrang vor Start URL.
    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext).
    """
    binding = {
        "name": profile_name,
        "denyurl": url_regex,
        "state": "ENABLED",
    }
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_denyurl_binding", binding)

def add_appfw_cmdinjection_binding(nsip, token, profile_name, field_name, action_url_regex,
                                   location='FORMFIELD', value_type=None, value_expr=None,
                                   comment=None):
    """
    HTML-Command-Injection-Relaxation (appfwprofile_cmdinjection_binding), an
    Feldname UND Form-Action-URL gebunden - Aufbau wie bei SQL Injection, aber
    mit dem Suffix _cmd. Mit value_type + value_expr wird NUR dieses eine Muster
    freigegeben (value_type: Keyword | SpecialString; value_expr als Literal,
    isvalueregex_cmd=NOTREGEX); alle übrigen Command-Injection-Muster werden für
    Feld + URL weiter geprüft. Der Feldname wird als Literal angelegt
    (isregex_cmd=NOTREGEX), die URL ist ein verankerter Regex.
    location: FORMFIELD | HEADER | COOKIE.
    """
    binding = {
        "name": profile_name,
        "cmdinjection": field_name,
        "isregex_cmd": "NOTREGEX",
        "formactionurl_cmd": action_url_regex,
        "as_scan_location_cmd": location,
        "state": "ENABLED",
    }
    if value_type and value_expr:
        binding["as_value_type_cmd"] = value_type
        binding["as_value_expr_cmd"] = value_expr
        binding["isvalueregex_cmd"] = "NOTREGEX"
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_cmdinjection_binding", binding)

def set_cookie_consistency_transform(nsip, token, profile_name, cookie_encryption,
                                     cookie_proxying, add_cookie_flags):
    """
    Stellt den Cookie-Consistency-Check von 'block' auf 'transform' um: liest
    das Profil, entfernt 'block' aus cookieconsistencyaction (log/stats/learn
    bleiben erhalten), aktiviert cookieTransforms und setzt die drei
    Transform-Einstellungen. cookieTransforms muss laut NetScaler-Doku ON
    sein, sonst wirken die drei Einstellungen nicht ("no cookie
    transformations are performed regardless of any other settings").
    Gibt (True, aktualisierte Action-Tokens, ob 'block' vorher gesetzt war, None)
    oder (False, None/Tokens, False/had_block, Fehlertext) zurück; ist das Profil
    nicht lesbar, wird nichts geschrieben. Der Erfolg ist das ok-Flag aus
    update_appfw_profile() - NICHT dessen Tupel (ein Tupel ist immer "wahr").
    """
    profile = get_appfw_profile(nsip, token, profile_name)
    if profile is None:
        return False, None, False, f'Profil "{profile_name}" ist nicht lesbar.'

    from profile_parser import parse_action_tokens
    original_tokens = parse_action_tokens(profile.get('cookieconsistencyaction'))
    had_block = 'block' in original_tokens
    tokens = [t for t in original_tokens if t not in ('block', 'none')]

    ok, error = update_appfw_profile(nsip, token, profile_name, {
        'cookieconsistencyaction': tokens,
        'cookietransforms': 'ON',
        'cookieencryption': cookie_encryption,
        'cookieproxying': cookie_proxying,
        'addcookieflags': add_cookie_flags,
    })
    return ok, tokens, had_block, error

def add_appfw_csrftag_binding(nsip, token, profile_name, origin_url_regex, action_url_regex, comment=None):
    """
    CSRF-Form-Tagging-Relaxation (appfwprofile_csrftag_binding). Anders als
    die meisten Checks braucht CSRF ZWEI Muster:
      csrftag           - Form-Origin-URL (PCRE)
      csrfformactionurl  - Form-Action-URL (PCRE), OHNE Query-String
    ANNAHME (Feldnamen nicht mit letzter Sicherheit verifiziert, siehe
    README): "csrftag" = Origin-URL, "csrfformactionurl" = Action-URL - das
    folgt der Namenskonvention aller anderen Bindings (Hauptfeld ohne Suffix
    + "formactionurl_<check>"/"<check>formactionurl") und der Reihenfolge
    der CLI-Syntax "-CSRFTag <originURL> <actionURL>".
    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext).
    """
    binding = {
        "name": profile_name,
        "csrftag": origin_url_regex,
        "csrfformactionurl": action_url_regex,
        "state": "ENABLED",
    }
    if comment:
        binding["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile_csrftag_binding", binding)

# ---------------------------------------------------------------------------
# VServer / Service (Grundlage für die objektbezogene Regel-Erstellung)
# ---------------------------------------------------------------------------
# ANNAHME: Es werden nur LB- und CS-VServer sowie klassische Services/
# ServiceGroups gelesen - GSLB, VPN und andere VServer-Typen sind nicht
# abgedeckt, da sie fuer AppFW-Bindungen unüblich sind.

def get_lb_vservers(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/lbvserver")
    return _as_list(result.get("lbvserver")) if result else []

def get_cs_vservers(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/csvserver")
    return _as_list(result.get("csvserver")) if result else []

def get_lbvserver_service_bindings(nsip, token, vserver_name):
    """Services/ServiceGroups, die an einen LB-VServer gebunden sind."""
    endpoint = f"/nitro/v1/config/lbvserver_service_binding/{quote(vserver_name, safe='')}"
    result = nitro_request(nsip, token, endpoint)
    return _as_list(result.get("lbvserver_service_binding")) if result else []

def get_lbvserver_servicegroup_bindings(nsip, token, vserver_name):
    endpoint = f"/nitro/v1/config/lbvserver_servicegroup_binding/{quote(vserver_name, safe='')}"
    result = nitro_request(nsip, token, endpoint)
    return _as_list(result.get("lbvserver_servicegroup_binding")) if result else []

def get_csvserver_lbvserver_binding(nsip, token, vserver_name):
    """An welchen LB-VServer ein CS-VServer per Default weiterleitet (falls konfiguriert)."""
    endpoint = f"/nitro/v1/config/csvserver_lbvserver_binding/{quote(vserver_name, safe='')}"
    result = nitro_request(nsip, token, endpoint)
    return _as_list(result.get("csvserver_lbvserver_binding")) if result else []

def get_vserver_appfwpolicy_bindings(nsip, token, vserver_type, vserver_name):
    """
    Liest die an einen VServer gebundenen AppFW-Policies inkl. Priorität -
    die Umkehrrichtung von get_policy_vserver_bindings() (dort: Policy ->
    VServer-Namen; hier: VServer -> volle Bindungsobjekte mit Priorität).
    vserver_type: 'lb' oder 'cs'.
    """
    binding = "lbvserver_appfwpolicy_binding" if vserver_type == "lb" else "csvserver_appfwpolicy_binding"
    endpoint = f"/nitro/v1/config/{binding}/{quote(vserver_name, safe='')}"
    result = nitro_request(nsip, token, endpoint)
    return _as_list(result.get(binding)) if result else []

def add_appfw_policy(nsip, token, policy_name, rule, profile_name, comment=None):
    """
    Legt eine neue AppFW-Policy an (POST appfwpolicy). CLI-Äquivalent:
    "add appfw policy <name> <rule> <profilename>". Gibt (True, None) bei
    Erfolg zurück, sonst (False, Fehlertext).
    """
    body = {"name": policy_name, "rule": rule, "profilename": profile_name}
    if comment:
        body["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwpolicy", body)

def add_vserver_appfwpolicy_binding(nsip, token, vserver_type, vserver_name, policy_name, priority):
    """
    Bindet eine bestehende AppFW-Policy an einen LB- oder CS-VServer. CLI-
    Äquivalent: "bind lb/cs vserver <name> -policyName <policy> -priority <n>".
    ANNAHME (nicht gegen eine echte Appliance verifiziert): anders als bei
    Responder-/Rewrite-Bindungen ist "-type REQUEST|RESPONSE" bei AppFW-
    Policy-Bindungen laut den gefundenen CLI-Beispielen optional und wird
    hier bewusst weggelassen, da eine AppFW-Policy Request UND Response
    abdeckt. Falls die eigene Appliance das Feld doch verlangt, hier
    "type": "REQUEST" ergänzen.
    WICHTIG: KEIN "comment"-Feld senden - anders als appfwprofile_*_binding
    (SQL/CMD/DenyURL/CSRF) lehnt lbvserver_appfwpolicy_binding /
    csvserver_appfwpolicy_binding dieses Feld ab (NITRO-Fehler 278 "Invalid
    argument [comment]", real aufgetreten - siehe README).
    vserver_type: 'lb' oder 'cs'. Gibt (True, None) oder (False, Fehlertext) zurück.
    """
    binding_type = "lbvserver_appfwpolicy_binding" if vserver_type == "lb" else "csvserver_appfwpolicy_binding"
    body = {"name": vserver_name, "policyname": policy_name, "priority": priority}
    return add_appfw_binding(nsip, token, binding_type, body)

def add_appfw_profile(nsip, token, profile_name, defaults, comment=None):
    """
    Legt ein neues, leeres appfwprofile an. CLI-Äquivalent:
    "add appfw profile <name> -defaults <defaults> [-comment ...]".
    defaults: 'basic' | 'advanced' | 'core' | 'cve'. Typ (HTML/XML) und
    Signatur werden bewusst NICHT hier mitgeschickt, sondern per separatem
    update_appfw_profile()-Aufruf gesetzt - laut Citrix-Doku können
    "defaults" und "type" nicht im selben Aufruf gesetzt werden ("add appfw
    profile" mit -defaults, danach "set appfw profile" für -type).
    Gibt (True, None) oder (False, Fehlertext) zurück.
    """
    body = {"name": profile_name, "defaults": defaults}
    if comment:
        body["comment"] = comment
    return add_appfw_binding(nsip, token, "appfwprofile", body)

def _parse_signature_objects_report(text):
    """
    Parst den Freitext im "response"-Feld von GET appfwsignatures (Format
    der CLI-Ausgabe "show appfw signatures") in einzelne Objekte. Beispiel
    einer Zeile: '1)\\tUrl: default_signatures.xml\\tName: "*Default
    Signatures"\\n\\tCreation Date: ...'. Jeder Eintrag beginnt am
    Zeilenanfang mit "<Zahl>)\\t" und geht bis zum nächsten solchen Marker
    oder bis zur abschließenden "Total signatures Size:"-Zusammenfassung.
    Eingebaute Signatur-Sets (von Citrix mitgeliefert) sind an einem
    führenden "*" im Namen erkennbar, z.B. "*Default Signatures" -
    entsprechend als is_default=True markiert (Analogon zu
    DEFAULT_PROFILE_NAMES bei Profilen).

    Zusätzlich zu name/url/is_default werden die übrigen, je nach Objekt
    unterschiedlich vorhandenen Metadaten mitgelesen (alle optional - z.B.
    fehlt "Comment"/"AutoEnable" bei eingebauten Sets, "Encrypted Version"
    oft bei eigenen): date_label ("Creation Date" oder "Import Date", je
    nachdem was im Text steht), date_value, base_version, size (Bytes als
    int, falls vorhanden), comment, autoenable, encrypted_version. Für die
    "Details anzeigen"-Ansicht der Signatur-Objekte gedacht - anders als bei
    den lokalen Signatur-Kategorien gibt es hier keine CVE-Liste, nur diese
    Objekt-Metadaten aus dem Text.
    """
    if not text:
        return []
    blocks = re.split(r'\n(?=\d+\)\t)', text.strip())
    entries = []
    for block in blocks:
        name_match = re.search(r'Name:\s*"([^"]*)"', block)
        if not name_match:
            continue
        url_match = re.search(r'Url:\s*([^\t\n]+)', block)
        date_match = re.search(r'(Creation|Import) Date:\s*([^\t\n]+)', block)
        base_version_match = re.search(r'Base Version:\s*"([^"]*)"', block)
        size_match = re.search(r'Size:\s*([\d,]+)\s*bytes', block)
        comment_match = re.search(r'Comment:\s*"([^"]*)"', block)
        autoenable_match = re.search(r'AutoEnable New Signatures:\s*"([^"]*)"', block)
        encrypted_match = re.search(r'Encrypted Version:\s*"([^"]*)"', block)
        name = name_match.group(1)
        entries.append({
            'name': name,
            'url': url_match.group(1).strip() if url_match else '',
            'is_default': name.startswith('*'),
            'date_label': (date_match.group(1) + ' Date') if date_match else '',
            'date_value': date_match.group(2).strip() if date_match else '',
            'base_version': base_version_match.group(1) if base_version_match else '',
            'size': int(size_match.group(1).replace(',', '')) if size_match else None,
            'comment': comment_match.group(1) if comment_match else '',
            'autoenable': autoenable_match.group(1) if autoenable_match else '',
            'encrypted_version': encrypted_match.group(1) if encrypted_match else '',
        })
    return entries


def get_appfw_signature_objects(nsip, token):
    """
    Liste der auf dem NetScaler vorhandenen Signature-Objekte. GET
    appfwsignatures OHNE Namen liefert NICHT, wie bei appfwpolicy/
    appfwprofile üblich, eine Liste einzelner Objekte, sondern ein
    einzelnes appfwsignatures-Objekt mit einem "response"-Feld im
    CLI-Textformat - deshalb der separate Text-Parser oben, statt der
    sonst üblichen strukturierten Auswertung.
    """
    result = nitro_request(nsip, token, "/nitro/v1/config/appfwsignatures")
    if not result:
        return []
    objs = _as_list(result.get("appfwsignatures"))
    if not objs or not isinstance(objs[0], dict):
        return []
    return _parse_signature_objects_report(objs[0].get("response", ""))

def delete_appfw_signature_object(nsip, token, signature_name):
    """
    Löscht ein Signatur-Objekt (DELETE appfwsignatures/<name>). CLI-
    Äquivalent: "rm appfw signature <name>". NetScaler weist das laut
    Erwartung ab, solange das Objekt noch einem Profil zugewiesen ist
    (die App prüft das zusätzlich selbst vorab, siehe app.py -
    doppelt abgesichert, damit die Fehlermeldung klar ist statt eines
    rohen NITRO-Fehlers).
    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext).
    """
    url = f"{_base_url(nsip)}/nitro/v1/config/appfwsignatures/{quote(signature_name, safe='')}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=10)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (delete appfwsignatures {signature_name}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (delete appfwsignatures {signature_name}): {error}")
    return False, error

def upload_system_file(nsip, token, filelocation, filename, content_bytes):
    """
    Lädt eine Datei auf den NetScaler hoch (POST systemfile). Offiziell
    dokumentiertes Beispiel (developer-docs.netscaler.com,
    "Performing Citrix ADC Resource Operations"):
        {"systemfile": {"filename": "cert1.crt",
                        "filelocation": "/nsconfig/ssl.html",
                        "filecontent": "<Base64>", "fileencoding": "BASE64"}}
    Überschreibt eine gleichnamige, bereits vorhandene Datei stillschweigend
    (kein "-overwrite"-Flag hier gesetzt/geprüft).
    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext).
    """
    body = {
        "filename": filename,
        "filelocation": filelocation,
        "filecontent": base64.b64encode(content_bytes).decode("ascii"),
        "fileencoding": "BASE64",
    }
    url = f"{_base_url(nsip)}/nitro/v1/config/systemfile"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post',
            url, headers=headers, cookies=cookies,
            json={"systemfile": body}, verify=_verify(), timeout=60
        )
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (upload systemfile {filename}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (upload systemfile {filename}): {error}")
    return False, error


def import_appfw_signature_from_file(nsip, token, filelocation, filename, name):
    """
    Erstellt ein neues Signatur-Objekt aus einer zuvor per
    upload_system_file() hochgeladenen Datei. CLI-Äquivalent (laut
    Citrix-Doku belegtes Beispiel): "import appfw signatures
    local:signatures.xml MySignatures".

    HINTERGRUND (siehe README): Ein API-Befehl zum Klonen eines
    BESTEHENDEN Signatur-Objekts existiert laut Citrix nicht (vom Nutzer
    mit dem Citrix-PM abgeklärt; zwei reale NITRO-Fehler 3197 beim Versuch,
    "import ... DEFAULT <name>" zu nutzen - auch ohne jede Regel-Filterung -
    bestätigen das). Der stattdessen unterstützte Weg ist der Import einer
    SELBST HOCHGELADENEN Datei. Der gewünschte Regelzustand (welche Regeln
    aktiv sind) wird deshalb bereits VOR dem Hochladen direkt in die Datei
    geschrieben (siehe signature_file_parser.build_filtered_signature_xml),
    nicht nachträglich per Einzelaufrufen.

    **NICHT VERIFIZIERT**: Weder das genaue Verzeichnis für hochgeladene
    Signaturdateien noch die exakte Auflösung von "src" für eine solche
    Datei (hier: "local:<filename>", dem Dokubeispiel folgend - alternativ
    könnte der vollständige Pfad wie z.B. "/var/tmp/<filename>" nötig sein,
    falls "local:" nicht wie erwartet aufgelöst wird).

    Gibt (True, None) bei Erfolg zurück, sonst (False, Fehlertext).
    """
    body = {"name": name, "src": f"local:{filename}"}
    url = f"{_base_url(nsip)}/nitro/v1/config/appfwsignatures?action=import"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post',
            url, headers=headers, cookies=cookies,
            json={"appfwsignatures": body}, verify=_verify(), timeout=60
        )
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (import appfwsignatures {name} von Datei): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (import appfwsignatures {name} von Datei): {error}")
    return False, error



# ---------------------------------------------------------------------------
# BOT Management (botpolicy / botprofile)
# ---------------------------------------------------------------------------
# Ohne Bot-Management-Lizenz liefert NetScaler bei diesen Endpunkten einen
# Fehler; nitro_request() gibt dann None zurueck und die Getter eine leere
# Liste - die Oberflaeche zeigt dann einfach "keine Eintraege".

def get_bot_policies(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/botpolicy")
    return _as_list(result.get("botpolicy")) if result else []


def get_bot_profiles(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/botprofile")
    return _as_list(result.get("botprofile")) if result else []


def get_bot_signatures(nsip, token):
    """
    Liste der botsignature-Objekte (GET botsignature). Liefert NetScaler
    strukturierte Objekte mit "name", werden diese direkt verwendet; kommt
    stattdessen (wie bei appfwsignatures) ein einzelnes Objekt mit
    CLI-Freitext im "response"-Feld, wird dieser Text per Regex ausgewertet.
    Eingebaute Signatur-Objekte erkennt man am fuehrenden "*" im Namen
    (z.B. "*Default BOT Signature") bzw. an "default" im Namen.
    """
    result = nitro_request(nsip, token, "/nitro/v1/config/botsignature")
    if not result:
        return []
    objs = [o for o in _as_list(result.get("botsignature")) if isinstance(o, dict)]
    entries = []
    if objs and not any(o.get("name") for o in objs):
        text = objs[0].get("response", "") or ""
        for match in re.finditer(r'Name:\s*"([^"]*)"', text):
            entries.append({"name": match.group(1)})
    else:
        entries = [o for o in objs if o.get("name")]
    signatures = []
    for obj in entries:
        name = str(obj.get("name"))
        signatures.append({
            "name": name,
            "comment": obj.get("comment", "") or "",
            "src": obj.get("src", "") or "",
            "version": _int_or_none(obj.get("version")),
            "is_default": name.startswith("*") or "default" in name.lower(),
        })
    return signatures


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _botsignature_action(nsip, token, action, body):
    """POST botsignature?action=<action>. Gibt (True, None) oder (False, Fehlertext) zurueck."""
    url = f"{_base_url(nsip)}/nitro/v1/config/botsignature?action={action}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post', url, headers=headers, cookies=cookies,
                                 json={"botsignature": body}, verify=_verify(), timeout=60)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request ({action} botsignature): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request ({action} botsignature): {error}")
    return False, error


def import_bot_signature(nsip, token, name, src, comment=None):
    """CLI: import bot signature <src> <name> [-comment ...]; src ist eine URL (Doku-Beispiel)."""
    body = {"name": name, "src": src}
    if comment:
        body["comment"] = comment
    return _botsignature_action(nsip, token, "import", body)


def get_bot_settings(nsip, token):
    """GET botsettings -> dict (u.a. signatureurl, signatureautoupdate) oder None."""
    result = nitro_request(nsip, token, "/nitro/v1/config/botsettings")
    if not result:
        return None
    objs = _as_list(result.get("botsettings"))
    return objs[0] if objs and isinstance(objs[0], dict) else None


def set_bot_settings(nsip, token, fields):
    """PUT botsettings (z.B. {"signatureurl": ...}). Gibt (True, None) oder (False, Fehlertext)."""
    url = f"{_base_url(nsip)}/nitro/v1/config/botsettings"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('put', url, headers=headers, cookies=cookies,
                                json={"botsettings": fields}, verify=_verify(), timeout=20)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (PUT botsettings): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (PUT botsettings): {error}")
    return False, error


def get_appfw_cef_logging(nsip, token):
    """
    Liest die globale AppFW-Einstellung CEF-Logging (CLI: show appfw settings | grep CEFLogging).
    Gibt "ON", "OFF" oder None zurueck (None = nicht lesbar oder Feld nicht in der Antwort - dann
    keine Aussage, damit kein falscher Alarm entsteht). Das NITRO-Feld heisst laut Referenz "cef";
    "ceflogging" wird zusaetzlich akzeptiert.
    """
    result = nitro_request(nsip, token, "/nitro/v1/config/appfwsettings")
    if not result:
        return None
    objs = _as_list(result.get("appfwsettings"))
    settings = objs[0] if objs and isinstance(objs[0], dict) else {}
    for key, value in settings.items():
        if key.lower() in ("cef", "ceflogging"):
            value = str(value).strip().upper()
            return value if value in ("ON", "OFF") else None
    return None


def set_appfw_cef_logging(nsip, token, enabled=True):
    """
    Schaltet CEF-Logging global ein/aus (CLI: set appfw settings -CEFLogging ON|OFF).
    PUT appfwsettings {"cef": "ON"}; lehnt der NetScaler den Feldnamen ab, wird "ceflogging" probiert.
    Gibt (True, None) oder (False, NITRO-Fehlertext) zurueck.
    """
    value = "ON" if enabled else "OFF"
    first_error = None
    for field in ("cef", "ceflogging"):
        url = f"{_base_url(nsip)}/nitro/v1/config/appfwsettings"
        headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
        cookies = {"NITRO_AUTH_TOKEN": token}
        try:
            response = _send('put', url, headers=headers, cookies=cookies,
                                    json={"appfwsettings": {field: value}}, verify=_verify(), timeout=15)
        except Exception as e:
            print(f"FEHLER bei NITRO-Request (PUT appfwsettings): {type(e).__name__}")
            return False, f"Verbindungsfehler zum NetScaler: {e}"
        if response.ok:
            return True, None
        error = _extract_nitro_error(response)
        print(f"FEHLER bei NITRO-Request (PUT appfwsettings {field}): {error}")
        first_error = first_error or error
        if "invalid" not in (error or "").lower() and "unknown" not in (error or "").lower():
            break   # nur bei "Feldname unbekannt" lohnt der zweite Versuch
    return False, first_error


def delete_bot_signature(nsip, token, name):
    """DELETE botsignature/<name> (CLI: rm bot signature <name>). Gibt (True, None) oder (False, Fehlertext)."""
    url = f"{_base_url(nsip)}/nitro/v1/config/botsignature/{quote(name, safe='')}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=20)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (DELETE botsignature {name}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (DELETE botsignature {name}): {error}")
    return False, error


def update_bot_signature(nsip, token, name):
    """CLI: update bot signature <name> - holt die neueste Version ueber die Auto-Update-URL des NetScalers."""
    return _botsignature_action(nsip, token, "update", {"name": name})


def get_bot_profile(nsip, token, profile_name):
    result = nitro_request(nsip, token, f"/nitro/v1/config/botprofile/{quote(profile_name, safe='')}")
    items = _as_list(result.get("botprofile")) if result else []
    return items[0] if items and isinstance(items[0], dict) else None


def update_bot_profile(nsip, token, profile_name, updates):
    """PUT botprofile - Gibt (True, None) oder (False, Fehlertext) zurueck."""
    return _put_object(nsip, token, "botprofile", profile_name, updates)


def get_bot_policy_vserver_bindings(nsip, token, policy_name):
    """
    An welche vServer (LB/CS) eine Bot-Policy gebunden ist - analog zu
    get_policy_vserver_bindings() fuer AppFW (botpolicy_binding).
    """
    result = nitro_request(nsip, token, f"/nitro/v1/config/botpolicy_binding/{quote(policy_name, safe='')}")
    entries = _as_list(result.get("botpolicy_binding")) if result else []
    if not entries or not isinstance(entries[0], dict):
        return []
    entry = entries[0]
    keywords = {"REQ", "RESP", "VSERVER", "POLICYLABEL", "GLOBAL", "OVERRIDE", "DEFAULT",
                "OTHERTCP", "REQUEST", "RESPONSE"}
    vservers = []
    for key in ("botpolicy_lbvserver_binding", "botpolicy_csvserver_binding"):
        for b in _as_list(entry.get(key)):
            if not isinstance(b, dict):
                continue
            boundto = b.get("boundto") or b.get("name") or ""
            tokens = [t for t in boundto.split() if t.upper() not in keywords]
            name = tokens[-1] if tokens else None
            if name and name not in vservers:
                vservers.append(name)
    if entry.get("botpolicy_botglobal_binding"):
        vservers.append("Global gebunden")
    return vservers


def get_vserver_botpolicy_bindings(nsip, token, vserver_type, vserver_name):
    """Bot-Policies, die an einen LB-/CS-VServer gebunden sind (mit Prioritaet)."""
    binding = "lbvserver_botpolicy_binding" if vserver_type == "lb" else "csvserver_botpolicy_binding"
    result = nitro_request(nsip, token, f"/nitro/v1/config/{binding}/{quote(vserver_name, safe='')}")
    return [b for b in _as_list(result.get(binding)) if isinstance(b, dict)] if result else []


def add_bot_profile(nsip, token, profile_name, comment=None):
    """POST botprofile. CLI: add bot profile <name> [-comment ...]."""
    body = {"name": profile_name}
    if comment:
        body["comment"] = comment
    return add_appfw_binding(nsip, token, "botprofile", body)


def add_bot_policy(nsip, token, policy_name, rule, profile_name, comment=None):
    """POST botpolicy. CLI: add bot policy <name> -rule <expr> -profileName <profile>."""
    body = {"name": policy_name, "rule": rule, "profilename": profile_name}
    if comment:
        body["comment"] = comment
    return add_appfw_binding(nsip, token, "botpolicy", body)


def add_vserver_botpolicy_binding(nsip, token, vserver_type, vserver_name, policy_name, priority):
    """
    Bindet eine Bot-Policy an einen LB-/CS-VServer. ANNAHME (nicht gegen eine
    Appliance verifiziert): wie bei Responder-Policies wird zusaetzlich
    "bindpoint": "REQUEST" gesendet; lehnt NetScaler das Feld ab (Invalid
    argument), wird einmal ohne dieses Feld wiederholt.
    """
    binding_type = "lbvserver_botpolicy_binding" if vserver_type == "lb" else "csvserver_botpolicy_binding"
    body = {"name": vserver_name, "policyname": policy_name, "priority": priority}
    ok, error = add_appfw_binding(nsip, token, binding_type, {**body, "bindpoint": "REQUEST"})
    if not ok and error and "invalid argument" in error.lower():
        ok, error = add_appfw_binding(nsip, token, binding_type, body)
    return ok, error


def get_bot_profile_bindings(nsip, token, binding_type, profile_name):
    """Eintraege eines Bindungstyps (z.B. botprofile_blacklist_binding) eines Bot-Profils."""
    result = nitro_request(nsip, token, f"/nitro/v1/config/{binding_type}/{quote(profile_name, safe='')}")
    return [b for b in _as_list(result.get(binding_type)) if isinstance(b, dict)] if result else []


def delete_bot_profile_binding(nsip, token, binding_type, profile_name, args):
    """
    DELETE <binding_type>/<profil>?args=k:v,k:v - die args identifizieren den
    Eintrag (laut NITRO-Doku z.B. bot_blacklist + bot_blacklist_value).
    Gibt (True, None) oder (False, Fehlertext) zurueck.
    """
    arg_string = ",".join(f"{k}:{quote(str(v), safe='')}" for k, v in args.items())
    url = (f"{_base_url(nsip)}/nitro/v1/config/{binding_type}/"
           f"{quote(profile_name, safe='')}?args={arg_string}")
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=10)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (DELETE {binding_type} {profile_name}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (DELETE {binding_type} {profile_name}): {error}")
    return False, error


def unbind_vserver_policy(nsip, token, kind, vserver_type, vserver_name, policy_name, priority=None):
    """
    Loest eine Policy von einem LB-/CS-VServer (CLI: unbind lb|cs vserver <name> -policyName <p> [-type REQUEST]).
    kind: "appfw" (WAF) oder "bot". NITRO: DELETE <lb|cs>vserver_<kind>policy_binding/<vserver>?args=policyname:<p>.
    Welche Argumente der NetScaler zum Identifizieren der Bindung verlangt, ist je Version/Bindungstyp
    unterschiedlich dokumentiert - deshalb mehrere Varianten der Reihe nach (nur policyname; dann mit
    bindpoint REQUEST bzw. priority). Erste erfolgreiche Variante gewinnt; bei Misserfolg wird der Fehler
    des ERSTEN Versuchs gemeldet (die Folgeversuche scheitern meist aus demselben Grund).
    Gibt (True, None) oder (False, Fehlertext) zurueck.
    """
    binding_type = f"{'lb' if vserver_type == 'lb' else 'cs'}vserver_{kind}policy_binding"
    attempts = [{"policyname": policy_name}]
    if kind == "bot":
        attempts.append({"policyname": policy_name, "bindpoint": "REQUEST"})
    if priority is not None:
        attempts.append({"policyname": policy_name, "priority": priority})
        if kind == "bot":
            attempts.append({"policyname": policy_name, "priority": priority, "bindpoint": "REQUEST"})
    first_error = None
    for args in attempts:
        ok, error = delete_bot_profile_binding(nsip, token, binding_type, vserver_name, args)
        if ok:
            return True, None
        first_error = first_error or error
    return False, first_error


def unset_bot_profile_fields(nsip, token, profile_name, fields):
    """
    Setzt Felder eines Bot-Profils zurueck (POST botprofile?action=unset), z.B. wenn
    ein Textfeld geleert wurde - NetScaler lehnt leere Werte im PUT ab.
    """
    url = f"{_base_url(nsip)}/nitro/v1/config/botprofile?action=unset"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    body = {"botprofile": {"name": profile_name, **{f: True for f in fields}}}
    try:
        response = _send('post', url, headers=headers, cookies=cookies, json=body, verify=_verify(), timeout=10)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (unset botprofile {profile_name}): {e}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (unset botprofile {profile_name}): {error}")
    return False, error


# ---------------------------------------------------------------------------
# SSL (Enhanced Profile, Front End)
# ANNAHME (nicht an einer echten Appliance verifiziert): Objekt- und Feldnamen laut NITRO-Referenz
# (sslparameter.defaultprofile, sslprofile, sslprofile_sslcipher_binding, sslprofile_ecccurve_binding,
# sslvserver.sslprofile). Lehnt der NetScaler etwas ab, wird sein Fehlertext angezeigt.
# ---------------------------------------------------------------------------

def get_ssl_default_profile_state(nsip, token):
    """True/False, ob das Default-Profil aktiv ist; None = nicht lesbar."""
    result = nitro_request(nsip, token, "/nitro/v1/config/sslparameter")
    if not result:
        return None
    objs = _as_list(result.get("sslparameter"))
    if not objs or not isinstance(objs[0], dict):
        return None
    value = str(objs[0].get("defaultprofile", "")).strip().upper()
    return {"ENABLED": True, "DISABLED": False}.get(value)


def enable_ssl_default_profile(nsip, token):
    """set ssl parameter -defaultProfile ENABLED (NICHT rueckgaengig machbar). (True, None) / (False, Fehler)."""
    return _put_object_no_name(nsip, token, "sslparameter", {"defaultprofile": "ENABLED"})


def _put_object_no_name(nsip, token, object_type, body):
    url = f"{_base_url(nsip)}/nitro/v1/config/{object_type}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('put', url, headers=headers, cookies=cookies, json={object_type: body},
                         verify=_verify(), timeout=30)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (PUT {object_type}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (PUT {object_type}): {error}")
    return False, error


def get_ssl_profiles(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/sslprofile")
    return [p for p in _as_list(result.get("sslprofile")) if isinstance(p, dict)] if result else []


def get_ssl_profile_ciphers(nsip, token, profile_name):
    result = nitro_request(nsip, token, f"/nitro/v1/config/sslprofile_sslcipher_binding/{quote(profile_name, safe='')}")
    items = [b for b in _as_list(result.get("sslprofile_sslcipher_binding")) if isinstance(b, dict)] if result else []
    def prio(b):
        try:
            return int(b.get("cipherpriority"))
        except (TypeError, ValueError):
            return 10**6
    return sorted(items, key=prio)


def get_ssl_profile_curves(nsip, token, profile_name):
    result = nitro_request(nsip, token, f"/nitro/v1/config/sslprofile_ecccurve_binding/{quote(profile_name, safe='')}")
    return [b for b in _as_list(result.get("sslprofile_ecccurve_binding")) if isinstance(b, dict)] if result else []


def add_ssl_profile(nsip, token, profile_name, protocols, comment=None, profile_type="FrontEnd", extra=None):
    """POST sslprofile (FrontEnd oder BackEnd). protocols: {'ssl3': bool, 'tls1': ..., 'tls13': bool};
    extra: weitere (bereits validierte) NITRO-Felder wie denysslreneg, sessreuse, sesstimeout, snienable, hsts, maxage."""
    body = {"name": profile_name, "sslprofiletype": profile_type}
    body.update(extra or {})
    for key, enabled in protocols.items():
        body[key] = "ENABLED" if enabled else "DISABLED"
    return add_appfw_binding(nsip, token, "sslprofile", body)


def set_ssl_profile_fields(nsip, token, profile_name, fields):
    """PUT sslprofile (set ssl profile): einzelne Felder eines vorhandenen Profils aendern. -> (ok, Fehlertext)"""
    return _put_binding(nsip, token, "sslprofile", dict(fields, name=profile_name))


def bind_ssl_profile_cipher(nsip, token, profile_name, cipher_name, priority, group=False):
    """Einzelner Cipher oder Cipher-Gruppe: beides ueber das Feld "ciphername" (wie CLI -cipherName).
    "cipheraliasname" ist laut NITRO nur ein Ausgabefeld (NITRO 278 beim Schreiben); "group" bleibt der Aufrufer-Kompatibilitaet wegen."""
    return _put_binding(nsip, token, "sslprofile_sslcipher_binding",
                        {"name": profile_name, "ciphername": cipher_name, "cipherpriority": priority})


def bind_ssl_profile_curve(nsip, token, profile_name, curve_name):
    return _put_binding(nsip, token, "sslprofile_ecccurve_binding", {"name": profile_name, "ecccurvename": curve_name})


def _put_binding(nsip, token, binding_type, body):
    url = f"{_base_url(nsip)}/nitro/v1/config/{binding_type}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('put', url, headers=headers, cookies=cookies, json={binding_type: body},
                         verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (PUT {binding_type}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (PUT {binding_type}): {error}")
    return False, error


def nitro_post(nsip, token, resource, body, action=None):
    """Generisches NITRO-POST (add / ?action=enable|disable|...). -> (ok, Fehlertext)"""
    url = f"{_base_url(nsip)}/nitro/v1/config/{resource}" + (f"?action={action}" if action else "")
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post', url, headers=headers, cookies=cookies, json={resource: body},
                         verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (POST {resource}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (POST {resource}): {error}")
    return False, error


def nitro_put(nsip, token, resource, body):
    """Generisches NITRO-PUT (set ...). -> (ok, Fehlertext)"""
    return _put_binding(nsip, token, resource, body)


def unbind_ssl_profile_cipher(nsip, token, profile_name, cipher_name, group=False):
    return delete_bot_profile_binding(nsip, token, "sslprofile_sslcipher_binding", profile_name,
                                      {"ciphername": cipher_name})


def unbind_ssl_profile_curve(nsip, token, profile_name, curve_name):
    return delete_bot_profile_binding(nsip, token, "sslprofile_ecccurve_binding", profile_name, {"ecccurvename": curve_name})


def get_ssl_vserver_profiles(nsip, token):
    """{vservername: sslprofile} aus sslvserver; leer, wenn nicht lesbar."""
    result = nitro_request(nsip, token, "/nitro/v1/config/sslvserver")
    out = {}
    for item in (_as_list(result.get("sslvserver")) if result else []):
        if isinstance(item, dict) and item.get("vservername"):
            out[item["vservername"]] = item.get("sslprofile")
    return out


def set_ssl_vserver_profile(nsip, token, vserver_name, profile_name):
    """set ssl vserver <name> -sslProfile <profil>."""
    return _put_binding(nsip, token, "sslvserver", {"vservername": vserver_name, "sslprofile": profile_name})


def unset_ssl_vserver_profile(nsip, token, vserver_name):
    """unset ssl vserver <name> -sslProfile (POST sslvserver?action=unset). (True, None) / (False, Fehler)."""
    url = f"{_base_url(nsip)}/nitro/v1/config/sslvserver?action=unset"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post', url, headers=headers, cookies=cookies,
                         json={"sslvserver": {"vservername": vserver_name, "sslprofile": True}}, verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (unset sslvserver {vserver_name}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (unset sslvserver {vserver_name}): {error}")
    return False, error


# --- Back End: SSL-Services und -ServiceGroups (ANNAHME: Objekt-/Feldnamen laut NITRO-Referenz, nicht verifiziert)
_SSL_BACKEND_OBJECTS = {"service": ("sslservice", "servicename"), "servicegroup": ("sslservicegroup", "servicegroupname")}


def get_services(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/service")
    return [x for x in _as_list(result.get("service")) if isinstance(x, dict)] if result else []


def get_servicegroups(nsip, token):
    result = nitro_request(nsip, token, "/nitro/v1/config/servicegroup")
    return [x for x in _as_list(result.get("servicegroup")) if isinstance(x, dict)] if result else []


def get_ssl_backend_profiles(nsip, token, kind):
    """{name: sslprofile} aus sslservice bzw. sslservicegroup; leer, wenn nicht lesbar."""
    obj, key = _SSL_BACKEND_OBJECTS[kind]
    result = nitro_request(nsip, token, f"/nitro/v1/config/{obj}")
    out = {}
    for item in (_as_list(result.get(obj)) if result else []):
        if isinstance(item, dict) and item.get(key):
            out[item[key]] = item.get("sslprofile")
    return out


def set_ssl_backend_profile(nsip, token, kind, name, profile_name):
    """set ssl service|servicegroup <name> -sslProfile <profil>."""
    obj, key = _SSL_BACKEND_OBJECTS[kind]
    return _put_binding(nsip, token, obj, {key: name, "sslprofile": profile_name})


def unset_ssl_backend_profile(nsip, token, kind, name):
    """unset ssl service|servicegroup <name> -sslProfile (POST <obj>?action=unset)."""
    obj, key = _SSL_BACKEND_OBJECTS[kind]
    url = f"{_base_url(nsip)}/nitro/v1/config/{obj}?action=unset"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('post', url, headers=headers, cookies=cookies, json={obj: {key: name, "sslprofile": True}},
                         verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (unset {obj} {name}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (unset {obj} {name}): {error}")
    return False, error


def get_ssl_cipher_groups(nsip, token):
    """Namen der Cipher-Gruppen (eingebaut + benutzerdefiniert); leer, wenn nicht lesbar."""
    result = nitro_request(nsip, token, "/nitro/v1/config/sslcipher")
    return sorted({g.get("ciphergroupname") for g in _as_list(result.get("sslcipher")) if isinstance(g, dict) and g.get("ciphergroupname")}) if result else []


def get_ssl_all_ciphers(nsip, token):
    """Einzel-Cipher der Appliance ([{'name', 'description'}]) ueber die Gruppe ALL; leer, wenn nicht lesbar.
    ANNAHME (nicht verifiziert): sslcipher_individualcipher_binding/ALL."""
    result = nitro_request(nsip, token, "/nitro/v1/config/sslcipher_individualcipher_binding/ALL")
    out = []
    for b in (_as_list(result.get("sslcipher_individualcipher_binding")) if result else []):
        if isinstance(b, dict) and b.get("ciphername"):
            out.append({"name": b["ciphername"], "description": b.get("description") or ""})
    return out


def delete_ssl_profile(nsip, token, profile_name):
    """DELETE sslprofile/<name>; schlaegt fehl, solange das Profil noch gebunden ist."""
    url = f"{_base_url(nsip)}/nitro/v1/config/sslprofile/{quote(profile_name, safe='')}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (DELETE sslprofile {profile_name}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (DELETE sslprofile {profile_name}): {error}")
    return False, error


# --- Cipher-Gruppen (sslcipher) - ANNAHME: Objekt-/Feldnamen laut NITRO-Referenz, nicht an einer Appliance verifiziert
def add_ssl_cipher_group(nsip, token, group_name):
    """add ssl cipher <name> (POST sslcipher). (True, None) / (False, Fehlertext)."""
    return add_appfw_binding(nsip, token, "sslcipher", {"ciphergroupname": group_name})


def bind_cipher_to_group(nsip, token, group_name, cipher_name, priority):
    """bind ssl cipher <group> -cipherName <cipher> (PUT sslcipher_individualcipher_binding)."""
    ok, error = _put_binding(nsip, token, "sslcipher_individualcipher_binding",
                             {"ciphergroupname": group_name, "ciphername": cipher_name, "cipherpriority": priority})
    if ok:
        return True, None
    # Rueckfall (ANNAHME, nicht verifiziert): manche Versionen binden einzelne Suiten ueber sslcipher_sslciphersuite_binding.
    ok2, _ = _put_binding(nsip, token, "sslcipher_sslciphersuite_binding",
                          {"ciphergroupname": group_name, "ciphername": cipher_name, "cipherpriority": priority})
    return (True, None) if ok2 else (False, error)


def delete_ssl_cipher_group(nsip, token, group_name):
    """rm ssl cipher <name>; schlaegt fehl, solange die Gruppe noch an einem Profil haengt."""
    url = f"{_base_url(nsip)}/nitro/v1/config/sslcipher/{quote(group_name, safe='')}"
    headers = {"Content-Type": "application/json", "NITRO_AUTH_TOKEN": token}
    cookies = {"NITRO_AUTH_TOKEN": token}
    try:
        response = _send('delete', url, headers=headers, cookies=cookies, verify=_verify(), timeout=15)
    except Exception as e:
        print(f"FEHLER bei NITRO-Request (DELETE sslcipher {group_name}): {type(e).__name__}")
        return False, f"Verbindungsfehler zum NetScaler: {e}"
    if response.ok:
        return True, None
    error = _extract_nitro_error(response)
    print(f"FEHLER bei NITRO-Request (DELETE sslcipher {group_name}): {error}")
    return False, error


def get_ssl_cipher_group_members(nsip, token, group_name):
    """Cipher einer Cipher-Gruppe in Prioritaetsreihenfolge.
    ANNAHME (nicht verifiziert): NetScaler liefert die Bindungen je nach Version/Objekt unter
    sslcipher_individualcipher_binding, sslcipher_sslciphersuite_binding oder sslcipher_binding. Alle drei werden
    gelesen; Namen kommen aus ciphername / cipheraliasname / ciphersuite. Rueckgabe: (namen, abgefragte_endpunkte)."""
    found, tried = {}, []
    for endpoint in ("sslcipher_individualcipher_binding", "sslcipher_sslciphersuite_binding", "sslcipher_binding"):
        result = nitro_request(nsip, token, f"/nitro/v1/config/{endpoint}/{quote(group_name, safe='')}")
        tried.append(endpoint + (": Fehler" if result is None else ""))
        if not isinstance(result, dict):
            continue
        for key, value in result.items():
            if key in ("errorcode", "message", "severity"):
                continue
            for b in _as_list(value):
                if not isinstance(b, dict):
                    continue
                name = b.get("ciphername") or b.get("cipheraliasname") or b.get("ciphersuite")
                if not name or name == group_name:
                    continue
                try:
                    prio = int(b.get("cipherpriority"))
                except (TypeError, ValueError):
                    prio = 10**6
                found.setdefault(name, prio)
        if found:
            break
    return [n for n, _ in sorted(found.items(), key=lambda kv: kv[1])], tried
