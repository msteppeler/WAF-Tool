"""
Hardening-Katalog: Prüfungen gegen die laufende NetScaler-Konfiguration (NITRO) und deren Umsetzung.

Quellen der Prüfpunkte:
  - NSHC  : NetScaler-Health-Check-Liste (Excel "NSHC Risks and Recommendations", Blatt "Definitions")
  - SDG   : NetScaler Secure Deployment Guide (docs.netscaler.com)
  - CS    : Carl Stalhood, "System Configuration" (carlstalhood.com)
  - CTX   : Citrix Knowledge-Center-Artikel

WICHTIG: Gelesen wird die LIVE-Konfiguration über NITRO, nicht der Text der ns.conf. Das ist genauer, weil
die ns.conf Standardwerte nicht enthält (z. B. "L3-Modus an" steht dort nicht). NITRO-Objekt- und Feldnamen sind aus
der NITRO-Dokumentation übernommen und NICHT an einer Appliance verifiziert. Was sich nicht lesen lässt, wird als
"nicht prüfbar" gemeldet und nie als "in Ordnung" gewertet.
"""
import ipaddress
import re

from nitro import (nitro_request, _as_list, nitro_post, nitro_put, save_ns_config, get_ssl_profiles,
                   get_ssl_profile_curves, unbind_ssl_profile_curve, bind_ssl_profile_curve)


def T(de, en):
    return {'de': de, 'en': en}


AREAS = {
    'system': T('System & Hochverfügbarkeit', 'System & high availability'),
    'monitoring': T('Monitoring & Logging', 'Monitoring & logging'),
    'management': T('Management-Zugriff', 'Management access'),
    'network': T('Netzwerk', 'Networking'),
    'tls': T('TLS / SSL', 'TLS / SSL'),
    'http': T('HTTP / TCP', 'HTTP / TCP'),
    'auth': T('Authentifizierung & Gateway', 'Authentication & gateway'),
}
AREA_ORDER = ['management', 'tls', 'auth', 'http', 'system', 'network', 'monitoring']

SOURCES = {
    'NSHC': 'NSHC-Liste',
    'SDG': 'Citrix Secure Deployment Guide',
    'CS': 'Carl Stalhood',
    'CTX': 'Citrix KB',
}

SEVERITIES = ['Critical', 'Major', 'Minor', 'Warning', 'Informational']


class P:
    """Eingabeparameter einer Prüfung (z. B. Syslog-Server-IP)."""

    def __init__(self, key, de, en, kind='text', default='', required=True, minimum=None, maximum=None, choices=None):
        self.key, self.label, self.kind, self.default = key, T(de, en), kind, default
        self.required, self.minimum, self.maximum, self.choices = required, minimum, maximum, choices

    def validate(self, raw, lang='de'):
        value = '' if raw is None else str(raw).strip()
        if not value:
            if self.required:
                return None, ('"%s" fehlt.' if lang == 'de' else '"%s" is missing.') % self.label.get(lang, self.label['en'])
            return '', None
        try:
            if self.kind == 'ip':
                return str(ipaddress.ip_address(value)), None
            if self.kind == 'host':
                try:
                    return str(ipaddress.ip_address(value)), None
                except ValueError:
                    if re.fullmatch(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', value):
                        return value, None
                    raise
            if self.kind == 'int':
                number = int(value)
                if (self.minimum is not None and number < self.minimum) or (self.maximum is not None and number > self.maximum):
                    raise ValueError
                return number, None
            if self.kind == 'name':
                if re.fullmatch(r'[A-Za-z0-9_.-]{1,63}', value):
                    return value, None
                raise ValueError
            if self.kind == 'choice':
                if value in (self.choices or []):
                    return value, None
                raise ValueError
            if re.fullmatch(r'[A-Za-z0-9_.@% \-]{1,64}', value):   # 'text': bewusst streng (Community, Prompt usw.)
                return value, None
            raise ValueError
        except ValueError:
            return None, ('"%s": ungültiger Wert.' if lang == 'de' else '"%s": invalid value.') % self.label.get(lang, self.label['en'])

    def describe(self):
        d = {'key': self.key, 'label': self.label, 'kind': self.kind, 'default': self.default, 'required': self.required}
        if self.kind == 'int':
            d.update(min=self.minimum, max=self.maximum)
        if self.kind == 'choice':
            d['choices'] = self.choices
        return d


class Ctx:
    """Liest NITRO-Objekte einmalig und merkt sie sich für den Scan."""

    def __init__(self, nsip, token):
        self.nsip, self.token, self._cache = nsip, token, {}

    def get(self, resource, args=None):
        """Liste von Objekten; None = nicht lesbar, [] = leer."""
        key = (resource, args)
        if key not in self._cache:
            endpoint = f'/nitro/v1/config/{resource}' + (f'?args={args}' if args else '')
            result = nitro_request(self.nsip, self.token, endpoint)
            if result is None:
                self._cache[key] = None
            else:
                self._cache[key] = [x for x in _as_list(result.get(resource.split('/')[0])) if isinstance(x, dict)]
        return self._cache[key]

    def one(self, resource):
        items = self.get(resource)
        return items[0] if items else None

    def ha(self):
        """'standalone' | 'ha' | None (nicht lesbar)"""
        nodes = self.get('hanode')
        if not nodes:
            return None
        local = next((x for x in nodes if str(x.get('id')) == '0'), nodes[0])
        if len(nodes) <= 1 or 'NOT CONFIGURED' in str(local.get('hastatus', '')).upper():
            return 'standalone'
        return 'ha'


class Unreadable(Exception):
    """Die nötigen Daten ließen sich nicht lesen -> Prüfung nicht beurteilbar."""


class NotApplicable(Exception):
    """Prüfung gilt für diese Konfiguration nicht (z. B. HA-Einstellung bei Standalone)."""


CHECKS = []


def _q(value):
    """Wert für die CLI; mit Leerzeichen oder Sonderzeichen in Anführungszeichen."""
    text = str(value)
    return f'"{text}"' if re.search(r'[\s%"]', text) else text


def _set_undo(prefix, name, before):
    """set-Befehl, der die vor der Änderung gelesenen Werte wiederherstellt (CLI-Parameter sind nicht Groß-/Kleinschreibungs-empfindlich)."""
    flags = ' '.join(f'-{f} {_q(v)}' for f, v in (before or {}).items() if v not in (None, ''))
    return f'{prefix.replace("@obj@", str(name))} {flags}' if flags else None


def register(**kw):
    kw.setdefault('params', [])
    kw.setdefault('danger', None)          # None | 'lockout' | 'traffic'
    kw.setdefault('apply', None)           # None = nur Hinweis, keine automatische Umsetzung
    kw.setdefault('undo', None)            # undo(objs, params) -> CLI-Zeilen zur Rücknahme; None = keine Rücknahme möglich
    kw.setdefault('commands', lambda objs: [])
    kw.setdefault('url', '')
    kw.setdefault('note', None)
    CHECKS.append(kw)
    return kw


def defaults(check):
    return {p.key: p.default for p in check['params']}


def _norm(v):
    return str(v).strip().upper()


def _matches(current, spec):
    if isinstance(spec, tuple):
        op, bound = spec
        try:
            cur = int(current)
        except (TypeError, ValueError):
            return False
        # bei '<=' bedeutet 0 meist "unbegrenzt" und gilt deshalb nicht als eingehalten
        return cur >= bound if op == '>=' else 0 < cur <= bound
    return _norm(current) == _norm(spec)


def _spec_value(spec):
    return spec[1] if isinstance(spec, tuple) else spec


def _fmt(v):
    return '–' if v in (None, '') else str(v)


# ---------------------------------------------------------------------------
# Baukasten: Einstellungs-Prüfung (ein oder mehrere Felder eines NITRO-Objekts)
# ---------------------------------------------------------------------------
def setting(cid, area, title, desc, risk, resource, expected, cli, source='NSHC', ids='', url='', key=None,
            select=None, params=(), danger=None, label=None, note=None, only_if=None):
    """
    expected: dict Feld -> Sollwert | (op, grenze) oder Funktion(params) -> dict.
    key: Feldname, der das Objekt in einer Liste identifiziert (nsip: 'ipaddress', tcpprofile: 'name' ...).
    cli: Befehlsvorlage; @obj@ = Objektname, {param} = Parameter (wird im Browser live ersetzt).
    """
    params = list(params)
    holder = {}

    def resolved(p):
        return expected(p) if callable(expected) else expected

    def evaluate(ctx):
        if only_if and not only_if(ctx):
            raise NotApplicable
        objs = ctx.get(resource)
        if objs is None:
            raise Unreadable
        want = resolved(defaults(holder['c']))
        found = []
        for obj in objs:
            if select and not select(obj):
                continue
            diffs = [(f, obj.get(f), s) for f, s in want.items() if not _matches(obj.get(f), s)]
            if diffs:
                name = (label(obj) if label else (obj.get(key) if key else resource))
                found.append({'name': str(name), 'ref': obj.get(key) if key else None, 'before': {f: obj.get(f) for f in want},
                              'detail': ', '.join(f'{f}: {_fmt(c)} → {_fmt(_spec_value(s))}' for f, c, s in diffs)})
        return {'objects': found} if found else None

    def commands(objs):
        out = []
        for o in (objs or [{'name': ''}]):
            out.append(cli.replace('@obj@', str(o['name'])))
        return out

    def apply(ctx, p, objs):
        results = []
        want = resolved(p)
        body_base = {f: _spec_value(s) for f, s in want.items()}
        for o in (objs or [{'ref': None, 'name': resource}]):
            body = dict(body_base)
            if key:
                body[key] = o['ref']
            ok, err = nitro_put(ctx.nsip, ctx.token, resource, body)
            results.append((o['name'], ok, err))
        return results

    prefix = re.split(r'\s-|\s\{', cli, 1)[0].strip()

    def undo(objs, p):
        return [x for x in (_set_undo(prefix, o['name'], o.get('before')) for o in objs) if x]

    holder['c'] = register(id=cid, ids=ids or cid, area=area, title=title, desc=desc, risk=risk, source=source, url=url,
                           params=params, danger=danger, evaluate=evaluate, commands=commands, apply=apply, note=note, undo=undo)
    return holder['c']


def flag(cid, area, kind, name, title, desc, risk, source='NSHC', ids='', url='', danger=None, note=None):
    """ns mode / ns feature, das ausgeschaltet sein soll."""
    resource = 'nsmode' if kind == 'mode' else 'nsfeature'

    def evaluate(ctx):
        obj = ctx.one(resource)
        if obj is None:
            raise Unreadable
        enabled = {str(x).upper() for x in (obj.get(kind if kind == 'mode' else 'feature') or [])}
        if name in enabled or obj.get(name.lower()) in (True, 'true', 'True', 'ENABLED'):
            return {'objects': [{'name': f'{kind} {name}', 'ref': name, 'detail': 'ENABLED → DISABLED'}]}
        return None

    def apply(ctx, p, objs):
        ok, err = nitro_post(ctx.nsip, ctx.token, resource, {kind if kind == 'mode' else 'feature': [name]}, action='disable')
        return [(f'{kind} {name}', ok, err)]

    return register(id=cid, ids=ids or cid, area=area, title=title, desc=desc, risk=risk, source=source, url=url,
                    danger=danger, evaluate=evaluate, apply=apply, note=note,
                    commands=lambda objs: [f'disable ns {kind} {name}'],
                    undo=lambda objs, p: [f'enable ns {kind} {name}'])


# ===========================================================================
# 1) Management-Zugriff
# ===========================================================================
def _nsip_only(o):
    return str(o.get('type', '')).upper() in ('NSIP', 'NETSCALER IP')


def _snip_mgmt(o):
    return str(o.get('type', '')).upper() == 'SNIP' and _norm(o.get('mgmtaccess')) == 'ENABLED'


def _nsip_label(o):
    return o.get('ipaddress')


setting('mgmt.nsip.gui', 'management', T('Management-GUI nur per HTTPS (NSIP)', 'Management GUI over HTTPS only (NSIP)'),
        T('HTTP-Zugriff auf die Verwaltungsoberfläche abschalten (SECUREONLY). Läuft dieses Tool selbst über HTTP, bricht die Verbindung danach ab.',
          'Disable HTTP access to the admin GUI (SECUREONLY). If this tool itself connects over HTTP, the connection breaks afterwards.'),
        6, 'nsip', {'gui': 'SECUREONLY'}, 'set ns ip @obj@ -gui SECUREONLY', source='NSHC', ids='nshc000030, nshc000031',
        url='https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/configuration-guidelines/network-security',
        key='ipaddress', select=_nsip_only, label=_nsip_label, danger='lockout')
setting('mgmt.nsip.restrict', 'management', T('Nicht-Management-Anwendungen auf der NSIP sperren', 'Block non-management applications on NSIP'),
        T('Mit restrictAccess ist die NSIP nur für Verwaltungsdienste erreichbar.', 'restrictAccess limits the NSIP to management services.'),
        6, 'nsip', {'restrictaccess': 'ENABLED'}, 'set ns ip @obj@ -restrictAccess ENABLED', ids='nshc000030, nshc000032',
        url='https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/configuration-guidelines/network-security',
        key='ipaddress', select=_nsip_only, label=_nsip_label, danger='lockout')
setting('mgmt.nsip.telnet', 'management', T('Telnet auf der NSIP deaktivieren', 'Disable Telnet on the NSIP'),
        T('Telnet überträgt Zugangsdaten unverschlüsselt.', 'Telnet sends credentials in clear text.'),
        6, 'nsip', {'telnet': 'DISABLED'}, 'set ns ip @obj@ -telnet DISABLED', ids='nshc000033',
        key='ipaddress', select=_nsip_only, label=_nsip_label)
setting('mgmt.nsip.ftp', 'management', T('FTP auf der NSIP deaktivieren', 'Disable FTP on the NSIP'),
        T('FTP überträgt Zugangsdaten unverschlüsselt (stattdessen SFTP/SCP).', 'FTP sends credentials in clear text (use SFTP/SCP instead).'),
        6, 'nsip', {'ftp': 'DISABLED'}, 'set ns ip @obj@ -ftp DISABLED', ids='nshc000034',
        key='ipaddress', select=_nsip_only, label=_nsip_label)
setting('mgmt.nsip.snmp', 'management', T('SNMP auf der NSIP aktivieren', 'Enable SNMP on the NSIP'),
        T('Ohne SNMP auf der Management-IP ist die Überwachung nicht möglich.', 'Without SNMP on the management IP, monitoring is not possible.'),
        4, 'nsip', {'snmp': 'ENABLED'}, 'set ns ip @obj@ -snmp ENABLED', ids='nshc000035',
        key='ipaddress', select=_nsip_only, label=_nsip_label)
setting('mgmt.snip.mgmt', 'management', T('Management-Zugriff auf SNIPs abschalten', 'Disable management access on SNIPs'),
        T('SNIPs, die nicht für Management gedacht sind, sollten keinen Verwaltungszugriff erlauben (Telnet/FTP/SSH/GUI/SNMP).',
          'SNIPs not meant for management should not allow management access (Telnet/FTP/SSH/GUI/SNMP).'),
        6, 'nsip', {'mgmtaccess': 'DISABLED'}, 'set ns ip @obj@ -mgmtAccess DISABLED', ids='nshc000064', key='ipaddress',
        select=_snip_mgmt, label=_nsip_label, danger='lockout',
        note=T('Falls dieses Tool oder ein Jump-Host über eine SNIP verwaltet, bricht die Verbindung ab.',
               'If this tool or a jump host manages the appliance over a SNIP, the connection breaks.'))
setting('mgmt.timeout', 'management', T('Session-Timeout für Management-Sitzungen', 'Session timeout for management sessions'),
        T('Inaktive CLI-/GUI-Sitzungen nach höchstens 10 Minuten beenden.', 'End idle CLI/GUI sessions after at most 10 minutes.'),
        3, 'systemparameter', lambda p: {'timeout': ('<=', p['timeout'])}, 'set system parameter -timeout {timeout}', ids='nshc000036',
        params=[P('timeout', 'Timeout in Sekunden', 'Timeout in seconds', 'int', 600, minimum=5, maximum=86400)])
setting('mgmt.pw.minlen', 'management', T('Mindestlänge lokaler Passwörter', 'Minimum length of local passwords'),
        T('Empfohlen sind mindestens 16 Zeichen.', 'At least 16 characters are recommended.'),
        1, 'systemparameter', lambda p: {'minpasswordlen': ('>=', p['minlen'])}, 'set system parameter -minpasswordlen {minlen}', ids='nshc000027',
        params=[P('minlen', 'Mindestlänge', 'Minimum length', 'int', 16, minimum=1, maximum=127)])
setting('mgmt.pw.strong', 'management', T('Komplexe lokale Passwörter erzwingen', 'Enforce strong local passwords'),
        T('Aktiviert die Komplexitätsregeln für lokale Benutzer.', 'Enables complexity rules for local users.'),
        1, 'systemparameter', {'strongpassword': 'ENABLELOCAL'}, 'set system parameter -strongpassword enablelocal', ids='nshc000028',
        url='https://support.citrix.com/s/article/CTX233298-how-to-enforce-password-complexity-on-netscaler')
setting('mgmt.pw.force', 'management', T('Passwortänderung für Standardkonten erzwingen', 'Force password change for default accounts'),
        T('Der nsroot-Benutzer muss das Standardpasswort bei der ersten Anmeldung ändern.', 'The nsroot user must change the default password on first login.'),
        1, 'systemparameter', {'forcepasswordchange': 'ENABLED'}, 'set system parameter -forcePasswordChange ENABLED', ids='nshc000029',
        url='https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/administration-and-management/system-and-user-accounts.html')
setting('mgmt.prompt', 'management', T('CLI-Prompt mit Benutzer, Hostname und HA-Status', 'CLI prompt with user, hostname and HA state'),
        T('Verhindert Verwechslungen zwischen den Knoten eines HA-Paars.', 'Prevents mix-ups between the nodes of an HA pair.'),
        4, 'systemparameter', lambda p: {'promptstring': p['prompt']}, 'set system parameter -promptString "{prompt}"', ids='nshc000026', source='NSHC',
        params=[P('prompt', 'Prompt', 'Prompt', 'text', '%u@%h %s', required=True)])


def _nsroot_ext(ctx):
    users = ctx.get('systemuser')
    if users is None:
        raise Unreadable
    for u in users:
        if u.get('username') == 'nsroot' and _norm(u.get('externalauth')) == 'ENABLED':
            return {'objects': [{'name': 'nsroot', 'ref': 'nsroot', 'detail': 'externalauth: ENABLED → DISABLED'}]}
    return None


register(id='mgmt.nsroot.ext', ids='nshc000023', area='management', source='NSHC', risk=3,
         title=T('Externe Authentifizierung für nsroot abschalten', 'Disable external authentication for nsroot'),
         desc=T('Sonst könnte ein Angreifer ein nsroot-Konto auf dem externen Server anlegen und Vollzugriff erhalten.',
                'Otherwise an attacker could create an nsroot account on the external server and gain full access.'),
         url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-account-and-password-management.html',
         undo=lambda objs, p: ['set system user nsroot -externalAuth ENABLED'],
         evaluate=_nsroot_ext, commands=lambda o: ['set system user nsroot -externalAuth DISABLED'],
         apply=lambda ctx, p, o: [('nsroot', *nitro_put(ctx.nsip, ctx.token, 'systemuser', {'username': 'nsroot', 'externalauth': 'DISABLED'}))])

setting('mgmt.hostname', 'management', T('Eindeutigen Hostnamen setzen', 'Set a unique hostname'),
        T('Ein aussagekräftiger Hostname erleichtert Logs, Monitoring und den Betrieb im HA-Paar.', 'A meaningful hostname helps logs, monitoring and HA operation.'),
        4, 'nshostname', lambda p: {'hostname': p['hostname']}, 'set ns hostName {hostname}', ids='nshc000073',
        params=[P('hostname', 'Hostname', 'Hostname', 'host', '')],
        select=lambda o: str(o.get('hostname', '')).strip().lower() in ('', 'ns', 'netscaler'),
        label=lambda o: o.get('hostname') or '(leer)')['undo'] = lambda objs, p: [f'set ns hostName {o["before"]["hostname"]}' for o in objs if (o.get('before') or {}).get('hostname')]


def _ldap_plain(ctx):
    actions = ctx.get('authenticationldapaction')
    if actions is None:
        raise Unreadable
    bad = [a for a in actions if _norm(a.get('sectype')) == 'PLAINTEXT']
    return {'objects': [{'name': a.get('name'), 'detail': 'sectype: PLAINTEXT (LDAP unverschlüsselt)'} for a in bad]} if bad else None


register(id='mgmt.ldap.plain', ids='CS / SDG', area='management', source='CS', risk=6,
         title=T('LDAP-Authentifizierung ohne Verschlüsselung', 'LDAP authentication without encryption'),
         desc=T('LDAP-Aktionen mit PLAINTEXT übertragen Passwörter im Klartext. Empfohlen ist LDAPS (Port 636, secType SSL) oder StartTLS.',
                'LDAP actions using PLAINTEXT send passwords in clear text. LDAPS (port 636, secType SSL) or StartTLS is recommended.'),
         url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/',
         evaluate=_ldap_plain, commands=lambda o: [f'set authentication ldapAction {x["name"]} -serverPort 636 -secType SSL' for x in (o or [])],
         note=T('Nur Hinweis: Port, Zertifikat und Testen sind umgebungsabhängig.', 'Notice only: port, certificate and testing depend on your environment.'))


def _acl_missing(ctx):
    acls = ctx.get('nsacl')
    if acls is None:
        raise Unreadable
    return {'objects': [{'name': 'ns acl', 'detail': 'keine ACLs definiert'}]} if not acls else None


register(id='mgmt.acl', ids='nshc000062', area='management', source='NSHC', risk=6,
         title=T('Zugriff auf die Management-Schnittstelle per ACL einschränken', 'Restrict the management interface with ACLs'),
         desc=T('Erlaube nur Jump-Hosts und den HA-Partner auf die NSIP, danach eine Deny-Regel.', 'Allow only jump hosts and the HA peer to the NSIP, then a deny rule.'),
         url='https://support.citrix.com/external/article/CTX228148/how-to-restrict-netscaler-management-int.html',
         evaluate=_acl_missing, commands=lambda o: ['add ns acl <name> ALLOW -srcIP <jumphost> -destIP <NSIP> -priority <n>', 'add ns acl defaultDeny DENY -priority 100', 'apply ns acls'],
         note=T('Nur Hinweis: ACLs können dich aussperren, daher keine automatische Umsetzung.', 'Notice only: ACLs can lock you out, so no automatic change.'))


def _rpc_insecure(ctx):
    if ctx.ha() != 'ha':
        raise NotApplicable
    nodes = ctx.get('nsrpcnode')
    if nodes is None:
        raise Unreadable
    bad = [n for n in nodes if _norm(n.get('secure')) != 'ON' or _norm(n.get('validatecert')) != 'YES']
    return {'objects': [{'name': n.get('ipaddress'), 'ref': n.get('ipaddress'),
                         'before': {'secure': n.get('secure'), 'validatecert': n.get('validatecert')},
                         'detail': f'secure: {_fmt(n.get("secure"))}, validatecert: {_fmt(n.get("validatecert"))} → ON / YES'} for n in bad]} if bad else None


def _rpc_apply(ctx, p, objs):
    return [(o['name'], *nitro_put(ctx.nsip, ctx.token, 'nsrpcnode', {'ipaddress': o['ref'], 'secure': 'ON', 'validatecert': 'YES'})) for o in objs]


register(id='mgmt.rpcnode', ids='SDG', area='management', source='SDG', risk=6, danger='traffic',
         title=T('RPC-Kommunikation zwischen den Knoten verschlüsseln', 'Encrypt RPC communication between nodes'),
         desc=T('Mit secure ON und validateCert YES wird die Kommunikation zwischen HA-/Cluster-/GSLB-Knoten per TLS gesichert (Port 3008/3009).',
                'With secure ON and validateCert YES, communication between HA/cluster/GSLB nodes is protected by TLS (ports 3008/3009).'),
         url='https://docs.netscaler.com/us/en/citrix-adc/current-release/getting-started-with-citrix-adc/change-rpc-node-password.html',
         undo=lambda objs, p: [x for x in (_set_undo('set ns rpcNode ' + o['name'], '', o.get('before')) for o in objs) if x],
         evaluate=_rpc_insecure, apply=_rpc_apply,
         commands=lambda o: [f'set ns rpcNode {x["name"]} -secure ON -validateCert YES' for x in (o or [])],
         note=T('Die Ports 3008 und 3009 müssen zwischen den Knoten offen sein, sonst schlägt die Konfigurationssynchronisation fehl.',
                'Ports 3008 and 3009 must be open between the nodes, otherwise configuration sync fails.'))

# ===========================================================================
# 2) System & Hochverfügbarkeit
# ===========================================================================
_NSMODE_URL = 'https://docs.netscaler.com/en-us/citrix-adc/current-release/getting-started-with-citrix-adc/configure-system-settings/configure-modes-packet-forwarding.html'
flag('sys.mode.l3', 'system', 'mode', 'L3', T('L3-Modus deaktivieren', 'Disable L3 mode'),
     T('Mit L3 routet der NetScaler Pakete zwischen Netzen und kann Firewall-Regeln umgehen. Nur lassen, wenn ausdrücklich benötigt.',
       'With L3 the NetScaler routes packets between networks and can bypass firewall rules. Keep only if explicitly required.'),
     6, ids='nshc000002', url=_NSMODE_URL, danger='traffic')
flag('sys.mode.l2', 'system', 'mode', 'L2', T('L2-Modus deaktivieren', 'Disable L2 mode'),
     T('Im L2-Modus arbeitet der NetScaler als Bridge. Nur aktiv lassen, wenn ausdrücklich benötigt.', 'In L2 mode the NetScaler acts as a bridge. Keep only if explicitly required.'),
     3, ids='nshc000003', url=_NSMODE_URL, danger='traffic')
flag('sys.mode.edge', 'system', 'mode', 'EDGE', T('EDGE-Modus deaktivieren', 'Disable EDGE mode'),
     T('Edge-Modus wird nur in speziellen Konstellationen (z. B. Link Load Balancing) gebraucht.', 'Edge mode is only needed in special setups (e.g. link load balancing).'),
     2, ids='nshc000004', url=_NSMODE_URL)
flag('sys.mode.mbf', 'system', 'mode', 'MBF', T('MBF-Modus deaktivieren', 'Disable MBF mode'),
     T('MAC-Based Forwarding umgeht die Routing-Tabelle und erschwert die Analyse. In Cloud-VPX ist MBF jedoch erforderlich.',
       'MAC-based forwarding bypasses the routing table and complicates analysis. In cloud VPX, however, MBF is required.'),
     4, ids='nshc000005', url=_NSMODE_URL, danger='traffic',
     note=T('Nicht deaktivieren bei Cloud-VPX (AWS/Azure/GCP).', 'Do not disable on cloud VPX (AWS/Azure/GCP).'))
flag('sys.feature.sp', 'system', 'feature', 'SP', T('Surge Protection (SP) deaktivieren', 'Disable Surge Protection (SP)'),
     T('SP braucht viel Speicher und kann bei Überlast zum Ausfall führen. Nur gezielt für einzelne Services nutzen.',
       'SP consumes a lot of memory and can cause outages under load. Use it selectively per service only.'),
     3, ids='nshc000006', url='https://docs.netscaler.com/en-us/citrix-adc/current-release/security/surge-protection')
flag('sys.feature.wl', 'system', 'feature', 'WL', T('Web Logging (WL) deaktivieren', 'Disable Web Logging (WL)'),
     T('Ohne konfigurierten Web-Log-Server verbraucht das Feature nur Ressourcen.', 'Without a configured web log server the feature only wastes resources.'),
     1, ids='nshc000007', url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/web-server-logging')


def _spof(ctx):
    if ctx.ha() != 'standalone':
        raise NotApplicable
    return {'objects': [{'name': 'hanode', 'detail': 'Standalone-Appliance, kein HA-Partner'}]}


register(id='sys.spof', ids='nshc000008', area='system', source='NSHC', risk=3,
         title=T('Einzelner Ausfallpunkt (Standalone)', 'Single point of failure (standalone)'),
         desc=T('Fällt die Appliance aus, sind alle Dienste weg. Ein zweiter Knoten im HA-Paar erhöht die Verfügbarkeit.',
                'If the appliance fails, all services are unavailable. A second node in an HA pair improves availability.'),
         url='https://docs.citrix.com/en-us/citrix-adc/current-release/system/high-availability-introduction/configuring-high-availability.html',
         evaluate=_spof, note=T('Nur Hinweis (Architekturentscheidung).', 'Notice only (architecture decision).'))


def _ha_local(ctx):
    nodes = ctx.get('hanode')
    if nodes is None:
        raise Unreadable
    return next((x for x in nodes if str(x.get('id')) == '0'), nodes[0] if nodes else None)


def _ha_only(ctx):
    return ctx.ha() == 'ha'


setting('sys.ha.failsafe', 'system', T('HA-Failsafe aktivieren', 'Enable HA fail-safe'),
        T('Stellt sicher, dass immer ein Knoten Primary bleibt (kein Split-Brain, keine zwei Secondaries). Wird nicht synchronisiert und muss auf jedem Knoten gesetzt werden.',
          'Ensures one node is always primary (no split brain, no two secondaries). Not synchronized; must be set on each node.'),
        6, 'hanode', {'failsafe': 'ON'}, 'set ha node -failSafe ON', ids='nshc000009', only_if=_ha_only, key='id',
        select=lambda o: str(o.get('id')) == '0', label=lambda o: f'Knoten {o.get("id")}',
        url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/high-availability-introduction/configuring-fail-safe-high-availability.html',
        note=T('Gilt nur für den Knoten, an dem du angemeldet bist. Den Partner separat anmelden und dort wiederholen.',
               'Applies only to the node you are logged in to. Log in to the peer separately and repeat there.'))


def _routemon(ctx):
    return bool(ctx.get('hanode_routemonitor_binding/0'))


setting('sys.ha.flips', 'system', T('HA: maxFlips / maxFlipTime begrenzen (bei Route-Monitoren)', 'HA: limit maxFlips / maxFlipTime (with route monitors)'),
        T('Begrenzt wiederholte Failover, wenn Route-Monitore auf beiden Knoten ausfallen. Wird nicht synchronisiert.',
          'Limits repeated failovers when route monitors fail on both nodes. Not synchronized.'),
        6, 'hanode', lambda p: {'maxflips': p['maxflips'], 'maxfliptime': p['maxfliptime']},
        'set ha node -maxFlips {maxflips} -maxFlipTime {maxfliptime}', ids='nshc000010, nshc000011', key='id',
        select=lambda o: str(o.get('id')) == '0', label=lambda o: f'Knoten {o.get("id")}',
        only_if=lambda ctx: _ha_only(ctx) and _routemon(ctx),
        params=[P('maxflips', 'maxFlips', 'maxFlips', 'int', 3, minimum=0, maximum=100),
                P('maxfliptime', 'maxFlipTime (Sekunden)', 'maxFlipTime (seconds)', 'int', 1200, minimum=0, maximum=86400)],
        url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/high-availability-introduction/limiting-failovers-high-availability.html')


def _hamon_off(ctx):
    if ctx.ha() != 'ha':
        raise NotApplicable
    ifs = ctx.get('interface')
    if ifs is None:
        raise Unreadable
    bad = [i for i in ifs if _norm(i.get('hamonitor')) == 'OFF']
    return {'objects': [{'name': i.get('id'), 'detail': 'hamonitor: OFF'} for i in bad]} if bad else None


register(id='sys.ha.hamon', ids='nshc000012', area='system', source='NSHC', risk=3,
         title=T('HA-Monitoring ist auf Interfaces deaktiviert', 'HA monitoring is disabled on interfaces'),
         desc=T('Fällt ein überwachtes Interface aus, löst nur bei aktivem HA-Monitoring ein Failover aus. Für ungenutzte Interfaces ist OFF gewollt.',
                'A failover on interface failure only happens with HA monitoring on. OFF is intended for unused interfaces.'),
         url='https://docs.netscaler.com/en-us/citrix-adc/current-release/getting-started-with-citrix-adc/configure-ha-first-time.html',
         evaluate=_hamon_off, commands=lambda o: [f'set interface {x["name"]} -haMonitor ON' for x in (o or [])],
         note=T('Nur Hinweis: Welche Interfaces überwacht werden sollen, kannst nur du beurteilen.', 'Notice only: only you know which interfaces should be monitored.'))


def _version(ctx):
    obj = ctx.one('nsversion')
    if not obj:
        raise Unreadable
    m = re.search(r'NS(\d+)\.(\d+)', str(obj.get('version', '')))
    if not m:
        raise Unreadable
    major, minor = int(m.group(1)), int(m.group(2))
    if (major, minor) < (13, 1):
        return {'objects': [{'name': str(obj.get('version')), 'detail': 'Release gilt als End of Life (13.0 seit 07/2024)'}]}
    return None


register(id='sys.version', ids='nshc000001, nshc004001', area='system', source='NSHC', risk=9,
         title=T('Firmware ist nicht mehr unterstützt (EOL)', 'Firmware is end of life'),
         desc=T('NetScaler 13.0 ist seit Juli 2024 EOL (keine Sicherheitsupdates). Auf 13.1 oder 14.1 aktualisieren.',
                'NetScaler 13.0 reached EOL in July 2024 (no security updates). Upgrade to 13.1 or 14.1.'),
         url='https://www.citrix.com/support/product-lifecycle/product-matrix.html',
         evaluate=_version, note=T('Nur Hinweis. Geprüft wird nur, ob die Version älter als 13.1 ist; den aktuellen Stand der 13.1/14.1-Linie bitte in der Lifecycle-Matrix prüfen.',
                                   'Notice only. Only checks whether the version is older than 13.1; check the lifecycle matrix for the current state of 13.1/14.1.'))


def _unsaved(ctx):
    obj = ctx.one('nsconfig')
    if obj is None:
        raise Unreadable
    if obj.get('configchanged') in (True, 'true', 'True'):
        return {'objects': [{'name': 'ns.conf', 'detail': 'Es gibt nicht gespeicherte Änderungen'}]}
    return None


def _save(ctx, p, objs):
    return [('save ns config', *save_ns_config(ctx.nsip, ctx.token))]


register(id='sys.unsaved', ids='nshc002003', area='system', source='NSHC', risk=6,
         title=T('Nicht gespeicherte Konfiguration', 'Unsaved configuration'),
         desc=T('Die laufende Konfiguration unterscheidet sich von der gespeicherten und geht bei einem Neustart verloren.',
                'The running configuration differs from the saved one and is lost on reboot.'),
         evaluate=_unsaved, apply=_save, commands=lambda o: ['save ns config'])


def _ntp(ctx):
    servers = ctx.get('ntpserver')
    if servers is None:
        raise Unreadable
    return {'objects': [{'name': 'ntp', 'detail': 'kein NTP-Server konfiguriert'}]} if not servers else None


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _ntp_apply(ctx, p, objs):
    body = {'serverip': p['server']} if _is_ip(p['server']) else {'servername': p['server']}
    ok, err = nitro_post(ctx.nsip, ctx.token, 'ntpserver', body)
    out = [('ntpserver ' + str(p['server']), ok, err)]
    if ok:
        out.append(('ntpsync', *nitro_post(ctx.nsip, ctx.token, 'ntpsync', {}, action='enable')))
    return out


register(id='sys.ntp', ids='nshc003001', area='system', source='NSHC', risk=3, params=[P('server', 'NTP-Server (IP oder Name)', 'NTP server (IP or name)', 'host', '')],
         title=T('NTP-Server konfigurieren', 'Configure NTP'),
         desc=T('Korrekte Uhrzeit ist Voraussetzung für Logs, Zertifikate, Kerberos/SAML und HA.', 'Correct time is required for logs, certificates, Kerberos/SAML and HA.'),
         undo=lambda objs, p: ['rm ntp server {}'.format(p['server'])],
         evaluate=_ntp, apply=_ntp_apply, commands=lambda o: ['add ntp server {server}', 'enable ntp sync'],
         url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/')


def _routes(ctx):
    routes = ctx.get('route')
    if routes is None:
        raise Unreadable
    defaults_ = [r for r in routes if str(r.get('network')) == '0.0.0.0' and str(r.get('netmask')) == '0.0.0.0']
    if not defaults_:
        return {'objects': [{'name': 'route', 'detail': 'keine IPv4-Standardroute'}]}
    if len(defaults_) > 1:
        return {'objects': [{'name': r.get('gateway'), 'detail': 'mehrere IPv4-Standardrouten'} for r in defaults_]}
    return None


register(id='net.defroute', ids='nshc000081, nshc000083', area='network', source='NSHC', risk=9,
         title=T('IPv4-Standardroute fehlt oder ist mehrfach vorhanden', 'IPv4 default route missing or duplicated'),
         desc=T('Ohne Standardroute ist nur lokales Netz erreichbar; mehrere Standardrouten führen zu unvorhersehbarem Routing.',
                'Without a default route only the local network is reachable; several default routes cause unpredictable routing.'),
         evaluate=_routes, note=T('Nur Hinweis (netzabhängig).', 'Notice only (network dependent).'))


def _loopback(ctx):
    services = ctx.get('service')
    if services is None:
        raise Unreadable
    bad = [s for s in services if str(s.get('ipaddress') or s.get('ip') or '').startswith('127.') and not str(s.get('name', '')).startswith('ns')]
    return {'objects': [{'name': s.get('name'), 'detail': f'Ziel {s.get("ipaddress") or s.get("ip")}'} for s in bad]} if bad else None


register(id='net.loopback', ids='nshc000065', area='network', source='NSHC', risk=9,
         title=T('Services mit Loopback-Adresse', 'Services bound to a loopback address'),
         desc=T('Services auf 127.0.0.1 sind ein bekanntes Risiko und sollten ersetzt werden.', 'Services on 127.0.0.1 are a known risk and should be replaced.'),
         evaluate=_loopback, note=T('Nur Hinweis.', 'Notice only.'))

# ===========================================================================
# 3) Monitoring & Logging
# ===========================================================================
def _syslog(ctx):
    binds = ctx.get('auditsyslogglobal_auditsyslogpolicy_binding')
    if binds is None:
        raise Unreadable
    return {'objects': [{'name': 'syslog', 'detail': 'kein globaler Syslog-Eintrag gebunden'}]} if not binds else None


def _syslog_apply(ctx, p, objs):
    out = []
    ok, err = nitro_post(ctx.nsip, ctx.token, 'auditsyslogaction', {'name': p['name'], 'serverip': p['server'], 'serverport': p['port'], 'loglevel': ['ALL']})
    out.append((f'auditsyslogaction {p["name"]}', ok, err))
    if ok:
        ok, err = nitro_post(ctx.nsip, ctx.token, 'auditsyslogpolicy', {'name': p['name'], 'rule': 'true', 'action': p['name']})
        out.append((f'auditsyslogpolicy {p["name"]}', ok, err))
    if ok:
        ok, err = nitro_put(ctx.nsip, ctx.token, 'auditsyslogglobal_auditsyslogpolicy_binding', {'policyname': p['name'], 'priority': 100, 'globalbindtype': 'SYSTEM_GLOBAL'})
        out.append(('bind audit syslogGlobal', ok, err))
    return out


register(id='mon.syslog', ids='nshc000013', area='monitoring', source='NSHC', risk=6, danger=None,
         title=T('Externen Syslog-Server konfigurieren', 'Configure a remote syslog server'),
         desc=T('Audit-Logs gehören auf einen externen Server (Aufbewahrung, Revisionssicherheit, Ausfallsicherheit).',
                'Audit logs belong on an external server (retention, tamper resistance, resilience).'),
         url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/audit-logging/configuring-audit-logging.html',
         params=[P('server', 'Syslog-Server (IP)', 'Syslog server (IP)', 'ip', ''), P('port', 'Port', 'Port', 'int', 514, minimum=1, maximum=65535),
                 P('name', 'Name der Aktion/Policy', 'Name of action/policy', 'name', 'RemoteSyslog')],
         undo=lambda objs, p: [f'unbind audit syslogGlobal -policyName {p["name"]}', f'rm audit syslogPolicy {p["name"]}', f'rm audit syslogAction {p["name"]}'],
         evaluate=_syslog, apply=_syslog_apply,
         commands=lambda o: ['add audit syslogAction {name} {server} -serverPort {port} -logLevel ALL', 'add audit syslogPolicy {name} true {name}', 'bind audit syslogGlobal -policyName {name} -priority 100'])


def _trap_check(trapclass):
    def evaluate(ctx):
        traps = ctx.get('snmptrap')
        if traps is None:
            raise Unreadable
        if not any(str(t.get('trapclass', '')).lower() == trapclass for t in traps):
            return {'objects': [{'name': f'snmp trap {trapclass}', 'detail': 'kein Trap-Ziel konfiguriert'}]}
        return None
    return evaluate


def _trap_apply(trapclass):
    def apply(ctx, p, objs):
        return [(f'snmp trap {trapclass} {p["dest"]}', *nitro_post(ctx.nsip, ctx.token, 'snmptrap', {'trapclass': trapclass, 'trapdestination': p['dest'], 'communityname': p['community'], 'version': 'V2'}))]
    return apply


for _cls, _risk, _id in (('generic', 4, 'nshc000014'), ('specific', 4, 'nshc000015')):
    register(id=f'mon.trap.{_cls}', ids=_id, area='monitoring', source='NSHC', risk=_risk,
             title=T(f'SNMP-Traps ({_cls}) an einen Trap-Listener senden', f'Send {_cls} SNMP traps to a trap listener'),
             desc=T('Ohne Trap-Ziel erfährt das Monitoring nichts von Systemereignissen.', 'Without a trap destination monitoring does not learn about system events.'),
             url='https://docs.netscaler.com/en-us/citrix-adc/current-release/getting-started-with-citrix-adc/configure-system-settings/configure-snmp.html',
             params=[P('dest', 'Trap-Ziel (IP)', 'Trap destination (IP)', 'ip', ''), P('community', 'Community', 'Community', 'text', '')],
             undo=lambda objs, p, c=_cls: [f'rm snmp trap {c} {p["dest"]}'],
             evaluate=_trap_check(_cls), apply=_trap_apply(_cls),
             commands=lambda o, c=_cls: [f'add snmp trap {c} {{dest}} -communityName {{community}}'],
             note=T('Die Community überträgt SNMP v2c im Klartext; für SNMP v3 bitte per CLI/GUI konfigurieren.', 'The community is sent in clear text with SNMP v2c; configure SNMP v3 via CLI/GUI.'))


def _manager(ctx):
    mgrs = ctx.get('snmpmanager')
    if mgrs is None:
        raise Unreadable
    return {'objects': [{'name': 'snmp manager', 'detail': 'kein SNMP-Manager definiert (jeder Host darf abfragen)'}]} if not mgrs else None


register(id='mon.manager', ids='nshc000025', area='monitoring', source='NSHC', risk=4,
         title=T('SNMP-Manager (erlaubte Abfrage-Hosts) festlegen', 'Define SNMP managers (allowed query hosts)'),
         desc=T('Ohne Manager-Eintrag darf jeder Host per SNMP abfragen. Beschränke das auf deine Monitoring-Server.', 'Without a manager entry any host may query via SNMP. Limit it to your monitoring servers.'),
         url='https://docs.netscaler.com/en-us/citrix-adc/current-release/getting-started-with-citrix-adc/configure-system-settings/configure-snmp.html',
         undo=lambda objs, p: [f'rm snmp manager {p["manager"]}'],
         params=[P('manager', 'Manager-IP', 'Manager IP', 'ip', '')], evaluate=_manager,
         apply=lambda ctx, p, o: [(f'snmp manager {p["manager"]}', *nitro_post(ctx.nsip, ctx.token, 'snmpmanager', {'ipaddress': p['manager']}))],
         commands=lambda o: ['add snmp manager {manager}'])


def _snmp_v12(ctx):
    comms = ctx.get('snmpcommunity')
    if comms is None:
        raise Unreadable
    return {'objects': [{'name': c.get('communityname'), 'detail': 'SNMP v1/v2c Community'} for c in comms]} if comms else None


register(id='mon.snmpv3', ids='nshc000022', area='monitoring', source='NSHC', risk=4,
         title=T('SNMP v1/v2c durch SNMP v3 ersetzen', 'Replace SNMP v1/v2c with SNMP v3'),
         desc=T('v1/v2c kennen weder Authentifizierung noch Verschlüsselung. SNMP v3 schützt die Abfragen.', 'v1/v2c have neither authentication nor encryption. SNMP v3 protects the queries.'),
         url='https://docs.netscaler.com/en-us/citrix-adc/current-release/getting-started-with-citrix-adc/configure-system-settings/configure-snmp.html',
         evaluate=_snmp_v12, note=T('Nur Hinweis: SNMP v3 braucht Benutzer, Gruppen und eine Anpassung des Monitorings.', 'Notice only: SNMP v3 needs users, groups and changes to monitoring.'))


def alarm(cid, ids, trap, thr, norm, severity, title_de, title_en):
    params = [P('severity', 'Schweregrad', 'Severity', 'choice', severity, choices=SEVERITIES)]
    if thr is not None:
        params = [P('thr', 'Schwellwert (%)', 'Threshold (%)', 'int', thr, minimum=1, maximum=100),
                  P('norm', 'Normalwert (%)', 'Normal value (%)', 'int', norm, minimum=0, maximum=100)] + params

    def evaluate(ctx):
        alarms = ctx.get('snmpalarm')
        if alarms is None:
            raise Unreadable
        entry = next((a for a in alarms if str(a.get('trapname', '')).upper() == trap), None)
        if entry is None:
            raise Unreadable
        problems = []
        if _norm(entry.get('state')) != 'ENABLED':
            problems.append(f'state: {_fmt(entry.get("state"))} → ENABLED')
        if thr is not None:
            cur = entry.get('thresholdvalue')
            try:
                too_high = int(cur) > thr or int(cur) == 0
            except (TypeError, ValueError):
                too_high = True
            if too_high:
                problems.append(f'thresholdValue: {_fmt(cur)} → {thr}')
        before = {'state': entry.get('state'), 'severity': entry.get('severity')}
        if thr is not None:
            before.update(thresholdvalue=entry.get('thresholdvalue'), normalvalue=entry.get('normalvalue'))
        return {'objects': [{'name': trap, 'ref': trap, 'before': before, 'detail': ', '.join(problems)}]} if problems else None

    def apply(ctx, p, objs):
        body = {'trapname': trap, 'severity': p['severity'], 'state': 'ENABLED'}
        if thr is not None:
            body.update(thresholdvalue=p['thr'], normalvalue=p['norm'])
        return [(trap, *nitro_put(ctx.nsip, ctx.token, 'snmpalarm', body))]

    cmd = f'set snmp alarm {trap}' + (' -thresholdValue {thr} -normalValue {norm}' if thr is not None else '') + ' -severity {severity} -state ENABLED'
    register(id=cid, ids=ids, area='monitoring', source='NSHC', risk=3, params=params, title=T(title_de, title_en),
             desc=T('Ohne diese Alarmschwelle sendet die Appliance keinen Trap, kritische Zustände bleiben unbemerkt.', 'Without this alarm threshold the appliance sends no trap and critical states go unnoticed.'),
             url='https://docs.netscaler.com/en-us/citrix-adc/current-release/system/snmp/generating-snmp-traps-on-citrix-adc.html',
             evaluate=evaluate, apply=apply, commands=lambda o: [cmd],
             undo=lambda objs, p: [x for x in (_set_undo('set snmp alarm ' + o['name'], '', o.get('before')) for o in objs) if x])


alarm('mon.alarm.cpu', 'nshc000016', 'CPU-USAGE', 75, 35, 'Warning', 'SNMP-Alarm für CPU-Auslastung', 'SNMP alarm for CPU utilization')
alarm('mon.alarm.mem', 'nshc000017', 'MEMORY', 80, 35, 'Critical', 'SNMP-Alarm für Speicherauslastung', 'SNMP alarm for memory utilization')
alarm('mon.alarm.disk', 'nshc000018', 'DISK-USAGE-HIGH', 90, 60, 'Warning', 'SNMP-Alarm für Festplattenauslastung', 'SNMP alarm for disk utilization')
alarm('mon.alarm.lic1', 'nshc000019', 'POOLED-LICENSE-CHECKOUT-FAILURE', None, None, 'Major', 'SNMP-Alarm: Pooled-License-Checkout fehlgeschlagen', 'SNMP alarm: pooled license checkout failure')
alarm('mon.alarm.lic2', 'nshc000020', 'POOLED-LICENSE-ONGRACE', None, None, 'Major', 'SNMP-Alarm: Pooled License im Grace Period', 'SNMP alarm: pooled license on grace period')
alarm('mon.alarm.lic3', 'nshc000021', 'POOLED-LICENSE-PARTIAL', None, None, 'Warning', 'SNMP-Alarm: Pooled License teilweise zugewiesen', 'SNMP alarm: pooled license partially allocated')

# ===========================================================================
# 4) HTTP / TCP / Cookies
# ===========================================================================
setting('http.cookie', 'http', T('Cookie-Version 1 verwenden', 'Use cookie version 1'), T('Relative Ablaufzeiten vermeiden Probleme durch abweichende Uhren.', 'Relative expiry times avoid problems with clock differences.'),
        2, 'nsparam', {'cookieversion': 1}, 'set ns param -cookieversion 1', ids='nshc000037', source='NSHC', url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/')
setting('http.dropinval', 'http', T('Ungültige HTTP-Requests verwerfen (dropInvalReqs)', 'Drop invalid HTTP requests (dropInvalReqs)'),
        T('Verwirft fehlerhafte Requests, statt sie an Backend-Server weiterzugeben. Kann nicht normkonforme Clients stören.', 'Drops malformed requests instead of forwarding them. May affect non-compliant clients.'),
        2, 'nshttpparam', {'dropinvalreqs': 'ON'}, 'set ns httpParam -dropInvalReqs ON', ids='nshc000038', danger='traffic', url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/')
setting('http.http09', 'http', T('HTTP/0.9 als ungültig markieren', 'Mark HTTP/0.9 as invalid'), T('HTTP/0.9 ist praktisch nicht mehr in Gebrauch.', 'HTTP/0.9 is practically no longer in use.'),
        1, 'nshttpparam', {'markhttp09inval': 'ON'}, 'set ns httpParam -markHttp09Inval ON', ids='nshc000039')
setting('http.connect', 'http', T('HTTP-CONNECT-Requests als ungültig markieren', 'Mark HTTP CONNECT requests as invalid'),
        T('Verhindert Missbrauch als Proxy. Für Forward-Proxy-Services ein eigenes HTTP-Profil verwenden.', 'Prevents abuse as a proxy. Use a dedicated HTTP profile for forward-proxy services.'),
        1, 'nshttpparam', {'markconnreqinval': 'ON'}, 'set ns httpParam -markConnReqInval ON', ids='nshc000040', danger='traffic')
setting('tcp.ws', 'http', T('TCP Window Scaling aktivieren', 'Enable TCP window scaling'), T('Wichtig für Durchsatz in den meisten Netzen.', 'Important for throughput in most networks.'),
        2, 'nstcpparam', {'ws': 'ENABLED'}, 'set ns tcpParam -WS ENABLED', ids='nshc000041', url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/')
setting('tcp.sack', 'http', T('TCP SACK aktivieren', 'Enable TCP SACK'), T('Selective Acknowledgment gehört zu Window Scaling.', 'Selective acknowledgment goes with window scaling.'),
        2, 'nstcpparam', {'sack': 'ENABLED'}, 'set ns tcpParam -SACK ENABLED', ids='nshc000042', url='https://www.carlstalhood.com/system-configuration-citrix-adc-13/')


def _tcp_spoof_expected(ctx):
    obj = ctx.one('nsversion')
    m = re.search(r'NS(\d+)\.(\d+)', str((obj or {}).get('version', '')))
    return (int(m.group(1)), int(m.group(2))) >= (14, 1) if m else True


def _tcp_before(p):
    return {'rfc5961compliance': p.get('rfc5961compliance'), 'rstwindowattenuate': p.get('rstwindowattenuate'), 'spoofsyndrop': p.get('spoofsyndrop')}


def _tcpprofiles(ctx):
    profiles = ctx.get('nstcpprofile')
    if profiles is None:
        raise Unreadable
    modern = _tcp_spoof_expected(ctx)
    bad = []
    for p in profiles:
        if modern and _norm(p.get('rfc5961compliance')) != 'ENABLED':
            bad.append({'name': p.get('name'), 'ref': p.get('name'), 'before': _tcp_before(p), 'detail': f'rfc5961compliance: {_fmt(p.get("rfc5961compliance"))} → ENABLED'})
        elif not modern and _norm(p.get('spoofsyndrop')) != 'ENABLED':
            bad.append({'name': p.get('name'), 'ref': p.get('name'), 'before': _tcp_before(p), 'detail': f'spoofSynDrop: {_fmt(p.get("spoofsyndrop"))} → ENABLED'})
    return {'objects': bad} if bad else None


def _tcpprofiles_apply(ctx, p, objs):
    modern = _tcp_spoof_expected(ctx)
    body = {'rfc5961compliance': 'ENABLED', 'rstwindowattenuate': 'DISABLED', 'spoofsyndrop': 'DISABLED'} if modern else {'rstwindowattenuate': 'ENABLED', 'spoofsyndrop': 'ENABLED'}
    return [(o['name'], *nitro_put(ctx.nsip, ctx.token, 'nstcpprofile', dict(body, name=o['ref']))) for o in objs]


register(id='tcp.spoof', ids='nshc000056', area='http', source='NSHC', risk=3, danger='traffic',
         title=T('Schutz gegen TCP-Spoofing in TCP-Profilen', 'Protection against TCP spoofing in TCP profiles'),
         desc=T('Ab 14.1 (4.x) RFC-5961-Compliance aktivieren, bei älteren Versionen spoofSynDrop. Betrifft jede TCP-Verbindung dieser Profile.', 'From 14.1 (4.x) enable RFC 5961 compliance, on older versions spoofSynDrop. Affects every TCP connection of these profiles.'),
         undo=lambda objs, p: [x for x in (_set_undo('set ns tcpProfile ' + o['name'], '', o.get('before')) for o in objs) if x],
         evaluate=_tcpprofiles, apply=_tcpprofiles_apply,
         commands=lambda o: [f'set ns tcpProfile {x["name"]} -rfc5961Compliance ENABLED' for x in (o or [])],
         note=T('Erst in einer Testumgebung prüfen. Gewählt wird die Variante anhand der gelesenen Firmware-Version (Annahme: ab 14.1).', 'Test first in a staging environment. The variant is chosen from the detected firmware version (assumption: from 14.1).'))
setting('http.desync', 'http', T('HTTP-Desync-Schutz in HTTP-Profilen', 'HTTP desync protection in HTTP profiles'),
        T('Schutz gegen Request-Smuggling: ungültige und nicht RFC-7230-konforme Requests ablehnen. Kann fehlerhafte, aber legitime Clients stören.', 'Protection against request smuggling: reject invalid and non-RFC-7230-compliant requests. May affect faulty but legitimate clients.'),
        2, 'nshttpprofile', {'dropinvalreqs': 'ENABLED', 'markrfc7230noncompliantinval': 'ENABLED', 'markhttpheaderextrawserror': 'ENABLED', 'allowonlywordcharactersandhyphen': 'ENABLED', 'passprotocolupgrade': 'DISABLED'},
        'set ns httpProfile @obj@ -dropInvalReqs ENABLED -markRfc7230NonCompliantInval ENABLED -markHTTPHeaderExtraWSError ENABLED -allowOnlyWordCharactersAndHyphen ENABLED -passProtocolUpgrade DISABLED',
        ids='nshc000078', key='name', danger='traffic', select=lambda o: not str(o.get('name', '')).startswith('nshttp_default_strict'),
        note=T('Erst in einer Testumgebung prüfen.', 'Test first in a staging environment.'))

# ===========================================================================
# 5) TLS / SSL
# ===========================================================================
def _profiles(ctx):
    profiles = get_ssl_profiles(ctx.nsip, ctx.token)
    if profiles is None:
        raise Unreadable
    return [p for p in profiles if isinstance(p, dict) and p.get('name')]


def _profile_setting(cid, ids, risk, title, desc, field_expected, cli, danger='traffic', url='', params=(), note=None):
    def evaluate(ctx):
        out = []
        want = field_expected(defaults({'params': list(params)}))
        for p in _profiles(ctx):
            diffs = [(f, p.get(f), s) for f, s in want.items() if not _matches(p.get(f), s) and (f in p or f not in ('snienable', 'hsts', 'maxage'))]
            diffs = [d for d in diffs if not (d[0] in ('hsts', 'maxage') and str(p.get('sslprofiletype', '')).lower() == 'backend')]
            if diffs:
                out.append({'name': p['name'], 'ref': p['name'], 'before': {f: p.get(f) for f in want},
                            'detail': ', '.join(f'{f}: {_fmt(c)} → {_fmt(_spec_value(s))}' for f, c, s in diffs)})
        return {'objects': out} if out else None

    def apply(ctx, p, objs):
        body = {f: _spec_value(s) for f, s in field_expected(p).items()}
        return [(o['name'], *nitro_put(ctx.nsip, ctx.token, 'sslprofile', dict(body, name=o['ref']))) for o in objs]

    register(id=cid, ids=ids, area='tls', source='NSHC', risk=risk, danger=danger, title=title, desc=desc, url=url, params=list(params),
             evaluate=evaluate, apply=apply, commands=lambda objs: [cli.replace('@obj@', x['name']) for x in (objs or [{'name': '<profil>'}])], note=note,
             undo=lambda objs, p: [x for x in (_set_undo('set ssl profile @obj@', o['name'], o.get('before')) for o in objs) if x])


_PROFILE_NOTE = T('Betrifft alle Clients/Services, die das Profil nutzen. Im SSL-Dashboard siehst du, wo ein Profil gebunden ist.', 'Affects all clients/services using the profile. The SSL dashboard shows where a profile is bound.')
_profile_setting('tls.legacy', 'nshc000047, nshc000048, nshc000049', 6, T('SSLv3, TLS 1.0 und TLS 1.1 auf SSL-Profilen deaktivieren', 'Disable SSLv3, TLS 1.0 and TLS 1.1 on SSL profiles'),
                 T('Diese Protokolle gelten als unsicher. Betroffen sind alle SSL-Profile (auch die Default-Profile).', 'These protocols are considered insecure. All SSL profiles (including default profiles) are affected.'),
                 lambda p: {'ssl3': 'DISABLED', 'tls1': 'DISABLED', 'tls11': 'DISABLED'}, 'set ssl profile @obj@ -ssl3 DISABLED -tls1 DISABLED -tls11 DISABLED', note=_PROFILE_NOTE)
_profile_setting('tls.modern', 'nshc000050, nshc000051', 6, T('TLS 1.2 und TLS 1.3 auf SSL-Profilen aktivieren', 'Enable TLS 1.2 and TLS 1.3 on SSL profiles'),
                 T('Moderne Protokolle müssen auf allen Profilen aktiv sein.', 'Modern protocols must be enabled on all profiles.'),
                 lambda p: {'tls12': 'ENABLED', 'tls13': 'ENABLED'}, 'set ssl profile @obj@ -tls12 ENABLED -tls13 ENABLED', danger=None, note=_PROFILE_NOTE)
_profile_setting('tls.reneg', 'nshc000043, nshc000080', 3, T('SSL-Renegotiation verweigern und drosseln (NONSECURE)', 'Deny and throttle SSL renegotiation (NONSECURE)'),
                 T('Nur RFC-5746-konforme Clients dürfen neu verhandeln, höchstens mit der angegebenen Rate.', 'Only RFC 5746 clients may renegotiate, at most at the given rate.'),
                 lambda p: {'denysslreneg': 'NONSECURE', 'maxrenegrate': ('<=', p['rate'])}, 'set ssl profile @obj@ -denySSLReneg NONSECURE -maxRenegRate {rate}',
                 params=[P('rate', 'Maximale Rate', 'Maximum rate', 'int', 100, minimum=1, maximum=100000)], note=_PROFILE_NOTE)
_profile_setting('tls.hsts', 'nshc000054', 6, T('HSTS auf Front-End-SSL-Profilen aktivieren', 'Enable HSTS on front-end SSL profiles'),
                 T('Weist Browser an, nur noch HTTPS zu nutzen. Browser merken sich das für die Dauer von maxAge, daher vorher prüfen, dass alle Dienste dauerhaft HTTPS sprechen.', 'Tells browsers to use HTTPS only. Browsers remember it for maxAge, so first check that all services will keep serving HTTPS.'),
                 lambda p: {'hsts': 'ENABLED', 'maxage': ('>=', p['maxage'])}, 'set ssl profile @obj@ -HSTS ENABLED -maxage {maxage}',
                 params=[P('maxage', 'maxAge (Sekunden)', 'maxAge (seconds)', 'int', 157680000, minimum=1, maximum=315360000)], note=_PROFILE_NOTE)


def _frontend_only_hsts():
    last = CHECKS[-1]
    inner = last['evaluate']

    def evaluate(ctx):
        profiles = {p['name']: p for p in _profiles(ctx)}
        res = inner(ctx)
        if not res:
            return None
        res['objects'] = [o for o in res['objects'] if str(profiles.get(o['name'], {}).get('sslprofiletype', '')).lower() != 'backend']
        return res if res['objects'] else None
    last['evaluate'] = evaluate


_frontend_only_hsts()


def _ecc(ctx):
    out = []
    for p in _profiles(ctx):
        if str(p.get('sslprofiletype', '')).lower() == 'backend':
            continue
        curves = [b.get('ecccurvename') for b in get_ssl_profile_curves(ctx.nsip, ctx.token, p['name'])]
        if 'ALL' in curves:
            out.append({'name': p['name'], 'ref': p['name'], 'detail': 'Kurve ALL gebunden → X25519, P_256, P_384, P_521'})
    return {'objects': out} if out else None


def _ecc_apply(ctx, p, objs):
    results = []
    for o in objs:
        ok, err = unbind_ssl_profile_curve(ctx.nsip, ctx.token, o['ref'], 'ALL')
        if ok:
            errs = [bind_ssl_profile_curve(ctx.nsip, ctx.token, o['ref'], c) for c in ('X25519', 'P_256', 'P_384', 'P_521')]
            bad = [e[1] for e in errs if not e[0]]
            results.append((o['name'], not bad, '; '.join(str(x) for x in bad) or None))
        else:
            results.append((o['name'], False, err))
    return results


register(id='tls.ecc', ids='nshc000079', area='tls', source='NSHC', risk=2, danger='traffic', evaluate=_ecc, apply=_ecc_apply,
         title=T('Starke ECC-Kurven statt "ALL" binden', 'Bind strong ECC curves instead of "ALL"'),
         desc=T('Die Standardbindung "ALL" erlaubt auch schwächere Kurven. Empfohlen: X25519, P-256, P-384, P-521.', 'The default binding "ALL" also allows weaker curves. Recommended: X25519, P-256, P-384, P-521.'),
         undo=lambda objs, p: sum([[f'unbind ssl profile {o["name"]} -eccCurveName {c}' for c in ('X25519', 'P_256', 'P_384', 'P_521')] + [f'bind ssl profile {o["name"]} -eccCurveName ALL'] for o in objs], []),
         commands=lambda o: sum([[f'unbind ssl profile {x["name"]} -eccCurveName ALL'] + [f'bind ssl profile {x["name"]} -eccCurveName {c}' for c in ('X25519', 'P_256', 'P_384', 'P_521')] for x in (o or [])], []),
         note=_PROFILE_NOTE)
setting('tls.defaultprofile', 'tls', T('SSL-Default-Profile aktivieren', 'Enable SSL default profiles'),
        T('Erzwingt einheitliche SSL-Einstellungen über Profile. Vorher sicherstellen, dass alle vServer/Services an passende Profile gebunden sind, sonst können objektbezogene Einstellungen verloren gehen.', 'Enforces consistent SSL settings via profiles. First make sure all vServers/services are bound to suitable profiles, otherwise object-level settings may be lost.'),
        6, 'sslparameter', {'defaultprofile': 'ENABLED'}, 'set ssl parameter -defaultProfile ENABLED', ids='nshc000044', danger='traffic',
        note=T('Prüfe zuerst im SSL-Dashboard, dass kein vServer/Service ohne Profil bleibt.', 'First check in the SSL dashboard that no vServer/service is left without a profile.'))

# ===========================================================================
# 6) Authentifizierung & Gateway
# ===========================================================================
setting('auth.enhfeedback', 'auth', T('Erweiterte Authentifizierungs-Rückmeldung abschalten', 'Disable enhanced authentication feedback'),
        T('Zeigt nur eine generische Fehlermeldung, statt zu verraten, ob Benutzername oder Passwort falsch war.', 'Shows only a generic error instead of revealing whether the username or password was wrong.'),
        4, 'aaaparameter', {'enableenhancedauthfeedback': 'NO'}, 'set aaa parameter -enableEnhancedAuthFeedback NO', ids='nshc000053')
setting('auth.defauthz', 'auth', T('Gateway-Default-Autorisierung auf DENY', 'Gateway default authorization DENY'),
        T('Ohne passende Autorisierungsrichtlinie wird der Zugriff verweigert. Vorher prüfen, ob Autorisierungsrichtlinien alle erlaubten Zugriffe abdecken.', 'Access is denied unless an authorization policy allows it. First check that authorization policies cover all intended access.'),
        6, 'vpnparameter', {'defaultauthorizationaction': 'DENY'}, 'set vpn parameter -defaultAuthorizationAction DENY', ids='nshc000055', danger='traffic',
        url='https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/other-features/netscaler-gateway-security-recommendations.html')
setting('auth.loginenc', 'auth', T('Login-Felder im nFactor-Flow verschlüsseln', 'Encrypt login fields in the nFactor flow'),
        T('Verschlüsselt die Anmeldedaten im Login-Formular. Kann eigene Policies stören, die den Request-Body auswerten.', 'Encrypts login form credentials. May break custom policies that inspect the request body.'),
        3, 'aaaparameter', {'loginencryption': 'ENABLED'}, 'set aaa parameter -loginEncryption ENABLED', ids='nshc000074', danger='traffic',
        note=T('Erst in einer Testumgebung prüfen.', 'Test first in a staging environment.'))
setting('auth.maxlogin', 'auth', T('Maximale Anmeldeversuche und Sperrzeit begrenzen', 'Limit login attempts and lockout time'),
        T('Schützt Gateway- und AAA-vServer vor Passwort-Raten und Password Spraying.', 'Protects gateway and AAA vServers against password guessing and spraying.'),
        6, 'aaaparameter', lambda p: {'maxloginattempts': ('<=', p['attempts']), 'failedlogintimeout': ('>=', p['timeout'])},
        'set aaa parameter -maxLoginAttempts {attempts} -failedLoginTimeout {timeout}', ids='nshc000077',
        params=[P('attempts', 'Max. Fehlversuche', 'Max. failed attempts', 'int', 5, minimum=1, maximum=255), P('timeout', 'Sperrzeit (Minuten)', 'Lockout time (minutes)', 'int', 5, minimum=1, maximum=65535)],
        note=T('Die Zahlenwerte sind ein Vorschlag; an deine Richtlinie anpassen.', 'The values are a suggestion; adapt them to your policy.'))
