"""
BOT-Management-Seiten (Dashboard und Konfiguration) als Flask-Blueprint.

Aufbau analog zu WAF: Policies + Profile mit ihren Checks im Dashboard,
Profile anlegen und an vServer binden in der Konfiguration. Das Logging ist
bewusst NICHT hier, sondern in der gemeinsamen Protokollierungsseite
(/analysis) mit Quelle-Filter WAF/BOT/All.

Hinweis zu den Feldnamen: Die ON/OFF-Felder eines botprofile (z.B.
bot_enable_black_list) stammen aus der NITRO-Doku und sind nicht an einer
echten Appliance verifiziert. Fehlt ein Feld in der Antwort, wird der Check
im Dashboard nicht angezeigt; lehnt NetScaler ein Feld beim Speichern ab,
erscheint dessen Fehlertext.
"""
import re
import time

from bot_signatures import fetch_bot_signature_mapping, fetch_public_file
from firmware_match import select_for_firmware, firmware_note_text
from flask import Blueprint, render_template, request, session, redirect, url_for, flash, jsonify

from nitro import (
    get_bot_policies,
    get_bot_profiles,
    get_bot_signatures,
    get_appfw_log_text,
    import_bot_signature,
    update_bot_signature,
    delete_bot_signature,
    get_system_file_bytes,
    get_bot_settings,
    unbind_vserver_policy,
    get_ns_version,
    set_bot_settings,
    upload_system_file,
    update_bot_profile,
    get_bot_profile_bindings,
    delete_bot_profile_binding,
    unset_bot_profile_fields,
    get_bot_policy_vserver_bindings,
    get_vserver_botpolicy_bindings,
    add_bot_profile,
    add_appfw_binding,
    add_bot_policy,
    add_vserver_botpolicy_binding,
    get_lb_vservers,
    get_cs_vservers,
)
from objects_parser import structure_vserver

bot_bp = Blueprint('bot', __name__, url_prefix='/bot')

BOT_SIGNATURE_UPLOAD_LOCATION = '/var/tmp'
BOT_NAME_RE = re.compile(r'^[A-Za-z0-9_.:@=#\- ]{1,255}$')

# key -> (Anzeigename, NITRO-Feld). Reihenfolge = Anzeigereihenfolge.
BOT_PROFILE_CHECKS = [
    ('whitelist', 'Allow List', 'bot_enable_white_list'),
    ('blacklist', 'Block List', 'bot_enable_black_list'),
    ('ratelimit', 'Rate Limit', 'bot_enable_rate_limit'),
    ('devicefingerprint', 'Device Fingerprint', 'devicefingerprint'),
    ('ipreputation', 'IP Reputation', 'bot_enable_ip_reputation'),
    ('trap', 'Trap', 'trap'),
    ('tps', 'TPS', 'bot_enable_tps'),
]
BOT_CHECK_FIELDS = {key: field for key, _, field in BOT_PROFILE_CHECKS}

# Weitere Profilfelder, die (falls vorhanden) nur als Info angezeigt werden.
BOT_PROFILE_INFO_FIELDS = [
    ('kmdetection', 'Keyboard/Mouse Detection'),
    ('clientipexpression', 'Client IP Expression'),
]

# ---------------------------------------------------------------------------
# Konfigurierbare Check-Einstellungen
# ---------------------------------------------------------------------------
# Feldnamen und Werte nach der NITRO-Doku (botprofile, botprofile_*_binding,
# NetScaler 13.x/14.1). Nicht an einer Appliance verifiziert: lehnt NetScaler
# etwas ab, wird dessen Fehlertext angezeigt.
ON_OFF = ['ON', 'OFF']


def _setting(name, label, input_type='text', options=None):
    return {'name': name, 'label': label, 'input': input_type, 'options': options or []}


def _binding_field(name, label, input_type='text', options=None, required=False, column=True):
    entry = _setting(name, label, input_type, options)
    entry.update({'required': required, 'column': column})
    return entry


BOT_GENERAL_SETTINGS = [
    _setting('signature', 'Signature'),
    _setting('errorurl', 'Error URL'),
    _setting('comment', 'Comment'),
]

# check_key -> Profilfelder ('settings') und/oder Bindungstyp ('binding').
# binding.key_fields: Felder, die einen Eintrag beim Loeschen identifizieren
# (zusammen mit dem Flag-Feld, laut NITRO-Doku z.B. bot_blacklist=true).
BOT_CHECK_CONFIG = {
    'whitelist': {
        'binding': {
            'type': 'botprofile_whitelist_binding', 'flag': 'bot_whitelist',
            'key_fields': ['bot_whitelist_value'],
            'fields': [
                _binding_field('bot_whitelist_type', 'Type', 'select',
                               ['IPv4', 'SUBNET', 'IPv6', 'IPv6_SUBNET', 'EXPRESSION'], required=True),
                _binding_field('bot_whitelist_value', 'Value', required=True),
                _binding_field('log', 'Log', 'select', ON_OFF),
                _binding_field('bot_whitelist_enabled', 'Enabled', 'select', ON_OFF),
                _binding_field('bot_bind_comment', 'Comment'),
            ],
        },
    },
    'blacklist': {
        'binding': {
            'type': 'botprofile_blacklist_binding', 'flag': 'bot_blacklist',
            'key_fields': ['bot_blacklist_value'],
            'fields': [
                _binding_field('bot_blacklist_type', 'Type', 'select',
                               ['IPv4', 'SUBNET', 'EXPRESSION'], required=True),
                _binding_field('bot_blacklist_value', 'Value', required=True),
                _binding_field('bot_blacklist_action', 'Action', 'checkbox-list', ['LOG', 'DROP', 'RESET']),
                _binding_field('bot_blacklist_enabled', 'Enabled', 'select', ON_OFF),
                _binding_field('logmessage', 'Log message', column=False),
                _binding_field('bot_bind_comment', 'Comment'),
            ],
        },
    },
    'ratelimit': {
        'binding': {
            'type': 'botprofile_ratelimit_binding', 'flag': 'bot_ratelimit',
            'key_fields': ['bot_rate_limit_type', 'bot_rate_limit_url', 'cookiename', 'countrycode'],
            'fields': [
                _binding_field('bot_rate_limit_type', 'Type', 'select',
                               ['SOURCE_IP', 'SESSION', 'URL', 'GEOLOCATION'], required=True),
                _binding_field('bot_rate_limit_url', 'URL (Type URL)'),
                _binding_field('cookiename', 'Cookie name (Type SESSION)'),
                _binding_field('countrycode', 'Country code (Type GEOLOCATION)'),
                _binding_field('rate', 'Rate', 'number', required=True),
                _binding_field('timeslice', 'Time slice (ms)', 'number', required=True),
                _binding_field('bot_rate_limit_action', 'Action', 'checkbox-list',
                               ['LOG', 'DROP', 'REDIRECT', 'RESET']),
                _binding_field('bot_rate_limit_enabled', 'Enabled', 'select', ON_OFF),
                _binding_field('logmessage', 'Log message', column=False),
                _binding_field('bot_bind_comment', 'Comment'),
            ],
        },
    },
    'ipreputation': {
        'binding': {
            'type': 'botprofile_ipreputation_binding', 'flag': 'bot_ipreputation',
            'key_fields': ['category'],
            'fields': [
                _binding_field('category', 'Category', 'select',
                               ['SPAM_SOURCES', 'WINDOWS_EXPLOITS', 'WEB_ATTACKS', 'BOTNETS', 'SCANNERS',
                                'DOS', 'REPUTATION', 'PHISHING', 'PROXY', 'NETWORK', 'CLOUD', 'MOBILE_THREATS'],
                               required=True),
                _binding_field('bot_iprep_action', 'Action', 'checkbox-list',
                               ['LOG', 'DROP', 'REDIRECT', 'RESET', 'MITIGATION']),
                _binding_field('bot_iprep_enabled', 'Enabled', 'select', ON_OFF),
                _binding_field('logmessage', 'Log message', column=False),
                _binding_field('bot_bind_comment', 'Comment'),
            ],
        },
    },
    'devicefingerprint': {
        'settings': [
            _setting('devicefingerprintaction', 'Action', 'checkbox-list',
                     ['LOG', 'DROP', 'REDIRECT', 'RESET', 'MITIGATION']),
        ],
    },
    'trap': {
        'settings': [
            _setting('trapaction', 'Action', 'checkbox-list', ['LOG', 'DROP', 'REDIRECT', 'RESET']),
            _setting('trapurl', 'Trap URL'),
        ],
    },
}
# 'general' = profilweite Felder (kein Check, kein Ein-/Ausschalter)
SETTINGS_BY_KEY = {key: cfg.get('settings', []) for key, cfg in BOT_CHECK_CONFIG.items()}
SETTINGS_BY_KEY['general'] = BOT_GENERAL_SETTINGS

# Von NetScaler mitgelieferte Bot-Profile (alles andere gilt als "custom").
# ANNAHME: Namen nach NetScaler-Doku; zusaetzlich zaehlt ein Profil mit
# builtin=IMMUTABLE als Default. Weitere Namen hier ergaenzen, falls noetig.
DEFAULT_BOT_PROFILE_NAMES = {
    'BOT_BYPASS', 'BOT_BLOCK', 'BOT_DROP', 'BOT_LOG', 'BOT_RESET', 'BOT_STATS',
}

_ON_VALUES = {'ON', 'YES', 'ENABLED', 'TRUE'}


def is_default_bot_profile(profile):
    if profile.get('name') in DEFAULT_BOT_PROFILE_NAMES:
        return True
    builtin = profile.get('builtin')
    builtin = builtin if isinstance(builtin, list) else [builtin]
    return any(str(b).upper() == 'IMMUTABLE' for b in builtin)


def split_bot_profiles(profiles):
    """(default_profiles, custom_profiles), jeweils nach Name sortiert."""
    ordered = sorted((p for p in profiles if p.get('name')), key=lambda p: p['name'])
    return ([p for p in ordered if is_default_bot_profile(p)],
            [p for p in ordered if not is_default_bot_profile(p)])


def _login_redirect():
    flash('Bitte zuerst anmelden.', 'warning')
    return redirect(url_for('login'))


def _is_on(value):
    if isinstance(value, list):
        return bool(value) and not all(str(v).upper() in ('NONE', 'OFF') for v in value)
    return str(value).upper() in _ON_VALUES


def _setting_view(profile, setting):
    """Einstellung samt aktuellem Wert fuer die Anzeige (Listen: Grossbuchstaben ohne NONE)."""
    raw = profile.get(setting['name'])
    if setting['input'] == 'checkbox-list':
        values = raw if isinstance(raw, list) else ([raw] if raw else [])
        value = [str(v).upper() for v in values if str(v).upper() != 'NONE']
    else:
        value = '' if raw is None else str(raw)
    return {**setting, 'value': value}


def enrich_bot_profile(profile, signature_names=None):
    """
    Ergaenzt ein botprofile um Checks (_checks), Allgemein-Felder (_general) und Infofelder (_info).
    signature_names: vorhandene Signatur-Objekte -> "signature" wird als Dropdown statt Freitext angezeigt.
    """
    checks = []
    for key, label, field in BOT_PROFILE_CHECKS:
        if field not in profile:
            continue
        cfg = BOT_CHECK_CONFIG.get(key, {})
        settings = [_setting_view(profile, s) for s in cfg.get('settings', [])]
        has_bindings = 'binding' in cfg
        checks.append({
            'key': key, 'label': label, 'field': field, 'active': _is_on(profile[field]),
            'settings': settings, 'has_bindings': has_bindings,
            'has_details': bool(settings or has_bindings),
        })
    info = []
    for field, label in BOT_PROFILE_INFO_FIELDS:
        value = profile.get(field)
        if value in (None, '', []):
            continue
        if isinstance(value, list):
            value = ', '.join(str(v) for v in value)
        info.append({'label': label, 'value': value})
    profile['_checks'] = checks
    general = [_setting_view(profile, s) for s in BOT_GENERAL_SETTINGS]
    if signature_names is not None:
        for entry in general:
            if entry['name'] == 'signature':
                options = list(signature_names)
                if entry['value'] and entry['value'] not in options:
                    options.append(entry['value'])   # zugewiesene, aber nicht (mehr) gelistete Signatur erhalten
                entry['input'] = 'select'
                entry['options'] = options
    profile['_general'] = general
    profile['_info'] = info
    return profile


def build_bot_policies(nsip, token):
    """Bot-Policies mit Profil und gebundenen vServern (Hit-Zaehler gibt es hier nicht)."""
    result = []
    for policy in get_bot_policies(nsip, token):
        name = policy.get('name')
        result.append({
            'name': name,
            'state': policy.get('state', 'ENABLED'),
            'comment': policy.get('comment', ''),
            'rule': policy.get('rule', ''),
            'profile': policy.get('profilename') or policy.get('profile') or '–',
            'hits': '–',
            'vservers': get_bot_policy_vserver_bindings(nsip, token, name) if name else [],
        })
    return result


def build_bot_vservers(nsip, token, profiles):
    """LB-/CS-vServer mit gebundenen Bot-Policies (Prioritaet, Profil, Regel)."""
    policies_by_name = {p['name']: p for p in get_bot_policies(nsip, token) if p.get('name')}
    profiles_by_name = {p['name']: p for p in profiles if p.get('name')}
    vservers = []
    for vserver_type, getter in (('lb', get_lb_vservers), ('cs', get_cs_vservers)):
        for vs in getter(nsip, token):
            name = vs.get('name')
            if not name:
                continue
            bindings = get_vserver_botpolicy_bindings(nsip, token, vserver_type, name)
            vservers.append(structure_vserver(vs, vserver_type, [], bindings, policies_by_name, profiles_by_name))
    return vservers


@bot_bp.route('/dashboard')
def dashboard():
    if 'auth_token' not in session:
        return _login_redirect()
    nsip = session.get('nsip')
    token = session.get('auth_token')

    policies = build_bot_policies(nsip, token)
    default_profiles, custom_profiles = split_bot_profiles(get_bot_profiles(nsip, token))
    # Default-Signaturen duerfen nicht an Profile gebunden werden -> nicht im Dropdown
    signature_names = [sig['name'] for sig in get_bot_signatures(nsip, token) if not sig['is_default']]
    default_profiles = [enrich_bot_profile(p, signature_names) for p in default_profiles]
    custom_profiles = [enrich_bot_profile(p, signature_names) for p in custom_profiles]

    return render_template(
        'bot_dashboard.html',
        active_page='bot_dashboard',
        nsip=nsip,
        username=session.get('username'),
        policies=policies,
        default_profiles=default_profiles,
        custom_profiles=custom_profiles,
        policy_count=len(policies),
        default_profile_count=len(default_profiles),
        custom_profile_count=len(custom_profiles),
    )


@bot_bp.route('/profile/<profile_name>/check/<check_key>/toggle', methods=['POST'])
def toggle_check(profile_name, check_key):
    """Schaltet einen ON/OFF-Check eines Bot-Profils (PUT botprofile)."""
    if 'auth_token' not in session:
        return jsonify({'success': False, 'message': 'Sitzung abgelaufen. Bitte erneut anmelden.'}), 401
    field = BOT_CHECK_FIELDS.get(check_key)
    if not field or not BOT_NAME_RE.match(profile_name):
        return jsonify({'success': False, 'message': 'Unbekannter Check oder Profilname.'}), 400
    payload = request.get_json(silent=True) or {}
    value = 'ON' if payload.get('enabled') else 'OFF'
    ok, error = update_bot_profile(session.get('nsip'), session.get('auth_token'), profile_name, {field: value})
    if ok:
        message = f'{check_key} in Profil "{profile_name}" auf {value} gesetzt.'
    else:
        message = f'Fehler beim Speichern von {check_key} in Profil "{profile_name}": {error}'
    return jsonify({'success': ok, 'message': message})


@bot_bp.route('/objects')
def objects():
    if 'auth_token' not in session:
        return _login_redirect()
    nsip = session.get('nsip')
    token = session.get('auth_token')

    all_profiles = get_bot_profiles(nsip, token)
    _, profiles = split_bot_profiles(all_profiles)          # Karten: nur Custom-Profile
    vservers = build_bot_vservers(nsip, token, all_profiles)  # Aufloesung: alle Profile
    signatures = get_bot_signatures(nsip, token)

    return render_template(
        'bot_objects.html',
        active_page='bot_objects',
        nsip=nsip,
        username=session.get('username'),
        profiles=profiles,
        vservers=vservers,
        signatures=signatures,
        vserver_count=len(vservers),
    )


@bot_bp.route('/objects/assign-signature', methods=['POST'])
def assign_signature():
    """Drag & Drop: weist ein botsignature-Objekt einem BOT-Profil zu (PUT botprofile signature)."""
    if 'auth_token' not in session:
        return _json_error('Sitzung abgelaufen. Bitte erneut anmelden.', 401)
    payload = request.get_json(silent=True) or {}
    profile_name = (payload.get('profile_name') or '').strip()
    signature_name = (payload.get('signature_name') or '').strip()
    if not profile_name or not BOT_NAME_RE.match(profile_name):
        return _json_error('Kein (gültiges) Profil angegeben.')
    # Signaturnamen koennen ein fuehrendes "*" und Leerzeichen enthalten (eingebaute Objekte).
    if not signature_name or len(signature_name) > 127 or re.search(r'[\x00-\x1f"]', signature_name):
        return _json_error('Keine (gültige) Signatur angegeben.')

    nsip = session.get('nsip')
    token = session.get('auth_token')
    if profile_name not in {p.get('name') for p in get_bot_profiles(nsip, token)}:
        return _json_error(f'Profil "{profile_name}" existiert nicht (mehr) auf dem NetScaler.')
    known = {s.get('name'): s for s in get_bot_signatures(nsip, token)}
    if signature_name not in known:
        return _json_error(f'Signatur "{signature_name}" existiert nicht (mehr) auf dem NetScaler.')
    if known[signature_name].get('is_default'):
        return _json_error('Default-Signaturen dürfen nicht an ein Profil gebunden werden. '
                           'Bitte die Signatur zuerst klonen und die Kopie zuweisen.')

    ok, error = update_bot_profile(nsip, token, profile_name, {'signature': signature_name})
    if ok:
        message = f'Signatur "{signature_name}" dem Profil "{profile_name}" zugewiesen.'
    else:
        message = f'Fehler beim Zuweisen der Signatur "{signature_name}" zu Profil "{profile_name}": {error}'
    return jsonify({'success': ok, 'message': message})


@bot_bp.route('/objects/signatures/freshness')
def signature_freshness():
    """
    Vergleicht die Version der Signatur-Objekte auf dem NetScaler mit der neuesten, zum
    NetScaler-Release passenden Version der Citrix-Mapping-Datei.
    """
    if 'auth_token' not in session:
        return _session_error()
    entries, mapping_date, error = fetch_bot_signature_mapping()
    if error:
        return jsonify({'success': False, 'message': error})
    latest, fw_info = _pick_signature_entry(entries)
    if not latest:
        return jsonify({'success': False, 'message': 'Kein passender Eintrag in der BOT-Mapping-Datei.'})
    signatures = []
    for sig in get_bot_signatures(session.get('nsip'), session.get('auth_token')):
        version = sig.get('version')
        # Default-Objekte (Version 0) pflegt NetScaler per Auto-Update selbst
        comparable = (not sig['is_default']) and version is not None
        signatures.append({
            'name': sig['name'], 'version': version,
            'outdated': bool(comparable and version < latest['version']),
            'current': bool(comparable and version >= latest['version']),
        })
    return jsonify({'success': True, 'mapping_date': mapping_date, 'signatures': signatures,
                    'latest': {k: latest[k] for k in ('release', 'build', 'version', 'schema_version')},
                    'ns_release': fw_info['ns_release'], 'firmware_note': firmware_note_text(fw_info)})


def _bot_import_log_details(nsip, token, before=2, after=6):
    """
    ns.log-Zeilen rund um den letzten "import bot signature"-Befehl. NITRO meldet beim Import nur
    "Importing the resource failed". Der eigentliche Grund ("ns import: ERROR: ...", "Failed to
    download ...") wird von NetScaler erst eine Sekunde NACH dem Befehl ins Log geschrieben - daher
    kurz warten, bevor gelesen wird. "add system file"-Zeilen werden ausgelassen.
    """
    time.sleep(2)
    try:
        text = get_appfw_log_text(nsip, token)
    except Exception:
        return ''
    if not text:
        return ''
    lines = text.splitlines()
    idx = max((i for i, line in enumerate(lines) if 'import bot signature' in line), default=None)
    if idx is None:
        return ''
    window = lines[max(0, idx - before):idx + after + 1]
    window = [ln for ln in window if 'add system file' not in ln]
    return ' | '.join(ln.strip()[-260:] for ln in window)


# Quelle der eingebauten Default-Signatur auf dem NetScaler (Citrix-Doku/Community, CLI-Klon:
#   shell cp /netscaler/default_bot_signatures.json /var/tmp/cloned_sign_source
#   import bot signature local:cloned_sign_source new_clone_name)
BOT_DEFAULT_SIGNATURE_FILE = ('/netscaler', 'default_bot_signatures.json')


@bot_bp.route('/objects/signatures/clone', methods=['POST'])
def clone_signature():
    """
    "Clone" der Default-Signatur - wie in der GUI/CLI: Die eingebaute Datei des NetScalers wird nach
    /var/tmp kopiert (hier: per NITRO systemfile lesen + hochladen, da es keine Shell gibt) und mit
    "import bot signature local:<datei> <name>" als neues, bindbares Signatur-Objekt importiert.
    (Ein Import der Citrix-Auto-Update-Datei per URL oder local: wird von NetScaler abgelehnt.)
    """
    if 'auth_token' not in session:
        return _session_error()
    payload = request.get_json(silent=True) or {}
    name = (payload.get('name') or '').strip()
    comment = (payload.get('comment') or '').strip()
    if not name or not BOT_NAME_RE.match(name) or name.startswith('*'):
        return _json_error('Bitte einen gültigen Namen für die neue Signatur angeben.')
    if len(name) > 31:
        return _json_error('Der Name darf höchstens 31 Zeichen lang sein (NetScaler-Vorgabe).')
    if len(comment) > 255:
        return _json_error('Kommentar ist zu lang.')
    nsip = session.get('nsip')
    token = session.get('auth_token')
    if name in {s['name'] for s in get_bot_signatures(nsip, token)}:
        return _json_error(f'Eine Signatur "{name}" existiert bereits.')

    content, error = get_system_file_bytes(nsip, token, *BOT_DEFAULT_SIGNATURE_FILE)
    if error:
        manual = ('Manuell in der NetScaler-Shell: "shell cp /netscaler/default_bot_signatures.json '
                  '/var/tmp/cloned_sign_source", dann "import bot signature local:cloned_sign_source <Name>".')
        return _json_error(f'Die Default-Signaturdatei ließ sich nicht lesen: {error}. {manual}')
    filename = 'cloned_sign_' + re.sub(r'[^A-Za-z0-9_.-]', '_', name)
    ok, err = upload_system_file(nsip, token, BOT_SIGNATURE_UPLOAD_LOCATION, filename, content)
    if not ok:
        return jsonify({'success': False, 'message': f'Fehler beim Ablegen der Signaturdatei auf dem NetScaler: {err}'})
    ok, err = import_bot_signature(nsip, token, name, f'local:{filename}', comment)
    if not ok:
        details = _bot_import_log_details(nsip, token)
        if details:
            err = f'{err} - ns.log: {details}'
    if ok:
        message = (f'Signatur "{name}" angelegt. Mit "Update" lässt sie sich auf die neueste Version '
                   'bringen und danach per Drag & Drop einem Profil zuweisen.')
    else:
        message = f'Fehler beim Anlegen der Signatur "{name}": {err}'
    return jsonify({'success': ok, 'message': message})


@bot_bp.route('/objects/signatures/delete', methods=['POST'])
def delete_signature():
    """Loescht ein selbst angelegtes Signatur-Objekt (rm bot signature). Default-Objekte und gebundene Objekte werden abgelehnt."""
    if 'auth_token' not in session:
        return _session_error()
    name = ((request.get_json(silent=True) or {}).get('name') or '').strip()
    nsip = session.get('nsip')
    token = session.get('auth_token')
    known = {s['name']: s for s in get_bot_signatures(nsip, token)}
    if name not in known:
        return _json_error(f'Signatur "{name}" existiert nicht (mehr) auf dem NetScaler.')
    if known[name].get('is_default'):
        return _json_error('Default-Signaturen können nicht gelöscht werden.')
    in_use = sorted(p.get('name') for p in get_bot_profiles(nsip, token) if p.get('signature') == name)
    if in_use:
        return _json_error(f'Signatur "{name}" wird noch von Profil(en) verwendet: {", ".join(in_use)}. '
                           'Bitte zuerst im Profil eine andere Signatur wählen.')
    ok, err = delete_bot_signature(nsip, token, name)
    message = f'Signatur "{name}" gelöscht.' if ok else f'Fehler beim Löschen der Signatur "{name}": {err}'
    return jsonify({'success': ok, 'message': message})


def _pick_signature_entry(entries):
    """
    Passende Signaturdatei fuer die Firmware des verbundenen NetScalers (z.B. 13.1 / 14.1 / 15.1).
    Die Version steht normalerweise seit der Anmeldung in der Sitzung; fehlt sie, wird sie hier nachgeladen.
    Gibt (entry, info) zurueck, siehe firmware_match.select_for_firmware.
    """
    ns_version = session.get('ns_version')
    if not ns_version:
        ns_version = get_ns_version(session.get('nsip'), session.get('auth_token'))
        if ns_version:
            session['ns_version'] = ns_version
    return select_for_firmware(entries, ns_version)


def _signature_mirror_serializer():
    from flask import current_app
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(current_app.secret_key, salt='bot-signature-mirror')


@bot_bp.route('/sigmirror/<token>/<path:subpath>')
def signature_mirror(token, subpath):
    """
    Spiegel der oeffentlichen Citrix-Signaturdateien (BotSignatureMapping.json + botsigs/...) fuer
    NetScaler OHNE Internetzugang: Die NetScaler-Einstellung "Signature Auto Update URL" zeigt
    waehrend eines Updates auf dieses Tool. Ohne Login (der NetScaler hat keine Sitzung), aber nur
    mit signiertem, 15 Minuten gueltigem Token und nur fuer die festen, oeffentlichen Citrix-Pfade.
    """
    from itsdangerous import BadSignature
    try:
        _signature_mirror_serializer().loads(token, max_age=900)
    except BadSignature:
        return 'Ungültiger oder abgelaufener Link.', 403
    content, status, error = fetch_public_file(subpath)
    if error:
        return error, status
    mimetype = 'application/json' if subpath.endswith('.json') else 'application/octet-stream'
    return content, 200, {'Content-Type': mimetype}


@bot_bp.route('/objects/signatures/update', methods=['POST'])
def update_signatures():
    """
    Aktualisiert alle veralteten eigenen Signatur-Objekte (update bot signature <name>).
    source = "netscaler": der NetScaler laedt selbst von der konfigurierten Signature-URL (Citrix).
    source = "tool": fuer NetScaler ohne Internet - die Signature-URL der Bot-Einstellungen wird
    NUR waehrend des Updates auf den Spiegel dieses Tools gesetzt und danach immer zurueckgesetzt.
    """
    if 'auth_token' not in session:
        return _session_error()
    payload = request.get_json(silent=True) or {}
    source = (payload.get('source') or 'netscaler').strip()
    nsip = session.get('nsip')
    token = session.get('auth_token')

    entries, _date, error = fetch_bot_signature_mapping()
    if error:
        return _json_error(error)
    latest, _fw_info = _pick_signature_entry(entries)
    if not latest:
        return _json_error('Kein passender Eintrag in der BOT-Mapping-Datei.')
    outdated = [s['name'] for s in get_bot_signatures(nsip, token)
                if not s['is_default'] and s.get('version') is not None and s['version'] < latest['version']]
    if not outdated:
        return _json_error('Alle eigenen Signaturen sind bereits aktuell.')

    restore_fields = None
    if source == 'tool':
        base_url = (payload.get('base_url') or request.host_url).strip().rstrip('/')
        if not re.match(r'^https?://[^\s/]+(:\d+)?(/[^\s]*)?$', base_url):
            return _json_error('Ungültige Adresse des Tools (erwartet z. B. http://192.168.1.10:8080).')
        # Das Tool muss Citrix selbst erreichen, sonst haette der Spiegel nichts auszuliefern.
        _content, status, err = fetch_public_file('BotSignatureMapping.json')
        if err:
            return _json_error(f'{err} (Das Tool braucht Internetzugang zu nsbotsignatures.s3.amazonaws.com.)')
        settings = get_bot_settings(nsip, token)
        if not settings or not settings.get('signatureurl'):
            return _json_error('Die aktuelle Signature-URL des NetScalers konnte nicht gelesen werden '
                               '(botsettings) - ohne sie kann sie nicht wiederhergestellt werden.')
        restore_fields = {'signatureurl': settings['signatureurl']}
        mirror_token = _signature_mirror_serializer().dumps({'m': 1})
        mirror_url = f"{base_url}{url_for('bot.signature_mirror', token=mirror_token, subpath='BotSignatureMapping.json')}"
        ok, err = set_bot_settings(nsip, token, {'signatureurl': mirror_url})
        if not ok:
            return _json_error(f'Die Signature-URL des NetScalers konnte nicht gesetzt werden: {err}')
    elif source != 'netscaler':
        return _json_error('Unbekannte Quelle.')

    done, failed = [], []
    try:
        for name in outdated:
            ok, err = update_bot_signature(nsip, token, name)
            (done if ok else failed).append(name if ok else f'{name}: {err}')
    finally:
        restore_error = None
        if restore_fields:
            ok, err = set_bot_settings(nsip, token, restore_fields)
            if not ok:
                restore_error = (f'ACHTUNG: Die ursprüngliche Signature-URL ({restore_fields["signatureurl"]}) '
                                 f'konnte nicht wiederhergestellt werden: {err}')
    parts = []
    if done:
        parts.append(f'Aktualisiert: {", ".join(done)} (Version {latest["version"]}).')
    if failed:
        parts.append('Fehlgeschlagen: ' + ' | '.join(failed))
    if restore_error:
        parts.append(restore_error)
    return jsonify({'success': bool(done) and not failed and not restore_error, 'message': ' '.join(parts)})


@bot_bp.route('/objects/create-profile', methods=['POST'])
def create_profile():
    if 'auth_token' not in session:
        return jsonify({'success': False, 'message': 'Sitzung abgelaufen. Bitte erneut anmelden.'}), 401
    payload = request.get_json(silent=True) or {}
    name = (payload.get('name') or '').strip()
    comment = (payload.get('comment') or '').strip()
    if not name or not BOT_NAME_RE.match(name):
        return jsonify({'success': False, 'message': 'Kein (gültiger) Profilname angegeben.'}), 400
    if len(comment) > 255:
        return jsonify({'success': False, 'message': 'Kommentar zu lang.'}), 400

    ok, error = add_bot_profile(session.get('nsip'), session.get('auth_token'), name, comment=comment or None)
    if ok:
        return jsonify({'success': True, 'message': f'BOT-Profil "{name}" angelegt.'})
    if error and 'exist' in error.lower():
        return jsonify({'success': False, 'message': f'Profil "{name}" existiert bereits ({error}).'})
    return jsonify({'success': False, 'message': f'Fehler beim Anlegen des Profils "{name}": {error}'})


@bot_bp.route('/objects/unbind-policy', methods=['POST'])
def unbind_policy():
    """"Entfernen"-Button an einer BOT-Policy eines VServers: loest nur die Bindung (unbind); Policy und Profil bleiben."""
    if 'auth_token' not in session:
        return _json_error('Sitzung abgelaufen. Bitte erneut anmelden.', 401)
    payload = request.get_json(silent=True) or {}
    vserver_name = (payload.get('vserver_name') or '').strip()
    vserver_type = (payload.get('vserver_type') or '').strip().lower()
    policy_name = (payload.get('policy_name') or '').strip()
    if vserver_type not in ('lb', 'cs'):
        return _json_error('Ungültiger VServer-Typ.')
    if not vserver_name or not BOT_NAME_RE.match(vserver_name) or not policy_name or not BOT_NAME_RE.match(policy_name):
        return _json_error('VServer- und Policy-Name sind erforderlich.')
    nsip = session.get('nsip')
    token = session.get('auth_token')
    bound = [b for b in get_vserver_botpolicy_bindings(nsip, token, vserver_type, vserver_name)
             if b.get('policyname') == policy_name]
    if not bound:
        return _json_error(f'Policy "{policy_name}" ist nicht (mehr) an VServer "{vserver_name}" gebunden - '
                           'bitte die Seite neu laden.')
    ok, error = unbind_vserver_policy(nsip, token, 'bot', vserver_type, vserver_name, policy_name,
                                      bound[0].get('priority'))
    message = (f'Policy "{policy_name}" von VServer "{vserver_name}" entfernt.' if ok
               else f'Fehler beim Entfernen von Policy "{policy_name}" von VServer "{vserver_name}": {error}')
    return jsonify({'success': ok, 'message': message})


@bot_bp.route('/objects/bind-profile', methods=['POST'])
def bind_profile():
    """Legt eine Bot-Policy fuer das Profil an und bindet sie an einen vServer."""
    if 'auth_token' not in session:
        return jsonify({'success': False, 'message': 'Sitzung abgelaufen. Bitte erneut anmelden.'}), 401
    payload = request.get_json(silent=True) or {}
    vserver_name = (payload.get('vserver_name') or '').strip()
    vserver_type = (payload.get('vserver_type') or '').strip().lower()
    profile_name = (payload.get('profile_name') or '').strip()
    policy_name = (payload.get('policy_name') or '').strip()
    rule = (payload.get('rule') or '').strip()

    def bad(message):
        return jsonify({'success': False, 'message': message}), 400

    if vserver_type not in ('lb', 'cs'):
        return bad(f'Ungültiger VServer-Typ: {vserver_type or "(leer)"}')
    for label, value in (('VServer-Name', vserver_name), ('Policy-Name', policy_name), ('Profil', profile_name)):
        if not value or not BOT_NAME_RE.match(value):
            return bad(f'Kein (gültiger) Wert für {label}.')
    if not rule or len(rule) > 8192:
        return bad('Regel-Ausdruck fehlt oder ist zu lang.')
    try:
        priority = int(payload.get('priority'))
        if priority <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return bad('Ungültige Priorität (positive Zahl erforderlich).')

    nsip = session.get('nsip')
    token = session.get('auth_token')
    if profile_name not in {p.get('name') for p in get_bot_profiles(nsip, token)}:
        return bad(f'Profil "{profile_name}" existiert nicht (mehr) auf dem NetScaler.')

    ok, error = add_bot_policy(nsip, token, policy_name, rule, profile_name,
                               comment='Über WAF Monitor (BOT-Konfiguration) angelegt')
    if not ok:
        if error and 'exist' in error.lower():
            return jsonify({'success': False, 'message': f'Policy "{policy_name}" existiert bereits ({error}) - bitte anderen Namen wählen.'})
        return jsonify({'success': False, 'message': f'Fehler beim Anlegen der Policy "{policy_name}": {error}'})

    ok, error = add_vserver_botpolicy_binding(nsip, token, vserver_type, vserver_name, policy_name, priority)
    if not ok:
        return jsonify({'success': False, 'message': (
            f'Policy "{policy_name}" wurde angelegt, die Bindung an "{vserver_name}" schlug aber fehl: {error}. '
            'Die Policy existiert weiterhin und kann in der NetScaler-GUI gebunden oder entfernt werden.')})
    return jsonify({'success': True, 'message': (
        f'Policy "{policy_name}" (Profil "{profile_name}") an "{vserver_name}" gebunden (Priorität {priority}).')})



# ---------------------------------------------------------------------------
# Check-Einstellungen: Profilfelder und Bindungen
# ---------------------------------------------------------------------------

def _json_error(message, status=400):
    return jsonify({'success': False, 'message': message}), status


def _session_error():
    return _json_error('Sitzung abgelaufen. Bitte erneut anmelden.', 401)


@bot_bp.route('/profile/<profile_name>/check/<check_key>/details', methods=['POST'])
def save_details(profile_name, check_key):
    """
    Schreibt die Profilfelder eines Checks (z.B. devicefingerprintaction, trapaction,
    trapurl) bzw. der Allgemein-Felder (check_key "general"). Nur Felder aus
    SETTINGS_BY_KEY sind erlaubt. Leere Textfelder werden per "unset" zurueckgesetzt,
    leere Aktionslisten als NONE geschrieben.
    """
    if 'auth_token' not in session:
        return _session_error()
    settings = {s['name']: s for s in SETTINGS_BY_KEY.get(check_key, [])}
    if not settings or not BOT_NAME_RE.match(profile_name):
        return _json_error('Unbekannter Check oder Profilname.')
    fields = (request.get_json(silent=True) or {}).get('fields')
    if not isinstance(fields, dict) or not fields:
        return _json_error('Keine Felder angegeben.')

    updates, unsets = {}, []
    for name, value in fields.items():
        setting = settings.get(name)
        if not setting:
            return _json_error(f'Feld "{name}" gehört nicht zu diesem Check.')
        if setting['input'] == 'checkbox-list':
            values = [str(v).upper() for v in value] if isinstance(value, list) else None
            if values is None or any(v not in setting['options'] for v in values):
                return _json_error(f'Ungültiger Wert für "{setting["label"]}".')
            updates[name] = values or ['NONE']
        else:
            text = str(value).strip()
            if len(text) > 255:
                return _json_error(f'Wert für "{setting["label"]}" ist zu lang.')
            if text:
                updates[name] = text
            else:
                unsets.append(name)

    nsip, token = session.get('nsip'), session.get('auth_token')
    ok, error = True, None
    if updates:
        ok, error = update_bot_profile(nsip, token, profile_name, updates)
    if ok and unsets:
        ok, error = unset_bot_profile_fields(nsip, token, profile_name, unsets)
    if ok:
        return jsonify({'success': True, 'message': f'Einstellungen in Profil "{profile_name}" gespeichert.'})
    return jsonify({'success': False, 'message': f'Fehler beim Speichern in Profil "{profile_name}": {error}'})


def _binding_config(check_key):
    cfg = BOT_CHECK_CONFIG.get(check_key, {}).get('binding')
    return cfg


def _display(value):
    if isinstance(value, list):
        return ', '.join(str(v) for v in value)
    return '' if value is None else str(value)


@bot_bp.route('/profile/<profile_name>/check/<check_key>/bindings')
def list_bindings(profile_name, check_key):
    """Liefert die Eintraege einer Bindungsliste plus das Formular-Schema zum Hinzufuegen."""
    if 'auth_token' not in session:
        return _session_error()
    cfg = _binding_config(check_key)
    if not cfg or not BOT_NAME_RE.match(profile_name):
        return _json_error('Unbekannter Check oder Profilname.')
    entries = get_bot_profile_bindings(session.get('nsip'), session.get('auth_token'), cfg['type'], profile_name)
    rows = []
    for entry in entries:
        rows.append({
            'cells': {f['name']: _display(entry.get(f['name'])) for f in cfg['fields'] if f['column']},
            'key': {k: _display(entry.get(k)) for k in cfg['key_fields'] if entry.get(k) not in (None, '')},
        })
    return jsonify({
        'success': True,
        'columns': [{'name': f['name'], 'label': f['label']} for f in cfg['fields'] if f['column']],
        'fields': cfg['fields'],
        'rows': rows,
    })


@bot_bp.route('/profile/<profile_name>/check/<check_key>/bindings/add', methods=['POST'])
def add_binding(profile_name, check_key):
    if 'auth_token' not in session:
        return _session_error()
    cfg = _binding_config(check_key)
    if not cfg or not BOT_NAME_RE.match(profile_name):
        return _json_error('Unbekannter Check oder Profilname.')
    values = (request.get_json(silent=True) or {}).get('values')
    if not isinstance(values, dict):
        return _json_error('Keine Werte angegeben.')

    body = {'name': profile_name, cfg['flag']: True}
    for field in cfg['fields']:
        name, label = field['name'], field['label']
        value = values.get(name)
        if field['input'] == 'checkbox-list':
            items = [str(v).upper() for v in value] if isinstance(value, list) else []
            if any(v not in field['options'] for v in items):
                return _json_error(f'Ungültiger Wert für "{label}".')
            if items:
                body[name] = items
            continue
        text = '' if value is None else str(value).strip()
        if not text:
            if field['required']:
                return _json_error(f'"{label}" ist ein Pflichtfeld.')
            continue
        if len(text) > 255:
            return _json_error(f'Wert für "{label}" ist zu lang.')
        if field['input'] == 'select':
            if text not in field['options']:
                return _json_error(f'Ungültiger Wert für "{label}": {text}')
            body[name] = text
        elif field['input'] == 'number':
            try:
                number = float(text)
            except ValueError:
                return _json_error(f'"{label}" muss eine Zahl sein.')
            if number <= 0:
                return _json_error(f'"{label}" muss größer als 0 sein.')
            body[name] = int(number) if number == int(number) else number
        else:
            body[name] = text

    ok, error = add_appfw_binding(session.get('nsip'), session.get('auth_token'), cfg['type'], body)
    if ok:
        return jsonify({'success': True, 'message': f'Eintrag in Profil "{profile_name}" angelegt.'})
    return jsonify({'success': False, 'message': f'Fehler beim Anlegen des Eintrags: {error}'})


@bot_bp.route('/profile/<profile_name>/check/<check_key>/bindings/delete', methods=['POST'])
def delete_binding(profile_name, check_key):
    if 'auth_token' not in session:
        return _session_error()
    cfg = _binding_config(check_key)
    if not cfg or not BOT_NAME_RE.match(profile_name):
        return _json_error('Unbekannter Check oder Profilname.')
    key = (request.get_json(silent=True) or {}).get('key')
    if not isinstance(key, dict) or not key:
        return _json_error('Kein Eintrag angegeben.')
    args = {cfg['flag']: 'true'}
    for name, value in key.items():
        if name not in cfg['key_fields']:
            return _json_error(f'Ungültiges Schlüsselfeld: {name}')
        if str(value).strip():
            args[name] = str(value).strip()
    ok, error = delete_bot_profile_binding(session.get('nsip'), session.get('auth_token'),
                                           cfg['type'], profile_name, args)
    if ok:
        return jsonify({'success': True, 'message': f'Eintrag aus Profil "{profile_name}" gelöscht.'})
    return jsonify({'success': False, 'message': f'Fehler beim Löschen des Eintrags: {error}'})
