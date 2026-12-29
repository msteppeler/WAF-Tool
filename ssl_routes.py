"""
SSL-Konfigurationsseite (Front-End-Profile) als Flask-Blueprint.

Aufbau analog zu WAF/BOT: Profile als Karten, vServer als Drop-Ziele. Neu: Default-Profil aktivieren
(einmalig, nicht rueckgaengig machbar), Profile aus dem Katalog (BSI_2026, NIST_2026, KOMPATIBEL_2026)
anlegen, Profil per Drag & Drop an einen vServer binden.

Nicht an einer echten Appliance verifiziert (siehe ssl_policies.py und README).
"""
import re
import time

from flask import Blueprint, render_template, request, session, redirect, url_for, flash, jsonify

import ssl_policies
import ssl_updates
from nitro import (
    get_ns_role,
    get_ssl_default_profile_state, enable_ssl_default_profile, get_ssl_profiles, get_ssl_profile_ciphers,
    get_ssl_profile_curves, add_ssl_profile, set_ssl_profile_fields, bind_ssl_profile_cipher, bind_ssl_profile_curve,
    unbind_ssl_profile_cipher, unbind_ssl_profile_curve, get_ssl_vserver_profiles, set_ssl_vserver_profile,
    get_lb_vservers, get_cs_vservers, unset_ssl_vserver_profile,
    get_ssl_cipher_groups, get_ssl_all_ciphers, delete_ssl_profile,
    add_ssl_cipher_group, bind_cipher_to_group, delete_ssl_cipher_group, get_ssl_cipher_group_members,
    get_services, get_servicegroups, get_ssl_backend_profiles, set_ssl_backend_profile, unset_ssl_backend_profile,
)

ssl_bp = Blueprint('ssl', __name__, url_prefix='/ssl')

_ROLE_CACHE_SECONDS = 60


@ssl_bp.app_context_processor
def inject_ns_role():
    """Stellt allen Seiten (Sidebar) die HA-Rolle des angemeldeten Knotens als `ns_role` bereit; 60 s in der Session gecacht."""
    if 'auth_token' not in session:
        return {}
    now = time.time()
    if now - session.get('ns_role_ts', 0) > _ROLE_CACHE_SECONDS:
        try:
            session['ns_role'] = get_ns_role(session.get('nsip'), session.get('auth_token'))
        except Exception:
            session['ns_role'] = None
        session['ns_role_ts'] = now
    return {'ns_role': session.get('ns_role')}


SSL_NAME_RE = re.compile(r'^[A-Za-z0-9_.:@=#\-]{1,127}$')
SSL_SERVICETYPES = ('SSL', 'SSL_TCP')
DEFAULT_FRONTEND_PROFILE = 'ns_default_ssl_profile_frontend'
DEFAULT_BACKEND_PROFILE = 'ns_default_ssl_profile_backend'


def is_builtin_profile(name):
    return bool(name) and str(name).startswith('ns_default_ssl_profile')


TLS_FIELDS = (('ssl3', 'SSL 3.0'), ('tls1', 'TLS 1.0'), ('tls11', 'TLS 1.1'), ('tls12', 'TLS 1.2'), ('tls13', 'TLS 1.3'))
LEGACY_FIELDS = ('ssl3', 'tls1', 'tls11')


def profile_tls(profile):
    """(aktive Protokolle als Liste, Liste veralteter aktiver Protokolle)."""
    on = [label for key, label in TLS_FIELDS if str(profile.get(key, '')).upper() == 'ENABLED']
    legacy = [label for key, label in TLS_FIELDS if key in LEGACY_FIELDS and str(profile.get(key, '')).upper() == 'ENABLED']
    return on, legacy


def _json(message, ok=False, status=200, **extra):
    return jsonify({'success': ok, 'message': message, **extra}), status


def _no_session():
    return _json('Sitzung abgelaufen. Bitte erneut anmelden.', status=401)


def _display_name(profile):
    return profile.get('name')


def build_ssl_vservers(nsip, token, want_pqc=False):
    """LB-/CS-vServer mit SSL-Diensttyp samt aktuell gebundenem SSL-Profil."""
    bound = get_ssl_vserver_profiles(nsip, token)
    profile_objs = {p.get('name'): p for p in get_ssl_profiles(nsip, token)}
    _curve_cache = {}

    def curves_of(profile):
        if profile and profile not in _curve_cache and want_pqc:
            _curve_cache[profile] = get_ssl_profile_curves(nsip, token, profile)
        return _curve_cache.get(profile, [])
    out = []
    for vtype, items in (('lb', get_lb_vservers(nsip, token)), ('cs', get_cs_vservers(nsip, token))):
        for v in items:
            if not isinstance(v, dict) or not v.get('name'):
                continue
            if str(v.get('servicetype', '')).upper() not in SSL_SERVICETYPES:
                continue
            out.append({'name': v['name'], 'type': vtype, 'ip': v.get('ipv46'), 'port': v.get('port'),
                        'servicetype': v.get('servicetype'), 'state': v.get('curstate') or v.get('state'),
                        'sslprofile': bound.get(v['name']) or None,
                        'builtin': is_builtin_profile(bound.get(v['name'])),
                        'pqc': any('MLKEM' in str(c.get('ecccurvename', '')).upper() for c in curves_of(bound.get(v['name']))),
                        'tls': profile_tls(profile_objs.get(bound.get(v['name']), {}))[0],
                        'legacy': profile_tls(profile_objs.get(bound.get(v['name']), {}))[1]})
    return sorted(out, key=lambda x: x['name'])


def _has_ciphers(nsip, token, profile):
    return bool(get_ssl_profile_ciphers(nsip, token, profile))


def build_ssl_backends(nsip, token):
    """SSL-Services und -ServiceGroups (Back End) samt gebundenem Profil."""
    profile_objs = {p.get('name'): p for p in get_ssl_profiles(nsip, token)}
    out = []
    for kind, items, key in (('service', get_services(nsip, token), 'name'),
                             ('servicegroup', get_servicegroups(nsip, token), 'servicegroupname')):
        bound = get_ssl_backend_profiles(nsip, token, kind)
        for s in items:
            name = s.get(key)
            if not name or str(s.get('servicetype', '')).upper() not in SSL_SERVICETYPES:
                continue
            prof = bound.get(name) or None
            on, legacy = profile_tls(profile_objs.get(prof, {}))
            out.append({'name': name, 'kind': kind, 'servicetype': s.get('servicetype'), 'ip': s.get('ip'), 'port': s.get('port'),
                        'state': s.get('svrstate') or s.get('state'), 'sslprofile': prof, 'builtin': is_builtin_profile(prof),
                        'tls': on, 'legacy': legacy})
    return sorted(out, key=lambda x: (x['kind'], x['name']))


def build_profile_cards(nsip, token):
    """Alle vorhandenen Profile; Front-End vor Back-End (falls das Feld geliefert wird)."""
    cards = []
    for p in get_ssl_profiles(nsip, token):
        if not p.get('name'):
            continue
        ptype = str(p.get('sslprofiletype') or '')
        cards.append({
            'name': p['name'], 'type': ptype, 'kind': 'backend' if ptype.lower() == 'backend' else 'frontend', 'frontend': ptype.lower() != 'backend',
            'builtin': p['name'].startswith('ns_default_ssl_profile'),
            'tls': [label for key, label in (('tls1', 'TLS 1.0'), ('tls11', 'TLS 1.1'), ('tls12', 'TLS 1.2'), ('tls13', 'TLS 1.3'))
                    if str(p.get(key, '')).upper() == 'ENABLED'],
        })
    return sorted(cards, key=lambda c: (c['builtin'], c['name']))


def _clear_default_ciphers(nsip, token, profile):
    for b in get_ssl_profile_ciphers(nsip, token, profile):
        if b.get('cipheraliasname'):
            unbind_ssl_profile_cipher(nsip, token, profile, b['cipheraliasname'], group=True)
        elif b.get('ciphername'):
            unbind_ssl_profile_cipher(nsip, token, profile, b['ciphername'])


def build_palette(nsip, token):
    """Auswahl fuer Drag & Drop: Einzel-Cipher, Cipher-Gruppen, Kurven. 'source' = appliance | catalog."""
    ciphers = get_ssl_all_ciphers(nsip, token)
    source = 'appliance' if ciphers else 'catalog'
    if not ciphers:
        ciphers = [{'name': n, 'description': ''} for n in ssl_policies.catalog_cipher_names()]
    for c in ciphers:
        c['weak'] = ssl_policies.cipher_is_weak(c['name'])
    return {'ciphers': sorted(ciphers, key=lambda c: c['name']), 'groups': get_ssl_cipher_groups(nsip, token),
            'curves': ssl_policies.PALETTE_CURVES, 'source': source}


def apply_cipher_group(nsip, token, key):
    """
    Legt die CipherGroup <key> aus dem Katalog an (add ssl cipher) und bindet die Cipher in Katalogreihenfolge
    (Prioritaet 1..n). Es wird KEIN Profil angelegt oder geaendert. Bericht:
    {'success', 'message', 'bound_suites', 'skipped_suites', 'errors'}.
    """
    spec = ssl_policies.CIPHER_GROUP_CATALOG[key]
    report = {'bound_suites': [], 'skipped_suites': [], 'errors': []}
    ok, error = add_ssl_cipher_group(nsip, token, key)
    if not ok:
        exists = bool(error and 'exist' in error.lower())
        report.update(success=False, message=(f'CipherGroup "{key}" existiert bereits - sie wird nicht überschrieben. '
                                              'Zum Aktualisieren zuerst löschen und neu anlegen.' if exists
                                              else f'Fehler beim Anlegen der CipherGroup "{key}": {error}'))
        return report
    priority = 1
    for suite in spec['suites']:
        bound, last_error = None, None
        for candidate in ssl_policies.SUITES.get(suite, []):
            ok, error = bind_cipher_to_group(nsip, token, key, candidate, priority)
            if ok:
                bound = candidate
                break
            last_error = error
        if bound:
            report['bound_suites'].append(bound)
            priority += 1
        else:
            report['skipped_suites'].append(suite)
            if last_error:
                report['errors'].append(f'{suite}: {last_error}')
    if not report['bound_suites']:
        report.update(success=False, message=f'CipherGroup "{key}" wurde angelegt, es konnte aber kein Cipher gebunden werden. '
                                             'Bitte in der NetScaler-GUI prüfen oder die leere Gruppe löschen.')
        return report
    parts = [f'CipherGroup "{key}" angelegt: {len(report["bound_suites"])} Cipher gebunden.']
    if report['skipped_suites']:
        parts.append(f'Nicht unterstützt/abgelehnt: {len(report["skipped_suites"])} Suiten ({", ".join(report["skipped_suites"])}).')
    parts.append('Binden Sie die Gruppe per Drag & Drop an ein Profil.')
    report.update(success=True, message=' '.join(parts))
    return report


@ssl_bp.route('/objects')
def objects():
    if 'auth_token' not in session:
        flash('Bitte zuerst anmelden.', 'warning')
        return redirect(url_for('login'))
    nsip, token = session.get('nsip'), session.get('auth_token')
    profiles = build_profile_cards(nsip, token)
    palette = build_palette(nsip, token)
    existing = set(palette['groups'])
    catalog = [dict(c, exists=c['name'] in existing) for c in ssl_policies.catalog_overview()]
    vservers = build_ssl_vservers(nsip, token)
    services = build_ssl_backends(nsip, token)
    return render_template('ssl_objects.html', active_page='ssl_objects', nsip=nsip, username=session.get('username'),
                           default_state=get_ssl_default_profile_state(nsip, token),
                           profiles=profiles, catalog=catalog, vservers=vservers, services=services,
                           palette=palette, catalog_names=set(ssl_policies.CIPHER_GROUP_CATALOG), predefined_groups=ssl_policies.PREDEFINED_GROUPS)


@ssl_bp.route('/default-profile/enable', methods=['POST'])
def enable_default_profile():
    if 'auth_token' not in session:
        return _no_session()
    payload = request.get_json(silent=True) or {}
    if payload.get('backup_confirmed') is not True:
        return _json('Bitte bestätigen, dass ein Backup der Konfiguration (ns.conf) vorhanden ist.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    if get_ssl_default_profile_state(nsip, token) is True:
        return _json('Das Default-Profil ist bereits aktiv.', ok=True)
    ok, error = enable_ssl_default_profile(nsip, token)
    return _json('Default-Profil aktiviert.' if ok else f'Fehler beim Aktivieren des Default-Profils: {error}', ok=ok)


def apply_bundle_profile(nsip, token, key, kind, existing_profiles):
    """Legt das Profil <key>_FRONTEND/_BACKEND mit den empfohlenen Einstellungen an und bindet die CipherGroup <key>
    (und beim Front End die empfohlenen Kurven). Vorhandene Profile bleiben unveraendert. -> (ok, Text)."""
    name = ssl_policies.bundle_profile_name(key, kind)
    label = 'Front-End' if kind == 'frontend' else 'Back-End'
    if name in existing_profiles:
        return True, f'{label}-Profil "{name}" existiert bereits - nicht verändert (Gruppe nicht gebunden).'
    protocols, extra, error = ssl_policies.validate_profile_settings(kind, ssl_policies.bundle_settings(key, kind))
    if error:
        return False, f'{label}-Profil "{name}": {error}'
    ok, err = add_ssl_profile(nsip, token, name, protocols, profile_type='BackEnd' if kind == 'backend' else 'FrontEnd', extra=extra)
    if not ok:
        return False, f'{label}-Profil "{name}" konnte nicht angelegt werden: {err}'
    hard_failed = []
    for field, value in ssl_policies.BUNDLE_HARDENING[kind].items():
        ok, _ = set_ssl_profile_fields(nsip, token, name, {field: value})
        if not ok:
            hard_failed.append(field)
    _clear_default_ciphers(nsip, token, name)
    if kind == 'frontend':
        for b in get_ssl_profile_curves(nsip, token, name):
            if b.get('ecccurvename'):
                unbind_ssl_profile_curve(nsip, token, name, b['ecccurvename'])
    ok, err = bind_ssl_profile_cipher(nsip, token, name, key, 1, group=True)
    if not ok:
        return False, f'{label}-Profil "{name}" angelegt, die Gruppe "{key}" ließ sich aber nicht binden: {err}'
    text = f'{label}-Profil "{name}" angelegt, Gruppe "{key}" gebunden'
    if kind == 'frontend':
        spec = ssl_policies.CIPHER_GROUP_CATALOG[key]
        bound, skipped = [], []
        for curve in spec['curves'] + spec['pqc_curves']:
            ok, _ = bind_ssl_profile_curve(nsip, token, name, curve)
            (bound if ok else skipped).append(curve)
        text += f', {len(bound)} Kurven gebunden'
        if skipped:
            text += f' (nicht unterstützt: {", ".join(skipped)})'
    if hard_failed:
        text += f'; zusätzliche Härtung nicht gesetzt (von der Appliance abgelehnt): {", ".join(hard_failed)}'
    return True, text + '.'


@ssl_bp.route('/create-cipher-group', methods=['POST'])
def create_cipher_group():
    """Katalog-Bundle: legt die CipherGroup (BSI_2026, NIST_2026, KOMPATIBEL_2026) an und je ein Front-End- und
    Back-End-Profil <Gruppe>_FRONTEND / _BACKEND mit empfohlenen Einstellungen, an das die Gruppe gebunden wird.
    Nichts wird an vServer/Services gebunden."""
    if 'auth_token' not in session:
        return _no_session()
    key = ((request.get_json(silent=True) or {}).get('name') or '').strip()
    if key not in ssl_policies.CIPHER_GROUP_CATALOG:
        return _json('Unbekannte Katalog-CipherGroup.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    report = apply_cipher_group(nsip, token, key)
    if not report['success']:
        return _json(report.pop('message'), ok=False, report=report)
    existing = {p.get('name') for p in get_ssl_profiles(nsip, token)}
    parts, all_ok = [report['message'].replace(' Binden Sie die Gruppe per Drag & Drop an ein Profil.', '')], True
    for kind in ('frontend', 'backend'):
        ok, text = apply_bundle_profile(nsip, token, key, kind, existing)
        all_ok = all_ok and ok
        parts.append(text)
    parts.append('Die Profile sind noch an keinen vServer/Service gebunden.')
    report.pop('message'); report.pop('success')
    return _json(' '.join(parts), ok=all_ok, report=report)


@ssl_bp.route('/delete-cipher-group', methods=['POST'])
def delete_cipher_group():
    """Loescht eine Cipher-Gruppe (nicht vordefiniert). Die Appliance lehnt ab, solange ein Profil sie nutzt."""
    if 'auth_token' not in session:
        return _no_session()
    key = ((request.get_json(silent=True) or {}).get('name') or '').strip()
    if not SSL_NAME_RE.match(key):
        return _json('Ungültiger Gruppenname.', status=400)
    if key in ssl_policies.PREDEFINED_GROUPS:
        return _json('Vordefinierte Cipher-Gruppen können nicht gelöscht werden.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    if key not in get_ssl_cipher_groups(nsip, token):
        return _json(f'CipherGroup "{key}" existiert nicht (mehr).', status=400)
    ok, err = delete_ssl_cipher_group(nsip, token, key)
    return _json(f'CipherGroup "{key}" gelöscht.' if ok
                 else f'CipherGroup "{key}" konnte nicht gelöscht werden (hängt sie noch an einem Profil?): {err}', ok=ok)


@ssl_bp.route('/cipher-group/<group_name>')
def cipher_group_details(group_name):
    """Cipher einer Gruppe in Prioritaetsreihenfolge (nur lesend)."""
    if 'auth_token' not in session:
        return _no_session()
    if not SSL_NAME_RE.match(group_name):
        return _json('Ungültiger Gruppenname.', status=400)
    members, tried = get_ssl_cipher_group_members(session.get('nsip'), session.get('auth_token'), group_name)
    return jsonify({'success': True, 'ciphers': members, 'tried': tried, 'deletable': group_name not in ssl_policies.PREDEFINED_GROUPS})


@ssl_bp.route('/create-custom-group', methods=['POST'])
def create_custom_group():
    """Eigene Cipher-Gruppe: {name, ciphers:[...]} - Reihenfolge der Liste = Prioritaet."""
    if 'auth_token' not in session:
        return _no_session()
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    ciphers = data.get('ciphers')
    if not SSL_NAME_RE.match(name):
        return _json('Ungültiger Name (erlaubt: Buchstaben, Ziffern und _ . : @ = # -).', status=400)
    if name in ssl_policies.PREDEFINED_GROUPS or name in ssl_policies.CIPHER_GROUP_CATALOG:
        return _json('Dieser Name ist für vordefinierte bzw. Katalog-Gruppen reserviert.', status=400)
    if not isinstance(ciphers, list) or not ciphers or len(ciphers) > 200 or \
            not all(isinstance(c, str) and SSL_NAME_RE.match(c) for c in ciphers) or len(set(ciphers)) != len(ciphers):
        return _json('Bitte mindestens einen (gültigen, nicht doppelten) Cipher auswählen.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    known = {c['name'] for c in get_ssl_all_ciphers(nsip, token)} or set(ssl_policies.catalog_cipher_names())
    unknown = [c for c in ciphers if c not in known]
    if unknown:
        return _json('Unbekannte Cipher: ' + ', '.join(unknown[:5]), status=400)
    if name in get_ssl_cipher_groups(nsip, token):
        return _json(f'CipherGroup "{name}" existiert bereits.', status=400)
    ok, err = add_ssl_cipher_group(nsip, token, name)
    if not ok:
        return _json(f'Fehler beim Anlegen der CipherGroup "{name}": {err}', ok=False)
    bound, failed, errors = [], [], []
    for c in ciphers:
        ok, err = bind_cipher_to_group(nsip, token, name, c, len(bound) + 1)
        if ok:
            bound.append(c)
        else:
            failed.append(c)
            if err and err not in errors:
                errors.append(err)
    if not bound:
        # Leere Gruppe nicht stehen lassen
        removed, _ = delete_ssl_cipher_group(nsip, token, name)
        msg = f'Kein Cipher konnte an die Gruppe "{name}" gebunden werden; ' + ('die leere Gruppe wurde wieder entfernt.' if removed else 'bitte die leere Gruppe löschen.')
        if errors:
            msg += f' NetScaler-Antwort: {errors[0]}'
        return _json(msg, ok=False, report={'bound': [], 'failed': failed, 'errors': errors})
    msg = f'CipherGroup "{name}" angelegt: {len(bound)} Cipher gebunden.'
    if failed:
        msg += f' Abgelehnt: {", ".join(failed)}.'
        if errors:
            msg += f' NetScaler-Antwort: {errors[0]}'
    return _json(msg, ok=True, report={'bound': bound, 'failed': failed, 'errors': errors})


@ssl_bp.route('/group-item/bind', methods=['POST'])
def bind_group_item():
    """Drag & Drop eines Ciphers auf eine eigene Gruppe: haengt ihn unten an (naechste Prioritaet)."""
    if 'auth_token' not in session:
        return _no_session()
    data = request.get_json(silent=True) or {}
    group = (data.get('group') or '').strip()
    cipher = (data.get('cipher') or '').strip()
    if not SSL_NAME_RE.match(group) or not SSL_NAME_RE.match(cipher):
        return _json('Gruppen- und Ciphername sind erforderlich.', status=400)
    if group in ssl_policies.PREDEFINED_GROUPS or group in ssl_policies.CIPHER_GROUP_CATALOG:
        return _json('Vordefinierte und Katalog-Gruppen werden nicht verändert.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    if group not in get_ssl_cipher_groups(nsip, token):
        return _json(f'CipherGroup "{group}" existiert nicht (mehr).', status=400)
    members, _tried = get_ssl_cipher_group_members(nsip, token, group)
    if cipher in members:
        return _json(f'"{cipher}" ist bereits in "{group}" enthalten.', status=400)
    ok, err = bind_cipher_to_group(nsip, token, group, cipher, len(members) + 1)
    if not ok:
        return _json(f'Fehler beim Hinzufügen von "{cipher}" zu "{group}": {err}', ok=False)
    return _json(f'"{cipher}" wurde unten an "{group}" angehängt (Priorität {len(members) + 1}).', ok=True)


@ssl_bp.route('/check-updates', methods=['POST'])
def check_updates():
    """Prueft bei BSI und NIST, ob es neuere Empfehlungen gibt als der Katalog (aendert den Katalog nicht)."""
    if 'auth_token' not in session:
        return _no_session()
    return jsonify({'success': True, 'results': ssl_updates.check_all()})


@ssl_bp.route('/bind-profile', methods=['POST'])
def bind_profile():
    if 'auth_token' not in session:
        return _no_session()
    payload = request.get_json(silent=True) or {}
    vserver = (payload.get('vserver_name') or '').strip()
    profile = (payload.get('profile_name') or '').strip()
    if not SSL_NAME_RE.match(vserver) or not SSL_NAME_RE.match(profile):
        return _json('VServer- und Profilname sind erforderlich.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    profile_objs = {p.get('name'): p for p in get_ssl_profiles(nsip, token)}
    if profile not in profile_objs:
        return _json(f'Profil "{profile}" existiert nicht (mehr) auf dem NetScaler.', status=400)
    if str(profile_objs[profile].get('sslprofiletype') or '').lower() == 'backend':
        return _json('Back-End-Profile können nicht an einen vServer gebunden werden.', status=400)
    if not _has_ciphers(nsip, token, profile):
        return _json(f'Profil "{profile}" hat keine Cipher gebunden - ohne Cipher wäre kein Handshake möglich.', status=400)
    if vserver not in {v['name'] for v in build_ssl_vservers(nsip, token)}:
        return _json(f'VServer "{vserver}" ist kein SSL-vServer oder existiert nicht (mehr).', status=400)
    ok, error = set_ssl_vserver_profile(nsip, token, vserver, profile)
    return _json(f'Profil "{profile}" an "{vserver}" gebunden. Neue Verbindungen nutzen es sofort.' if ok
                 else f'Fehler beim Binden von "{profile}" an "{vserver}": {error}', ok=ok)


@ssl_bp.route('/profile/<profile_name>')
def profile_details(profile_name):
    """Gebundene Ciphers (in Prioritaetsreihenfolge) und Kurven eines Profils (nur lesend)."""
    if 'auth_token' not in session:
        return _no_session()
    if not SSL_NAME_RE.match(profile_name):
        return _json('Ungültiger Profilname.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    ciphers = [{'name': b.get('cipheraliasname') or b.get('ciphername'), 'type': 'group' if b.get('cipheraliasname') else 'cipher'}
               for b in get_ssl_profile_ciphers(nsip, token, profile_name)]
    curves = [{'name': b.get('ecccurvename'), 'type': 'curve'} for b in get_ssl_profile_curves(nsip, token, profile_name)]
    raw = next((p for p in get_ssl_profiles(nsip, token) if p.get('name') == profile_name), {})
    settings = [{'key': k, 'value': str(raw[k])} for k in ssl_policies.PROFILE_SETTING_FIELDS if raw.get(k) not in (None, '')]
    if raw.get('sslprofiletype') == 'FrontEnd' and not any(x['key'] == 'hsts' for x in settings):
        settings.append({'key': 'hsts', 'value': '(von der Appliance nicht gemeldet)'})
    return jsonify({'success': True, 'editable': not is_builtin_profile(profile_name), 'settings': settings,
                    'ciphers': [c for c in ciphers if c['name']], 'curves': [c for c in curves if c['name']]})


@ssl_bp.route('/unbind-profile', methods=['POST'])
def unbind_profile():
    """"Entfernen" an einem vServer: loest ein NICHT eingebautes Profil. Mit aktivem Default-Profil faellt der
    vServer auf ns_default_ssl_profile_frontend zurueck (set ssl vserver -sslProfile), sonst unset ssl vserver -sslProfile."""
    if 'auth_token' not in session:
        return _no_session()
    vserver = ((request.get_json(silent=True) or {}).get('vserver_name') or '').strip()
    if not SSL_NAME_RE.match(vserver):
        return _json('VServer-Name ist erforderlich.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    current = {v['name']: v for v in build_ssl_vservers(nsip, token)}.get(vserver)
    if not current:
        return _json(f'VServer "{vserver}" ist kein SSL-vServer oder existiert nicht (mehr).', status=400)
    if not current['sslprofile']:
        return _json(f'An "{vserver}" ist kein Profil gebunden - bitte die Seite neu laden.', status=400)
    if current['builtin']:
        return _json('Eingebaute Default-Profile können nicht entfernt werden.', status=400)
    old = current['sslprofile']
    names = {p.get('name') for p in get_ssl_profiles(nsip, token)}
    if get_ssl_default_profile_state(nsip, token) is True and DEFAULT_FRONTEND_PROFILE in names:
        ok, error = set_ssl_vserver_profile(nsip, token, vserver, DEFAULT_FRONTEND_PROFILE)
        done = f'Profil "{old}" von "{vserver}" gelöst; der vServer nutzt jetzt "{DEFAULT_FRONTEND_PROFILE}".'
    else:
        ok, error = unset_ssl_vserver_profile(nsip, token, vserver)
        done = f'Profil "{old}" von "{vserver}" gelöst.'
    return _json(done if ok else f'Fehler beim Lösen von "{old}" von "{vserver}": {error}', ok=ok)


@ssl_bp.route('/dashboard')
def dashboard():
    if 'auth_token' not in session:
        flash('Bitte zuerst anmelden.', 'warning')
        return redirect(url_for('login'))
    nsip, token = session.get('nsip'), session.get('auth_token')
    raw = [p for p in get_ssl_profiles(nsip, token) if p.get('name')]
    vservers = build_ssl_vservers(nsip, token, want_pqc=True)
    services = build_ssl_backends(nsip, token)
    usage, users = {}, {}
    for v in vservers:
        if v['sslprofile']:
            usage[v['sslprofile']] = usage.get(v['sslprofile'], 0) + 1
            users.setdefault(v['sslprofile'], []).append({'name': v['name'], 'anchor': f"ssl-target-vserver-{v['name']}"})
    for v in services:
        if v['sslprofile']:
            usage[v['sslprofile']] = usage.get(v['sslprofile'], 0) + 1
            users.setdefault(v['sslprofile'], []).append({'name': v['name'], 'anchor': f"ssl-target-{v['kind']}-{v['name']}"})
    profiles = []
    for p in sorted(raw, key=lambda x: (is_builtin_profile(x['name']), x['name'])):
        on, legacy = profile_tls(p)
        frontend = str(p.get('sslprofiletype') or '').lower() != 'backend'
        ciphers = get_ssl_profile_ciphers(nsip, token, p['name'])
        curves = [b.get('ecccurvename') for b in get_ssl_profile_curves(nsip, token, p['name']) if b.get('ecccurvename')]
        cipher_names = [{'name': b.get('cipheraliasname') or b.get('ciphername'), 'group': bool(b.get('cipheraliasname'))} for b in ciphers
                        if b.get('cipheraliasname') or b.get('ciphername')]
        settings = [{'key': k, 'value': str(p[k])} for k in ssl_policies.PROFILE_SETTING_FIELDS if p.get(k) not in (None, '')]
        profiles.append({'name': p['name'], 'frontend': frontend, 'builtin': is_builtin_profile(p['name']),
                         'tls': on, 'legacy': legacy, 'comment': p.get('comment') or '',
                         'cipher_count': len(ciphers), 'ciphers': cipher_names, 'curves': curves, 'settings': settings,
                         'pqc': any('MLKEM' in c.upper() for c in curves), 'used_by': usage.get(p['name'], 0),
                         'users': users.get(p['name'], [])})
    kpi = {
        'profiles': len(profiles), 'custom': len([p for p in profiles if not p['builtin']]),
        'backend_profiles': len([p for p in profiles if not p['frontend']]),
        'vservers': len(vservers), 'noprofile': len([v for v in vservers if not v['sslprofile']]),
        'legacy': len([v for v in vservers if v['legacy']]), 'pqc': len([v for v in vservers if v['pqc']]),
        'services': len(services), 'svc_noprofile': len([s for s in services if not s['sslprofile']]),
        'svc_legacy': len([s for s in services if s['legacy']]),
    }
    return render_template('ssl_dashboard.html', active_page='ssl_dashboard', nsip=nsip, username=session.get('username'),
                           default_state=get_ssl_default_profile_state(nsip, token), profiles=profiles,
                           vservers=vservers, services=services, kpi=kpi,
                           default_profiles=[p for p in profiles if p['builtin']], custom_profiles=[p for p in profiles if not p['builtin']])


BACKEND_TARGETS = ('service', 'servicegroup')


def _backend_target(payload):
    kind = (payload.get('target_type') or '').strip()
    name = (payload.get('name') or '').strip()
    if kind not in BACKEND_TARGETS or not SSL_NAME_RE.match(name):
        return None, None
    return kind, name


@ssl_bp.route('/bind-backend-profile', methods=['POST'])
def bind_backend_profile():
    if 'auth_token' not in session:
        return _no_session()
    payload = request.get_json(silent=True) or {}
    kind, name = _backend_target(payload)
    profile = (payload.get('profile_name') or '').strip()
    if not kind or not SSL_NAME_RE.match(profile):
        return _json('Service- und Profilname sind erforderlich.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    profile_objs = {p.get('name'): p for p in get_ssl_profiles(nsip, token)}
    if profile not in profile_objs:
        return _json(f'Profil "{profile}" existiert nicht (mehr) auf dem NetScaler.', status=400)
    if str(profile_objs[profile].get('sslprofiletype') or '').lower() != 'backend':
        return _json('An Services können nur Back-End-Profile gebunden werden.', status=400)
    if not _has_ciphers(nsip, token, profile):
        return _json(f'Profil "{profile}" hat keine Cipher gebunden - ohne Cipher wäre kein Handshake möglich.', status=400)
    if (kind, name) not in {(b['kind'], b['name']) for b in build_ssl_backends(nsip, token)}:
        return _json(f'"{name}" ist kein SSL-Service/-ServiceGroup oder existiert nicht (mehr).', status=400)
    ok, error = set_ssl_backend_profile(nsip, token, kind, name, profile)
    return _json(f'Profil "{profile}" an "{name}" gebunden. Neue Verbindungen zum Server nutzen es sofort.' if ok
                 else f'Fehler beim Binden von "{profile}" an "{name}": {error}', ok=ok)


@ssl_bp.route('/unbind-backend-profile', methods=['POST'])
def unbind_backend_profile():
    """"Entfernen" an einem Service/einer ServiceGroup (nur nicht eingebaute Profile), Logik wie beim vServer."""
    if 'auth_token' not in session:
        return _no_session()
    kind, name = _backend_target(request.get_json(silent=True) or {})
    if not kind:
        return _json('Service-Name ist erforderlich.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    current = {(b['kind'], b['name']): b for b in build_ssl_backends(nsip, token)}.get((kind, name))
    if not current:
        return _json(f'"{name}" ist kein SSL-Service/-ServiceGroup oder existiert nicht (mehr).', status=400)
    if not current['sslprofile']:
        return _json(f'An "{name}" ist kein Profil gebunden - bitte die Seite neu laden.', status=400)
    if current['builtin']:
        return _json('Eingebaute Default-Profile können nicht entfernt werden.', status=400)
    old = current['sslprofile']
    names = {p.get('name') for p in get_ssl_profiles(nsip, token)}
    if get_ssl_default_profile_state(nsip, token) is True and DEFAULT_BACKEND_PROFILE in names:
        ok, error = set_ssl_backend_profile(nsip, token, kind, name, DEFAULT_BACKEND_PROFILE)
        done = f'Profil "{old}" von "{name}" gelöst; es nutzt jetzt "{DEFAULT_BACKEND_PROFILE}".'
    else:
        ok, error = unset_ssl_backend_profile(nsip, token, kind, name)
        done = f'Profil "{old}" von "{name}" gelöst.'
    return _json(done if ok else f'Fehler beim Lösen von "{old}" von "{name}": {error}', ok=ok)


# ---------------------------------------------------------------------------
# Eigene Profile: anlegen, Cipher/Kurven per Drag & Drop binden/loesen, loeschen
# ---------------------------------------------------------------------------
def _profile_for_edit(nsip, token, name):
    """(profile_dict, Fehlertext) - eingebaute Profile sind nicht editierbar."""
    if not SSL_NAME_RE.match(name or ''):
        return None, 'Ungültiger Profilname.'
    if is_builtin_profile(name):
        return None, 'Eingebaute Default-Profile können nicht geändert werden.'
    prof = {p.get('name'): p for p in get_ssl_profiles(nsip, token)}.get(name)
    if not prof:
        return None, f'Profil "{name}" existiert nicht (mehr) auf dem NetScaler.'
    return prof, None


@ssl_bp.route('/create-custom-profile', methods=['POST'])
def create_custom_profile():
    if 'auth_token' not in session:
        return _no_session()
    p = request.get_json(silent=True) or {}
    name = (p.get('name') or '').strip()
    kind = p.get('kind')
    if kind not in ('frontend', 'backend'):
        return _json('Typ muss Front End oder Back End sein.', status=400)
    if not SSL_NAME_RE.match(name):
        return _json('Name: 1-127 Zeichen aus Buchstaben, Ziffern und _ . : @ = # -.', status=400)
    if is_builtin_profile(name):
        return _json('Namen von Default-Profilen (ns_default_ssl_profile…) sind reserviert.', status=400)
    protocols, extra, error = ssl_policies.validate_profile_settings(kind, p.get('settings'))
    if error:
        return _json(error, status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    ok, err = add_ssl_profile(nsip, token, name, protocols, profile_type='BackEnd' if kind == 'backend' else 'FrontEnd', extra=extra)
    if not ok:
        if err and 'exist' in err.lower():
            return _json(f'Profil "{name}" existiert bereits - es wird nicht überschrieben.')
        return _json(f'Fehler beim Anlegen des Profils "{name}": {err}')
    if p.get('clear_defaults', True):
        _clear_default_ciphers(nsip, token, name)
        if kind == 'frontend':
            for b in get_ssl_profile_curves(nsip, token, name):
                if b.get('ecccurvename'):
                    unbind_ssl_profile_curve(nsip, token, name, b['ecccurvename'])
    return _json(f'Profil "{name}" angelegt. Ziehen Sie jetzt Cipher'
                 f'{" und Kurven" if kind == "frontend" else ""} auf das Profil, bevor Sie es binden.', ok=True)


def _item(payload):
    t = payload.get('item_type')
    n = (payload.get('item_name') or '').strip()
    if t not in ('cipher', 'group', 'curve') or not SSL_NAME_RE.match(n):
        return None, None
    return t, n


@ssl_bp.route('/profile-item/bind', methods=['POST'])
def bind_profile_item():
    if 'auth_token' not in session:
        return _no_session()
    payload = request.get_json(silent=True) or {}
    t, n = _item(payload)
    profile = (payload.get('profile_name') or '').strip()
    if not t:
        return _json('Cipher-, Gruppen- oder Kurvenname fehlt oder ist ungültig.', status=400)
    mode = payload.get('mode') or 'append'
    if mode not in ('append', 'replace') or (mode == 'replace' and t != 'group'):
        return _json('Ungültiger Modus (append oder replace, replace nur für Gruppen).', status=400)
    replace = mode == 'replace'
    nsip, token = session.get('nsip'), session.get('auth_token')
    prof, error = _profile_for_edit(nsip, token, profile)
    if error:
        return _json(error, status=400)
    backend = str(prof.get('sslprofiletype') or '').lower() == 'backend'
    if t == 'curve':
        if backend:
            return _json('Kurven gibt es nur bei Front-End-Profilen.', status=400)
        if n not in ssl_policies.PALETTE_CURVES:
            return _json(f'Unbekannte Kurve "{n}".', status=400)
        if any(b.get('ecccurvename') == n for b in get_ssl_profile_curves(nsip, token, profile)):
            return _json(f'Kurve "{n}" ist bereits an "{profile}" gebunden.', status=400)
        ok, err = bind_ssl_profile_curve(nsip, token, profile, n)
    else:
        existing = get_ssl_profile_ciphers(nsip, token, profile)
        names = [b.get('cipheraliasname') or b.get('ciphername') for b in existing]
        names = [x for x in names if x]
        already = any(n in (b.get('cipheraliasname'), b.get('ciphername')) for b in existing)
        if already and not replace:
            return _json(f'"{n}" ist bereits an "{profile}" gebunden.', status=400)
        prios = []
        for b in existing:
            try:
                prios.append(int(b.get('cipherpriority')))
            except (TypeError, ValueError):
                pass
        ok, err = True, None
        if not already:
            ok, err = bind_ssl_profile_cipher(nsip, token, profile, n, (max(prios) + 1) if prios else 1, group=(t == 'group'))
        if ok and replace:
            # Erst binden, dann loesen: schlaegt das Binden fehl, bleibt das Profil unveraendert.
            others = [x for x in names if x != n]
            failed = []
            for old in others:
                done, e = unbind_ssl_profile_cipher(nsip, token, profile, old)
                if not done:
                    failed.append(f'{old} ({e})')
            if failed:
                return _json(f'"{n}" an "{profile}" gebunden, aber nicht alle alten Einträge konnten gelöst werden: {"; ".join(failed)}', ok=False)
            return _json(f'"{n}" ersetzt {len(others)} bisherige Einträge in "{profile}".', ok=True)
    return _json(f'"{n}" an "{profile}" gebunden (am Ende der Prioritätenliste).' if ok
                 else f'Fehler beim Binden von "{n}" an "{profile}": {err}', ok=ok)


@ssl_bp.route('/profile-item/unbind', methods=['POST'])
def unbind_profile_item():
    if 'auth_token' not in session:
        return _no_session()
    payload = request.get_json(silent=True) or {}
    t, n = _item(payload)
    profile = (payload.get('profile_name') or '').strip()
    if not t:
        return _json('Cipher-, Gruppen- oder Kurvenname fehlt oder ist ungültig.', status=400)
    nsip, token = session.get('nsip'), session.get('auth_token')
    _, error = _profile_for_edit(nsip, token, profile)
    if error:
        return _json(error, status=400)
    if t == 'curve':
        ok, err = unbind_ssl_profile_curve(nsip, token, profile, n)
    else:
        ok, err = unbind_ssl_profile_cipher(nsip, token, profile, n, group=(t == 'group'))
    return _json(f'"{n}" von "{profile}" gelöst.' if ok else f'Fehler beim Lösen von "{n}" von "{profile}": {err}', ok=ok)


@ssl_bp.route('/delete-profile', methods=['POST'])
def delete_profile():
    if 'auth_token' not in session:
        return _no_session()
    name = ((request.get_json(silent=True) or {}).get('profile_name') or '').strip()
    nsip, token = session.get('nsip'), session.get('auth_token')
    _, error = _profile_for_edit(nsip, token, name)
    if error:
        return _json(error, status=400)
    ok, err = delete_ssl_profile(nsip, token, name)
    return _json(f'Profil "{name}" gelöscht.' if ok else f'Profil "{name}" konnte nicht gelöscht werden (ist es noch gebunden?): {err}', ok=ok)
