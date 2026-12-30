"""
Hardening: prüft die laufende NetScaler-Konfiguration (NITRO) gegen den Katalog aus hardening_checks.py,
zeigt nur gefundene Abweichungen und setzt die vom Benutzer gewählten Punkte um.

In app.py einbinden (zwei Zeilen):
    from hardening_routes import hardening_bp
    app.register_blueprint(hardening_bp)
"""
import re
import time

from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify, g

import hardening_checks as H
from translations import translate
from hardening_manual import MANUAL_TASKS, EXTRA_MANUAL

hardening_bp = Blueprint('hardening', __name__, url_prefix='/hardening')
BY_ID = {c['id']: c for c in H.CHECKS}


def _lang():
    """'de' oder 'en' - die Prüftexte gibt es nur in diesen beiden Sprachen (it/fr zeigen Englisch)."""
    return 'de' if getattr(g, 'locale', 'de') == 'de' else 'en'


def _m(key):
    """Meldung in der Sprache des Benutzers."""
    return translate(getattr(g, 'locale', 'de'), key)


@hardening_bp.app_context_processor
def _flag():
    """Damit die Sidebar den Menüpunkt nur zeigt, wenn der Blueprint registriert ist."""
    return {'hardening_enabled': True}


def source_label(check):
    """Anzeigename der Quelle. Die interne Health-Check-Liste (NSHC) wird den Admins nicht genannt; dort
    zeigt das Etikett nur die Herkunft des Links (öffentliche Dokumentation), sonst keines."""
    if check['source'] != 'NSHC':
        return H.SOURCES.get(check['source'], check['source'])
    return public_label(check['url'])


def public_label(url):
    host = re.sub(r'^https?://([^/]+).*', r'\1', url or '').lower()
    for part, label in (('carlstalhood.com', 'Carl Stalhood'), ('support.citrix.com', 'Citrix KB'), ('citrix.com', 'Citrix'),
                        ('netscaler.com', 'NetScaler Docs')):
        if part in host:
            return label
    return ''


def level_of(risk):
    return 'high' if risk >= 6 else ('medium' if risk >= 3 else 'low')


def scan(nsip, token):
    """-> {'findings': [...], 'unreadable': [titel], 'checked': n}"""
    findings, unreadable, checked = [], [], 0
    for check in H.CHECKS:
        ctx = H.Ctx(nsip, token)
        try:
            result = check['evaluate'](ctx)
        except H.NotApplicable:
            continue
        except H.Unreadable:
            unreadable.append(check['title'])
            continue
        except Exception as e:                      # eine fehlerhafte Prüfung darf den Scan nicht beenden
            print(f"FEHLER in Hardening-Prüfung {check['id']}: {type(e).__name__}: {e}")
            unreadable.append(check['title'])
            continue
        checked += 1
        if not result:
            continue
        objs = result['objects']
        findings.append({
            'id': check['id'], 'area': check['area'], 'title': check['title'], 'desc': check['desc'],
            'risk': check['risk'], 'level': level_of(check['risk']), 'source_label': source_label(check),
            'url': check['url'], 'fixable': bool(check['apply']), 'danger': check['danger'], 'note': check['note'],
            'params': [p.describe() for p in check['params']], 'objects': objs, 'cli': check['commands'](objs),
        })
    findings.sort(key=lambda f: (-f['risk'], f['title']['en']))
    return {'findings': findings, 'unreadable': unreadable, 'checked': checked}


@hardening_bp.route('/')
def index():
    if 'auth_token' not in session:
        return redirect(url_for('login')) if 'login' in {r.endpoint for r in __import__('flask').current_app.url_map.iter_rules()} else ('Sitzung abgelaufen.', 401)
    result = scan(session.get('nsip'), session.get('auth_token'))
    areas = []
    for key in H.AREA_ORDER:
        items = [f for f in result['findings'] if f['area'] == key]
        if items:
            areas.append({'key': key, 'label': H.AREAS[key], 'items': items})
    findings = result['findings']
    kpi = {'found': len(findings), 'high': sum(1 for f in findings if f['level'] == 'high'),
           'medium': sum(1 for f in findings if f['level'] == 'medium'), 'low': sum(1 for f in findings if f['level'] == 'low'),
           'fixable': sum(1 for f in findings if f['fixable']), 'info': sum(1 for f in findings if not f['fixable']),
           'unreadable': len(result['unreadable']), 'checked': result['checked']}
    manual = [dict(m, source_label=H.SOURCES.get(m['source'], '') if m.get('source') not in (None, 'NSHC') else public_label(m.get('url'))) for m in MANUAL_TASKS + EXTRA_MANUAL]
    return render_template('hardening.html', areas=areas, kpi=kpi, unreadable=result['unreadable'], manual=manual,
                           active_page='hardening', nsip=session.get('nsip'), username=session.get('username'))


def _parse_params(check, raw):
    """-> (params, Fehlertext)"""
    params = {}
    for p in check['params']:
        value, err = p.validate((raw or {}).get(p.key, p.default), _lang())
        if err:
            return None, err
        params[p.key] = value
    return params, None


def _undo_lines(check, params, objs, steps=None):
    """CLI-Zeilen zur Rücknahme. Mit steps nur für tatsächlich erfolgreich umgesetzte Schritte."""
    if not check.get('undo'):
        return []
    selected = objs
    if steps is not None:
        ok_names = {n for n, ok, _ in steps if ok}
        if not ok_names:
            return []
        selected = [o for o in objs if o['name'] in ok_names] or objs
    try:
        return list(check['undo'](selected, params))
    except Exception as e:
        print(f"FEHLER beim Erzeugen der Rücknahme {check['id']}: {type(e).__name__}: {e}")
        return []


def build_rollback(nsip, entries):
    """Textdatei mit den Rücknahme-Befehlen. entries: [(check, [Zeilen])] in der Reihenfolge der Umsetzung;
    zurückgesetzt wird in umgekehrter Reihenfolge."""
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    out = [_m('hd.rb_title'),
           _m('hd.rb_created').format(now=now, nsip=nsip),
           '#',
           _m('hd.rb_l1'),
           _m('hd.rb_l2'),
           _m('hd.rb_l3'),
           '']
    for check, lines in reversed(entries):
        title = check['title'][_lang()]
        out.append(f"# {title}  [{check['id']}]")
        if lines:
            out.extend(lines)
        else:
            out.append(_m('hd.rb_manual'))
        out.append('')
    out.append('save ns config')
    return '\n'.join(out) + '\n'


def _filename():
    return 'netscaler-hardening-rollback-' + time.strftime('%Y%m%d-%H%M%S') + '.txt'


@hardening_bp.route('/undo', methods=['POST'])
def undo_preview():
    """Rücknahme-Datei VOR dem Ausführen (Zustand wird jetzt gelesen). Body: {items: [{id, params}]}."""
    if 'auth_token' not in session:
        return jsonify({'success': False, 'message': _m('hd.msg_session')}), 401
    items = (request.get_json(silent=True) or {}).get('items') or []
    if not items or not isinstance(items, list):
        return jsonify({'success': False, 'message': _m('hd.msg_none_selected')}), 400
    nsip, token = session.get('nsip'), session.get('auth_token')
    entries = []
    for item in items:
        check = BY_ID.get((item or {}).get('id'))
        if not check or not check['apply']:
            continue
        params, error = _parse_params(check, (item or {}).get('params'))
        if error:
            return jsonify({'success': False, 'message': f"{check['title'][_lang()]}: {error}"}), 400
        try:
            found = check['evaluate'](H.Ctx(nsip, token))
        except (H.Unreadable, H.NotApplicable):
            continue
        if found:
            entries.append((check, _undo_lines(check, params, found['objects'])))
    if not entries:
        return jsonify({'success': False, 'message': _m('hd.msg_nothing_to_undo')})
    return jsonify({'success': True, 'filename': _filename(), 'text': build_rollback(nsip, entries)})


@hardening_bp.route('/apply', methods=['POST'])
def apply():
    """Setzt die gewählten Punkte um. Body: {items: [{id, params: {...}}], ack: [id, ...]}."""
    if 'auth_token' not in session:
        return jsonify({'success': False, 'message': _m('hd.msg_session')}), 401
    data = request.get_json(silent=True) or {}
    items, ack = data.get('items') or [], set(data.get('ack') or [])
    if not items or not isinstance(items, list):
        return jsonify({'success': False, 'message': _m('hd.msg_none_selected')}), 400
    nsip, token = session.get('nsip'), session.get('auth_token')
    results, undo_entries = [], []
    for item in items:
        check = BY_ID.get((item or {}).get('id'))
        entry = {'id': (item or {}).get('id'), 'title': check['title'] if check else None, 'ok': False, 'skipped': False, 'steps': [], 'message': None}
        results.append(entry)
        if not check or not check['apply']:
            entry['message'] = _m('hd.msg_unknown')
            continue
        if check['danger'] and check['id'] not in ack:
            entry['message'] = _m('hd.msg_no_ack')
            continue
        params, error = _parse_params(check, item.get('params'))
        if error:
            entry['message'] = error
            continue
        ctx = H.Ctx(nsip, token)
        try:
            found = check['evaluate'](ctx)
        except (H.Unreadable, H.NotApplicable):
            found = None
            entry['message'] = _m('hd.msg_unreadable')
            continue
        if not found:
            entry.update(ok=True, skipped=True, message=_m('hd.msg_already_ok'))
            continue
        try:
            steps = check['apply'](ctx, params, found['objects'])
        except Exception as e:
            print(f"FEHLER bei Hardening-Umsetzung {check['id']}: {type(e).__name__}: {e}")
            entry['message'] = _m('hd.msg_unexpected')
            continue
        entry['steps'] = [{'name': str(n), 'ok': bool(ok), 'error': err} for n, ok, err in steps]
        entry['ok'] = bool(steps) and all(s['ok'] for s in entry['steps'])
        if any(s['ok'] for s in entry['steps']):
            undo_entries.append((check, _undo_lines(check, params, found['objects'], steps)))
    response = {'success': all(r['ok'] for r in results), 'results': results}
    if undo_entries:
        response.update(rollback=build_rollback(nsip, undo_entries), rollback_filename=_filename())
    return jsonify(response)
