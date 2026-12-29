"""
Update-Pruefung fuer den CipherGroup-Katalog: schaut auf den oeffentlichen Seiten von BSI und NIST nach,
ob es eine neuere Ausgabe der Empfehlung gibt als die, auf der ssl_policies.CIPHER_GROUP_CATALOG beruht.

Die Pruefung AENDERT den Katalog nicht und liest keine Cipher-Listen aus den PDFs: Sie meldet nur
"Stand unveraendert" oder "neue Ausgabe gefunden". Eine neue Cipher-Liste wird danach von Hand geprueft
und in ssl_policies.py als neuer Eintrag (z.B. BSI_2027) ergaenzt.

Annahme (nicht fuer jede Seitenaenderung robust): Versionsangabe "Version: JJJJ-MM" in der Naehe von
"TR-02102-2" auf der BSI-Seite; NIST-Revisionsseiten /pubs/sp/800/52/r3/{final,ipd}.
"""
import re

import requests

import ssl_policies

BSI_URLS = [
    'https://www.bsi.bund.de/dok/TR-02102-en',
    'https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.html',
]
NIST_R3_URLS = [
    ('final', 'https://csrc.nist.gov/pubs/sp/800/52/r3/final'),
    ('draft', 'https://csrc.nist.gov/pubs/sp/800/52/r3/ipd'),
]
NIST_R2_URL = 'https://csrc.nist.gov/pubs/sp/800/52/r2/final'
TIMEOUT = 10
HEADERS = {'User-Agent': 'WAF-Monitor-UpdateCheck/1.0'}


def _text(html):
    return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', html or ''))


def _norm(version):
    m = re.match(r'(\d{4})-(\d{1,2})$', version)
    return f'{m.group(1)}-{int(m.group(2)):02d}' if m else version


def parse_bsi_versions(html):
    """Alle Versionen 'JJJJ-MM', die in der Naehe von 'TR-02102-2' genannt werden."""
    text = _text(html)
    found = []
    for m in re.finditer(r'TR-02102-2', text):
        end = text.find('TR-02102-3', m.end())
        segment = text[m.start(): end if end > m.start() else m.start() + 600]
        found += [_norm(v) for v in re.findall(r'Version:?\s*(\d{4}-\d{1,2})', segment)]
    return found


def check_bsi(get=None):
    get = get or requests.get
    src = ssl_policies.SOURCES['BSI']
    result = {'source': 'BSI', 'label': src['label'], 'catalog': src['catalog_version'], 'url': src['page'],
              'found': None, 'status': 'unreachable'}
    versions, reached = [], False
    for url in BSI_URLS:
        try:
            r = get(url, timeout=TIMEOUT, headers=HEADERS)
        except Exception:
            continue
        if getattr(r, 'status_code', 0) == 200:
            reached = True
            versions += parse_bsi_versions(getattr(r, 'text', ''))
    if not reached:
        return result
    if not versions:
        result['status'] = 'unknown'
        return result
    newest = max(versions)
    result['found'] = newest
    result['status'] = 'new' if newest > result['catalog'] else 'current'
    return result


def check_nist(get=None):
    get = get or requests.get
    src = ssl_policies.SOURCES['NIST']
    result = {'source': 'NIST', 'label': src['label'], 'catalog': src['catalog_version'], 'url': src['page'],
              'found': None, 'status': 'unreachable'}
    reached = False
    for kind, url in NIST_R3_URLS:
        try:
            r = get(url, timeout=TIMEOUT, headers=HEADERS)
        except Exception:
            continue
        if getattr(r, 'status_code', 0) == 200 and re.search(r'800-52\s*(Rev\.?|r)\s*3', _text(getattr(r, 'text', '')), re.I):
            result.update(found='Rev. 3' + (' (Draft)' if kind == 'draft' else ''), status='new', url=url)
            return result
        if getattr(r, 'status_code', 0) in (200, 404):
            reached = True
    try:
        r2 = get(NIST_R2_URL, timeout=TIMEOUT, headers=HEADERS)
        if getattr(r2, 'status_code', 0) == 200:
            reached = True
            result['found'] = 'Rev. 2'
            result['status'] = 'review' if re.search(r'currently being reviewed', _text(r2.text), re.I) else 'current'
    except Exception:
        pass
    if result['status'] == 'unreachable' and reached:
        result['status'] = 'unknown'
    return result


def suggest_name(result, today_year):
    """Namensvorschlag fuer einen neuen Katalogeintrag bei status 'new': BSI -> BSI_<Jahr der Ausgabe>,
    NIST -> NIST_<laufendes Jahr> (NIST nennt Revisionen, keine Jahre). None, wenn nichts vorzuschlagen ist."""
    if result.get('status') != 'new' or not result.get('found'):
        return None
    if result['source'] == 'BSI':
        m = re.match(r'(\d{4})-\d{2}$', result['found'])
        return f'BSI_{m.group(1)}' if m else None
    return f'NIST_{today_year}'


def check_all(get=None, today_year=None):
    import datetime
    year = today_year or datetime.date.today().year
    results = [check_bsi(get), check_nist(get)]
    for r in results:
        name = suggest_name(r, year)
        if name:
            r['suggestion'] = name
            r['suggestion_exists'] = name in ssl_policies.CIPHER_GROUP_CATALOG
    return results
