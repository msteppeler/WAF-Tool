"""
Katalog der SSL-Profil-Vorgaben (BSI, NIST, Kompatibel) fuer die SSL-Konfigurationsseite.

Jede CipherGroup heisst <QUELLE>_<JAHR> (z.B. BSI_2026). Der Katalog ist bewusst Daten, kein Code:
Wenn BSI oder NIST ihre Empfehlungen aendern, wird hier ein neuer Eintrag (z.B. BSI_2027) ergaenzt,
ohne dass Logik angefasst werden muss.

WICHTIG - nicht verifiziert:
* Die Cipher-Listen wurden aus oeffentlich zugaenglichen Zusammenfassungen von BSI TR-02102-2 (Ausgabe 2026-01)
  und NIST SP 800-52 Rev. 2 abgeleitet; das Original-PDF der TR war beim Erstellen nicht abrufbar.
  Vor dem produktiven Einsatz gegen die Originaldokumente pruefen (siehe 'source_url' / 'checked').
* Die NetScaler-Cipher-Namen unterscheiden sich von den IANA-Namen und je nach Release/Plattform.
  Pro Suite stehen deshalb mehrere Kandidaten in 'candidates'; das Tool bindet den ersten, den die
  Appliance akzeptiert, und meldet Suiten, die kein Kandidat erfuellt, als "nicht unterstuetzt".
  Das BSI empfiehlt auch CCM-Suiten; NetScaler bietet keine - sie fehlen hier bewusst und werden ausgewiesen.
* PQC: Dokumentiert ist fuer NetScaler nur die Hybrid-Gruppe X25519_MLKEM768 (nur Enhanced Profile, Front End,
  wirksam nur mit TLS 1.3). Weitere Hybrid-Gruppen (z.B. SecP256r1MLKEM768) lassen sich in 'pqc_curves'
  ergaenzen, sobald NetScaler sie anbietet; nicht bekannte Namen werden bei der Erstellung gemeldet, nicht verschwiegen.
"""

# Kurzbezeichnungen der Suiten (IANA-Namen) -> NetScaler-Kandidaten
SUITES = {
    # TLS 1.3
    'TLS_AES_256_GCM_SHA384': ['TLS1.3-AES256-GCM-SHA384'],
    'TLS_AES_128_GCM_SHA256': ['TLS1.3-AES128-GCM-SHA256', 'TLS1.3-AES128_GCM-SHA256'],
    'TLS_CHACHA20_POLY1305_SHA256': ['TLS1.3-CHACHA20-POLY1305-SHA256', 'TLS1.3_CHACHA20_POLY1305_SHA256'],
    # TLS 1.2, ECDHE
    'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384': ['TLS1.2-ECDHE-ECDSA-AES256-GCM-SHA384'],
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384': ['TLS1.2-ECDHE-RSA-AES256-GCM-SHA384'],
    'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256': ['TLS1.2-ECDHE-ECDSA-AES128-GCM-SHA256'],
    'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256': ['TLS1.2-ECDHE-RSA-AES128-GCM-SHA256'],
    'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256': ['TLS1.2-ECDHE-ECDSA-CHACHA20-POLY1305'],
    'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256': ['TLS1.2-ECDHE-RSA-CHACHA20-POLY1305'],
    # TLS 1.2, DHE
    'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384': ['TLS1.2-DHE-RSA-AES256-GCM-SHA384'],
    'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256': ['TLS1.2-DHE-RSA-AES128-GCM-SHA256'],
    # CBC (nur Kompatibel)
    'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384': ['TLS1.2-ECDHE-RSA-AES-256-SHA384'],
    'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256': ['TLS1.2-ECDHE-RSA-AES-128-SHA256'],
    # CCM: von NetScaler nicht angeboten (nur zur Ausweisung)
    'TLS_ECDHE_ECDSA_WITH_AES_256_CCM': [],
    'TLS_ECDHE_ECDSA_WITH_AES_128_CCM': [],
    'TLS_DHE_RSA_WITH_AES_256_CCM': [],
    'TLS_DHE_RSA_WITH_AES_128_CCM': [],
}

# NetScaler-Kurvennamen (Enhanced Profile, ecccurve-Bindung)
PQC_HYBRID_CURVES = ['X25519_MLKEM768']

_TLS13 = ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256']
_TLS12_GCM = [
    'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
]
_DHE_GCM = ['TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256']
_CHACHA13 = ['TLS_CHACHA20_POLY1305_SHA256']
_CHACHA12 = ['TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256']
_CCM = ['TLS_ECDHE_ECDSA_WITH_AES_256_CCM', 'TLS_ECDHE_ECDSA_WITH_AES_128_CCM',
        'TLS_DHE_RSA_WITH_AES_256_CCM', 'TLS_DHE_RSA_WITH_AES_128_CCM']

# Namensregel: <QUELLE>_<JAHR der Ausgabe der Quelle>, z.B. BSI_2026 (TR-02102-2, Ausgabe 2026-01).
# Korrigieren wir den Katalogeintrag bei gleicher Ausgabe (Cipher-Name, Reihenfolge), entsteht ein NEUER Eintrag
# <QUELLE>_<JAHR>_r<N> mit 'revision': N (N >= 2). Bestehende Gruppen auf der Appliance werden nie ueberschrieben.
CIPHER_GROUP_CATALOG = {
    'BSI_2026': {
        'source': 'BSI', 'year': 2026,
        'reference': 'BSI TR-02102-2, Ausgabe 2026-01',
        'revision': 1,
        'checked': '2026-12-23',
        'protocols': {'ssl3': False, 'tls1': False, 'tls11': False, 'tls12': True, 'tls13': True},
        'suites': _TLS13 + _CHACHA13 + _TLS12_GCM + _CHACHA12 + _DHE_GCM + _CCM,
        'curves': ['P_256', 'P_384', 'P_521'],
        'pqc_curves': PQC_HYBRID_CURVES,
        'notes': 'Nur TLS 1.2/1.3, nur Forward Secrecy, nur AEAD. CCM-Suiten und Brainpool-Kurven bietet NetScaler nicht.',
    },
    'NIST_2026': {
        'source': 'NIST', 'year': 2026,
        'reference': 'NIST SP 800-52 Rev. 2 (Revision in Arbeit)',
        'revision': 1,
        'checked': '2026-12-23',
        'protocols': {'ssl3': False, 'tls1': False, 'tls11': False, 'tls12': True, 'tls13': True},
        'suites': _TLS13 + _TLS12_GCM + _DHE_GCM,
        'curves': ['P_256', 'P_384', 'P_521'],
        'pqc_curves': PQC_HYBRID_CURVES,
        'notes': 'FIPS-genehmigte Verfahren: AES-GCM, kein ChaCha20. Die Hybrid-Gruppe X25519_MLKEM768 ist optional (Zertifizierung des Moduls beachten).',
    },
    'KOMPATIBEL_2026': {
        'source': 'KOMPATIBEL', 'year': 2026,
        'reference': 'Eigene Zusammenstellung (kein Standard)',
        'revision': 1,
        'checked': '2026-12-23',
        'protocols': {'ssl3': False, 'tls1': False, 'tls11': False, 'tls12': True, 'tls13': True},
        'suites': (_TLS13 + _CHACHA13 + _TLS12_GCM + _CHACHA12 + _DHE_GCM
                   + ['TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256']),
        'curves': ['P_256', 'P_384', 'P_521'],
        'pqc_curves': PQC_HYBRID_CURVES,
        'notes': 'Breitere Auswahl fuer aeltere Clients: zusaetzlich ChaCha20 und CBC-SHA2 (TLS 1.2). Kein TLS 1.0/1.1.',
    },
}


# Quellen fuer die Update-Pruefung (siehe ssl_updates.py): Stand, auf dem die Listen oben beruhen.
SOURCES = {
    'BSI': {'label': 'BSI TR-02102-2', 'catalog_version': '2026-01',
            'page': 'https://www.bsi.bund.de/dok/TR-02102-en'},
    'NIST': {'label': 'NIST SP 800-52', 'catalog_version': 'Rev. 2',
             'page': 'https://csrc.nist.gov/pubs/sp/800/52/r2/final'},
}

def catalog_overview():
    """Liste fuer die Oberflaeche (ohne interne Kandidatenlisten)."""
    out = []
    for name, p in CIPHER_GROUP_CATALOG.items():
        out.append({
            'name': name, 'source': p['source'], 'year': p['year'], 'reference': p['reference'],
            'checked': p['checked'], 'notes': p['notes'], 'revision': p['revision'],
            'protocols': [k for k, v in p['protocols'].items() if v],
            'suite_count': len(p['suites']), 'curves': p['curves'] + p['pqc_curves'],
            'suites': [{'suite': s, 'available': bool(SUITES[s])} for s in p['suites']],
            'profiles': bundle_profiles(name),
        })
    return out


# ---------------------------------------------------------------------------
# Eigene Profile: erlaubte Einstellungen und Auswahl-Palette
# ---------------------------------------------------------------------------
PROTOCOL_KEYS = ('ssl3', 'tls1', 'tls11', 'tls12', 'tls13')
DENY_RENEG_VALUES = ('NO', 'FRONTEND_CLIENT', 'FRONTEND_CLIENTSERVER', 'ALL', 'NONSECURE')
SESSTIMEOUT_RANGE = (1, 86400)
HSTS_MAXAGE_RANGE = (0, 63072000)
# NetScaler-Kurvennamen, die in der Palette angeboten werden (Front End); 'ALL' bewusst nicht.
PALETTE_CURVES = ['P_224', 'P_256', 'P_384', 'P_521'] + PQC_HYBRID_CURVES
_WEAK_TOKENS = ('RC4', '3DES', 'DES-', '-DES', 'MD5', 'NULL', 'EXP', 'ADH', 'AECDH', 'ANON', 'SSL3')


def cipher_is_weak(name):
    """Grobe Markierung veralteter Verfahren (nur Hinweis in der Oberflaeche, keine Sperre)."""
    n = str(name).upper()
    return any(tok in n for tok in _WEAK_TOKENS)


def catalog_cipher_names():
    """Fallback-Palette, wenn die Appliance ihre Cipher-Liste nicht liefert: alle Kandidaten aus dem Katalog."""
    seen, out = set(), []
    for cands in SUITES.values():
        for c in cands:
            if c not in seen:
                seen.add(c); out.append(c)
    return out


def validate_profile_settings(kind, raw):
    """Prueft/normalisiert Einstellungen eines eigenen Profils. -> (protocols, extra, fehlertext)."""
    raw = raw if isinstance(raw, dict) else {}
    protos = raw.get('protocols') if isinstance(raw.get('protocols'), dict) else {}
    protocols = {k: bool(protos.get(k)) for k in PROTOCOL_KEYS}
    if not any(protocols.values()):
        return None, None, 'Mindestens ein Protokoll muss aktiv sein.'
    extra = {}
    deny = raw.get('denysslreneg', 'ALL')
    if deny not in DENY_RENEG_VALUES:
        return None, None, 'Ungültiger Wert für "Renegotiation verweigern".'
    extra['denysslreneg'] = deny
    extra['sessreuse'] = 'ENABLED' if raw.get('sessreuse', True) else 'DISABLED'
    try:
        timeout = int(raw.get('sesstimeout', 120))
    except (TypeError, ValueError):
        return None, None, 'Session-Timeout muss eine Zahl sein.'
    if not SESSTIMEOUT_RANGE[0] <= timeout <= SESSTIMEOUT_RANGE[1]:
        return None, None, f'Session-Timeout muss zwischen {SESSTIMEOUT_RANGE[0]} und {SESSTIMEOUT_RANGE[1]} Sekunden liegen.'
    extra['sesstimeout'] = timeout
    if kind == 'frontend':
        extra['snienable'] = 'ENABLED' if raw.get('snienable') else 'DISABLED'
        if raw.get('hsts'):
            try:
                maxage = int(raw.get('hsts_maxage', 31536000))
            except (TypeError, ValueError):
                return None, None, 'HSTS max-age muss eine Zahl sein.'
            if not HSTS_MAXAGE_RANGE[0] <= maxage <= HSTS_MAXAGE_RANGE[1]:
                return None, None, f'HSTS max-age muss zwischen {HSTS_MAXAGE_RANGE[0]} und {HSTS_MAXAGE_RANGE[1]} Sekunden liegen.'
            extra['hsts'] = 'ENABLED'
            extra['maxage'] = maxage
        else:
            extra['hsts'] = 'DISABLED'
    return protocols, extra, None


# Vordefinierte Cipher-Gruppen des NetScaler (Auswahl; keine Loeschen-Anzeige). Die Appliance lehnt das Loeschen
# eingebauter Gruppen ohnehin ab. ANNAHME: Liste nicht vollstaendig.
PREDEFINED_GROUPS = {'ALL', 'DEFAULT', 'DEFAULT_BACKEND', 'HIGH', 'MEDIUM', 'LOW', 'FIPS', 'EXPORT', 'NULL', 'ECDSA',
                     'SECURE', 'SECURE_BACKEND', 'AES-GCM', 'AES', 'ECDHE', 'ECDHE-ECDSA', 'DHE', 'RC4', 'SSL3', 'TLS1',
                     'TLS1.1', 'TLS1.2', 'TLS1.3', 'DEFAULT_BACKEND_SUITES', 'SSL3-TLS1', 'TLS1-TLS11', 'TLS12-SHA256'}

# Felder, die in den Profil-Details als Einstellungen gezeigt werden (NITRO-Feldnamen, nur wenn geliefert).
PROFILE_SETTING_FIELDS = ['sslprofiletype', 'ssl3', 'tls1', 'tls11', 'tls12', 'tls13', 'denysslreneg', 'sessreuse',
                          'sesstimeout', 'snienable', 'hsts', 'maxage', 'includesubdomains', 'preload', 'ersa',
                          'dhekeyexchangewithpsk', 'strictsigdigestcheck', 'clientauth', 'serverauth', 'ocspstapling',
                          'tls13sessionticketsperauthcontext', 'dhcount', 'dh', 'dhfile', 'ersacount']


def catalog_problems():
    """Prueft die Namensregel: Revision 1 = <QUELLE>_<JAHR>, Revision N>=2 = <QUELLE>_<JAHR>_r<N>. Leere Liste = in Ordnung."""
    problems = []
    for name, p in CIPHER_GROUP_CATALOG.items():
        rev = p.get('revision')
        if not isinstance(rev, int) or rev < 1:
            problems.append(f'{name}: revision fehlt oder ungueltig')
            continue
        expected = f"{p['source']}_{p['year']}" + (f'_r{rev}' if rev > 1 else '')
        if name != expected:
            problems.append(f'{name}: erwartet {expected}')
    return problems


# ---------------------------------------------------------------------------
# Katalog-Bundle: CipherGroup + je ein Front-End- und Back-End-Profil mit empfohlenen Einstellungen
# ---------------------------------------------------------------------------
# ANNAHME (nicht verifiziert, vor dem Einsatz gegen BSI/NIST pruefen): Die Quellen nennen Themen (Protokolle,
# Renegotiation, Session-Wiederverwendung), keine fertigen NetScaler-Parameter. Die Werte sind eine Uebertragung:
# TLS 1.2/1.3, Client-initiierte Renegotiation aus (Front End) bzw. unsichere aus (Back End), Session-Reuse mit
# kurzem Timeout. SNI und HSTS bleiben aus, weil sie von den vServern/der Anwendung abhaengen.
BUNDLE_SESSION_TIMEOUT = 300
BUNDLE_DENY_RENEG = {'frontend': 'FRONTEND_CLIENT', 'backend': 'NONSECURE'}


def bundle_profile_name(key, kind):
    return f"{key}_{'BACKEND' if kind == 'backend' else 'FRONTEND'}"


# Zusaetzliche Haertung (NITRO-sslprofile-Felder), wird nach dem Anlegen einzeln gesetzt; schlaegt ein Feld fehl,
# wird es gemeldet und uebersprungen. ANNAHME: Feldnamen/Werte nicht an einer Appliance verifiziert.
# Bewusst NICHT gesetzt: includesubdomains/preload (betrifft ganze Domain), serverauth (braucht CA-Bindung am Back End),
# clientauth, ocspstapling (braucht OCSP-Responder pro Zertifikat).
BUNDLE_HARDENING = {
    'frontend': {'ersa': 'DISABLED', 'strictsigdigestcheck': 'ENABLED', 'dhekeyexchangewithpsk': 'NO'},
    'backend': {'strictsigdigestcheck': 'ENABLED'},
}
BUNDLE_HSTS_MAXAGE = 31536000


def bundle_settings(key, kind):
    """Einstellungen im Format von validate_profile_settings (Rohform)."""
    p = CIPHER_GROUP_CATALOG[key]
    raw = {'protocols': dict(p['protocols']), 'denysslreneg': BUNDLE_DENY_RENEG[kind], 'sessreuse': True,
           'sesstimeout': BUNDLE_SESSION_TIMEOUT}
    if kind == 'frontend':
        raw.update(snienable=False, hsts=True, hsts_maxage=BUNDLE_HSTS_MAXAGE)
    return raw


def bundle_profiles(key):
    """Vorschau fuer die Oberflaeche: [{'name', 'kind', 'settings': [(Feld, Wert)], 'curves': [...]}]."""
    p = CIPHER_GROUP_CATALOG[key]
    out = []
    for kind in ('frontend', 'backend'):
        raw = bundle_settings(key, kind)
        protocols, extra, error = validate_profile_settings(kind, raw)
        settings = [(k, 'ENABLED' if v else 'DISABLED') for k, v in protocols.items()] + [(k, str(v)) for k, v in extra.items()] + list(BUNDLE_HARDENING[kind].items())
        out.append({'name': bundle_profile_name(key, kind), 'kind': kind, 'settings': settings,
                    'curves': (p['curves'] + p['pqc_curves']) if kind == 'frontend' else []})
    return out
