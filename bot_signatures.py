"""
BOT-Signaturen: Abgleich mit der oeffentlichen Citrix-Mapping-Datei
(https://nsbotsignatures.s3.amazonaws.com/BotSignatureMapping.json - dieselbe Datei, die
NetScalers eigener Auto-Update-Mechanismus nutzt).

Format (Struktur laut Datei):
    {"CopyRight": "...", "Date": "YYYY/MM/DD HH:MM:SS",
     "BotSignatures": [{"release": "14.1", "build": 56.74, "version": 29,
                        "schema_version": 2, "file": "botsigs/sig-r14.1b56.74v29s2",
                        "digest": "botsigs/sig-r14.1b56.74v29s2.digest"}, ...]}
"""
import re

import requests

from firmware_match import select_for_firmware

BOT_MAPPING_URL = 'https://nsbotsignatures.s3.amazonaws.com/BotSignatureMapping.json'
BOT_SIGS_BASE_URL = 'https://nsbotsignatures.s3.amazonaws.com/'
REQUEST_TIMEOUT = 30


def fetch_bot_signature_mapping(mapping_url=BOT_MAPPING_URL):
    """Gibt (entries, mapping_date, None) oder (None, None, Fehlertext) zurueck."""
    try:
        response = requests.get(mapping_url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        data = response.json()
    except Exception as e:
        return None, None, f'Fehler beim Laden der BOT-Mapping-Datei: {e}'
    entries = []
    for item in (data.get('BotSignatures') or []) if isinstance(data, dict) else []:
        if not isinstance(item, dict) or not item.get('file'):
            continue
        try:
            version = int(item.get('version'))
        except (TypeError, ValueError):
            continue
        entries.append({
            'release': str(item.get('release', '')),
            'build': str(item.get('build', '')),
            'version': version,
            'schema_version': str(item.get('schema_version', '')),
            'file_url': BOT_SIGS_BASE_URL + str(item['file']).lstrip('/'),
            'digest_url': (BOT_SIGS_BASE_URL + str(item['digest']).lstrip('/')) if item.get('digest') else '',
        })
    if not entries:
        return None, None, 'BOT-Mapping-Datei geladen, aber ohne erkennbare Signatur-Einträge.'
    return entries, data.get('Date', ''), None


def pick_latest_entry(entries, ns_version):
    """Neuester zur Firmware passender Eintrag (siehe firmware_match.select_for_firmware)."""
    return select_for_firmware(entries, ns_version)[0]


MAX_SIGNATURE_BYTES = 50 * 1024 * 1024


def download_signature_file(url):
    """Laedt die Signaturdatei (Rohbytes, wird nicht interpretiert). Gibt (bytes, None) oder (None, Fehlertext)."""
    if not url.startswith('https://'):
        return None, 'Nur https-URLs sind erlaubt.'
    try:
        response = requests.get(url, timeout=60)
        response.raise_for_status()
    except Exception as e:
        return None, f'Fehler beim Herunterladen der Signaturdatei: {e}'
    if not response.content:
        return None, 'Die heruntergeladene Signaturdatei ist leer.'
    if len(response.content) > MAX_SIGNATURE_BYTES:
        return None, 'Die Signaturdatei ist unerwartet groß.'
    return response.content, None


MIRROR_PATH_RE = re.compile(r'^(BotSignatureMapping\.json|botsigs/[A-Za-z0-9_.\-]+)$')


def fetch_public_file(subpath):
    """
    Holt eine der oeffentlichen Citrix-Dateien (Mapping-Datei bzw. botsigs/<Datei>) fuer den
    Spiegel-Endpunkt. Nur Pfade, die MIRROR_PATH_RE erfuellen. Gibt (bytes, status, None) oder
    (None, status, Fehlertext) zurueck.
    """
    if not MIRROR_PATH_RE.match(subpath or ''):
        return None, 404, 'Nicht erlaubt.'
    try:
        response = requests.get(BOT_SIGS_BASE_URL + subpath, timeout=60)
    except Exception as e:
        return None, 502, f'Fehler beim Laden von Citrix: {e}'
    if response.status_code == 404:
        return None, 404, 'Nicht gefunden.'
    if not response.ok:
        return None, 502, f'Citrix antwortete mit HTTP {response.status_code}.'
    if len(response.content) > MAX_SIGNATURE_BYTES:
        return None, 502, 'Datei unerwartet groß.'
    return response.content, 200, None
