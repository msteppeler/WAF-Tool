"""
Auswahl der zur NetScaler-Firmware passenden Signaturdatei (WAF und BOT).

Beide Citrix-Mapping-Dateien (WAF: SignaturesMapping.xml, BOT: BotSignatureMapping.json)
enthalten je Eintrag Release (z.B. "13.1", "14.1"), Build, Signatur-Version und Schema-Version.
Eine Datei fuer Release 14.1 gehoert nicht auf eine 13.1-Appliance (anderes Schema) - deshalb
wird NICHT einfach der global neueste Eintrag genommen, sondern der neueste fuer die Firmware.
"""


def num_tuple(value):
    """'56.74' / 56.74 / '60.73.nc' -> (56, 74); nicht numerische Reste werden ignoriert."""
    parts = []
    for part in str(value).split('.'):
        if part.isdigit():
            parts.append(int(part))
        else:
            break
    return tuple(parts)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _sort_key(entry):
    return (_int(entry.get('version')), _int(entry.get('schema_version')), num_tuple(entry.get('build', '')))


def select_for_firmware(entries, ns_version):
    """
    Waehlt den neuesten Mapping-Eintrag, der zur Firmware passt.
    ns_version: z.B. "14.1.60.73" (siehe nitro.get_ns_version) oder None.

    Gibt (entry, info) zurueck. info = {"ns_release": "14.1" | None, "note": None | "fallback_release"
    | "unknown_firmware" | "no_release_match", "used_release": "<Release des gewaehlten Eintrags>"}.
      - Normalfall: gleicher Release, Build <= NetScaler-Build, hoechste Version (dann Schema).
      - Gibt es fuer den Release keinen Eintrag (z.B. neue Firmware 15.1, Citrix hat noch keine
        Datei): neuester Eintrag des naechstniedrigeren Releases ("fallback_release").
      - Firmware unbekannt: global neuester Eintrag ("unknown_firmware").
    """
    if not entries:
        return None, {'ns_release': None, 'note': None, 'used_release': None}
    ns = num_tuple(ns_version) if ns_version else ()
    if len(ns) < 2:
        best = max(entries, key=_sort_key)
        return best, {'ns_release': None, 'note': 'unknown_firmware', 'used_release': best.get('release')}

    ns_release = (ns[0], ns[1])
    ns_release_str = f'{ns[0]}.{ns[1]}'
    ns_build = ns[2:]
    same = [e for e in entries if num_tuple(e.get('release', ''))[:2] == ns_release]
    if same:
        fitting = [e for e in same if not ns_build or num_tuple(e.get('build', '')) <= ns_build]
        best = max(fitting or same, key=_sort_key)
        return best, {'ns_release': ns_release_str, 'note': None, 'used_release': best.get('release')}

    lower = [e for e in entries if 2 <= len(num_tuple(e.get('release', ''))) and num_tuple(e['release'])[:2] < ns_release]
    if lower:
        used = max(num_tuple(e['release'])[:2] for e in lower)
        best = max((e for e in lower if num_tuple(e['release'])[:2] == used), key=_sort_key)
        return best, {'ns_release': ns_release_str, 'note': 'fallback_release', 'used_release': best.get('release')}

    best = max(entries, key=_sort_key)
    return best, {'ns_release': ns_release_str, 'note': 'no_release_match', 'used_release': best.get('release')}


def firmware_note_text(info):
    """Kurzer deutscher Hinweis fuer die Oberflaeche (leer im Normalfall)."""
    note = info.get('note')
    if note == 'fallback_release':
        return (f'Für Firmware {info["ns_release"]} gibt es noch keine eigene Signaturdatei – '
                f'verwendet wird die neueste für Release {info["used_release"]}.')
    if note == 'unknown_firmware':
        return 'Die Firmware-Version des NetScalers ist unbekannt – es wird die global neueste Signaturdatei verwendet.'
    if note == 'no_release_match':
        return (f'Für Firmware {info["ns_release"]} und niedriger gibt es keine Signaturdatei – '
                f'verwendet wird die neueste (Release {info["used_release"]}).')
    return ''
