"""
Zaehler (Policies/Profile) fuer das Navigationsmenue - fuer BEIDE Module
(WAF und BOT) auf jeder Seite, nicht nur fuer das gerade aktive.

Die Zaehler kosten vier NITRO-Aufrufe, daher werden sie pro Sitzung kurz
zwischengespeichert. Jede schreibende Aktion (POST) verwirft den Cache, damit
neu angelegte Objekte sofort im Menue erscheinen.
"""
import time

from nitro import get_waf_policies, get_waf_profiles, get_bot_policies, get_bot_profiles
from bot_routes import is_default_bot_profile

CACHE_TTL_SECONDS = 30
_cache = {}


def _key(nsip, token):
    return (nsip, token)


def invalidate_nav_counts(nsip, token):
    _cache.pop(_key(nsip, token), None)


def get_nav_counts(nsip, token, waf_default_names):
    """
    Liefert {'waf': {'policies', 'default', 'custom'}, 'bot': {...}}.
    Fehlgeschlagene Abfragen ergeben 0 (z.B. Bot Management nicht lizenziert).
    """
    now = time.time()
    cached = _cache.get(_key(nsip, token))
    if cached and now - cached[0] < CACHE_TTL_SECONDS:
        return cached[1]

    waf_profiles = [p for p in get_waf_profiles(nsip, token) if p.get('name')]
    bot_profiles = [p for p in get_bot_profiles(nsip, token) if p.get('name')]
    waf_default = sum(1 for p in waf_profiles if p['name'] in waf_default_names)
    bot_default = sum(1 for p in bot_profiles if is_default_bot_profile(p))
    counts = {
        'waf': {
            'policies': len(get_waf_policies(nsip, token)),
            'default': waf_default,
            'custom': len(waf_profiles) - waf_default,
        },
        'bot': {
            'policies': len(get_bot_policies(nsip, token)),
            'default': bot_default,
            'custom': len(bot_profiles) - bot_default,
        },
    }
    for stale in [k for k, (ts, _) in _cache.items() if now - ts >= CACHE_TTL_SECONDS]:
        _cache.pop(stale, None)
    _cache[_key(nsip, token)] = (now, counts)
    return counts
