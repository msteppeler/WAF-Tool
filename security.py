"""
Sicherheits-Bausteine der Flask-App (keine NetScaler-/UI-Logik):

  load_secret_key()        SECRET_KEY aus der Umgebung, sonst ein zufaelliger, dauerhaft neben der
                           Datenbank abgelegter Schluessel (Datei .secret_key, Rechte 0600). Kein
                           festverdrahteter Platzhalter im Quellcode mehr.
  ServerSideSessionInterface
                           Die Sitzung (u.a. der NITRO-Token) liegt im Speicher des Servers; im Browser-
                           Cookie steht nur eine zufaellige, signierte Sitzungs-ID. Der NITRO-Token ist
                           damit weder im Cookie lesbar noch wandert er bei jeder Anfrage durchs Netz.
                           Der Speicher gehoert EINEM Prozess: gunicorn mit --workers 1 (Threads sind ok).
"""
import os
import secrets
import threading
import time

from flask.sessions import SessionInterface, SessionMixin
from itsdangerous import BadSignature, URLSafeSerializer
from werkzeug.datastructures import CallbackDict

_FALSE = {"0", "false", "no", "off", "nein"}


def env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() not in _FALSE


def load_secret_key(db_path):
    """SECRET_KEY aus der Umgebung; sonst zufaelliger Schluessel, der neben der DB gespeichert wird,
    damit Anmeldungen einen Neustart ueberstehen. Ist der Ordner nicht beschreibbar, gilt ein nur im
    Speicher gehaltener Zufallsschluessel (Anmeldungen enden dann beim Neustart)."""
    env_value = (os.environ.get("SECRET_KEY") or "").strip()
    if env_value:
        return env_value
    key_file = os.path.join(os.path.dirname(os.path.abspath(db_path)), ".secret_key")
    try:
        os.makedirs(os.path.dirname(key_file), exist_ok=True)
        try:
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            with open(key_file, "r", encoding="utf-8") as handle:
                existing = handle.read().strip()
            if existing:
                return existing
            raise OSError("leere Schluesseldatei")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(secrets.token_hex(32))
        with open(key_file, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError as exc:
        print(f"WARNUNG: SECRET_KEY nicht gesetzt und {key_file} nicht nutzbar ({exc}); "
              "verwende einen Zufallsschluessel nur fuer diesen Prozess.")
        return secrets.token_hex(32)


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, data=None, sid=None):
        def on_update(_):
            self.modified = True
        super().__init__(data or {}, on_update)
        self.sid = sid
        self.modified = False
        self.rotate = False

    def rotate_id(self):
        """Neue Sitzungs-ID beim naechsten Speichern (nach dem Login: Schutz vor Session Fixation)."""
        self.rotate = True
        self.modified = True


class ServerSideSessionInterface(SessionInterface):
    cookie_salt = "waf-monitor-session"
    max_sessions = 1000

    def __init__(self, lifetime_seconds=8 * 3600):
        self.lifetime = lifetime_seconds
        self._store = {}              # sid -> (daten, ablaufzeit)
        self._lock = threading.Lock()

    def _serializer(self, app):
        return URLSafeSerializer(app.secret_key, salt=self.cookie_salt)

    def _purge(self, now):
        for sid in [s for s, (_, exp) in self._store.items() if exp <= now]:
            del self._store[sid]
        # Obergrenze: aelteste Sitzungen zuerst verwerfen
        if len(self._store) > self.max_sessions:
            for sid, _ in sorted(self._store.items(), key=lambda item: item[1][1])[:len(self._store) - self.max_sessions]:
                del self._store[sid]

    def open_session(self, app, request):
        raw = request.cookies.get(self.get_cookie_name(app))
        if raw:
            try:
                sid = self._serializer(app).loads(raw)
            except BadSignature:
                sid = None
            if sid:
                with self._lock:
                    entry = self._store.get(sid)
                    if entry and entry[1] > time.time():
                        return ServerSession(dict(entry[0]), sid=sid)
        return ServerSession()

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        domain = self.get_cookie_domain(app)
        path = self.get_cookie_path(app)
        now = time.time()
        with self._lock:
            self._purge(now)
            if not session:
                if session.sid:
                    self._store.pop(session.sid, None)
                if session.modified or session.sid:
                    response.delete_cookie(name, domain=domain, path=path)
                return
            if session.rotate and session.sid:
                self._store.pop(session.sid, None)
                session.sid = None
            if session.sid is None:
                session.sid = secrets.token_urlsafe(32)
            self._store[session.sid] = (dict(session), now + self.lifetime)   # gleitendes Ablaufen
        response.set_cookie(
            name, self._serializer(app).dumps(session.sid), httponly=True,
            secure=self.get_cookie_secure(app), samesite=self.get_cookie_samesite(app),
            domain=domain, path=path)
        response.vary.add("Cookie")
