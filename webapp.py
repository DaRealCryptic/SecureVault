"""WSGI web UI for SecureVault."""

from __future__ import annotations

from html import escape
from http import HTTPStatus
from http.cookies import SimpleCookie
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, quote

from vault import VaultError, VaultStore

CRT_STYLE = """
<style>
:root {
  color-scheme: dark;
}
body {
  margin: 0;
  min-height: 100vh;
  background: radial-gradient(circle at center, rgba(0, 50, 0, 0.35) 0%, #000 70%);
  color: #6eff6e;
  font-family: "Courier New", Courier, monospace;
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 2rem;
  text-shadow: 0 0 4px rgba(80, 255, 80, 0.8);
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  pointer-events: none;
  background: repeating-linear-gradient(
    to bottom,
    rgba(0, 0, 0, 0.05),
    rgba(0, 0, 0, 0.05) 1px,
    rgba(0, 255, 0, 0.08) 1px,
    rgba(0, 0, 0, 0.05) 2px
  );
  opacity: 0.45;
  mix-blend-mode: screen;
}
body::after {
  content: "";
  position: fixed;
  inset: 0;
  pointer-events: none;
  background: radial-gradient(circle, rgba(80, 255, 80, 0.2), transparent 65%);
  animation: crtPulse 7s infinite;
  opacity: 0.25;
}
@keyframes crtPulse {
  0%, 100% { opacity: 0.22; }
  50% { opacity: 0.32; }
}
.container {
  width: min(900px, 90vw);
  padding: 2.5rem;
  background: rgba(0, 20, 0, 0.82);
  border: 2px solid rgba(110, 255, 110, 0.65);
  border-radius: 6px;
  box-shadow: 0 0 18px rgba(80, 255, 80, 0.25), inset 0 0 12px rgba(0, 120, 0, 0.35);
  position: relative;
  backdrop-filter: blur(2px);
}
.container::after {
  content: "";
  position: absolute;
  inset: -2px;
  border: 1px solid rgba(110, 255, 110, 0.25);
  pointer-events: none;
}
h1 {
  margin-top: 0;
  letter-spacing: 2px;
  text-transform: uppercase;
  animation: crtFlicker 2s infinite;
}
@keyframes crtFlicker {
  0%, 100% { opacity: 1; }
  92% { opacity: 0.85; }
  96% { opacity: 1; }
}
h2 {
  margin-top: 2rem;
  letter-spacing: 1px;
}
a {
  color: #9cff9c;
  text-decoration: none;
  border-bottom: 1px dotted rgba(156, 255, 156, 0.6);
}
a:hover {
  color: #c9ffc9;
  text-shadow: 0 0 6px rgba(156, 255, 156, 0.7);
}
table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 1rem;
}
th, td {
  border-bottom: 1px solid rgba(110, 255, 110, 0.2);
  padding: 0.6rem;
  text-align: left;
}
tr:hover td {
  background: rgba(80, 200, 80, 0.08);
}
button, input[type="text"], input[type="password"], textarea {
  background: rgba(0, 30, 0, 0.8);
  color: #c5ffc5;
  border: 1px solid rgba(110, 255, 110, 0.5);
  border-radius: 3px;
  padding: 0.55rem 0.7rem;
  font-family: inherit;
  font-size: 0.95rem;
  box-shadow: inset 0 0 6px rgba(0, 80, 0, 0.6);
}
button {
  cursor: pointer;
  transition: transform 0.1s ease-in-out, box-shadow 0.2s ease-in-out;
}
button:hover {
  transform: translateY(-1px);
  box-shadow: 0 0 10px rgba(110, 255, 110, 0.45);
}
textarea {
  width: 100%;
  resize: vertical;
}
form {
  margin-top: 1rem;
}
form.inline {
  display: inline;
}
.message {
  padding: 0.6rem 0.9rem;
  background: rgba(0, 60, 0, 0.6);
  border: 1px solid rgba(110, 255, 110, 0.5);
  border-radius: 4px;
  margin-bottom: 1.5rem;
  display: inline-block;
}
.message.error {
  border-color: rgba(255, 110, 110, 0.6);
  color: #ff8080;
  background: rgba(60, 0, 0, 0.35);
  text-shadow: 0 0 6px rgba(255, 80, 80, 0.6);
}
.top-actions {
  display: flex;
  justify-content: flex-end;
}
.link-back {
  display: inline-block;
  margin-bottom: 1rem;
}
pre {
  background: rgba(0, 40, 0, 0.45);
  padding: 1rem;
  border: 1px solid rgba(110, 255, 110, 0.3);
  border-radius: 4px;
  white-space: pre-wrap;
  word-break: break-word;
}
.empty {
  opacity: 0.7;
  font-style: italic;
}
::selection {
  background: rgba(110, 255, 110, 0.5);
  color: #001500;
}
</style>
"""


class WebVaultApp:
    """Minimal WSGI app that exposes a web UI for the vault."""

    def __init__(self, store_path: str) -> None:
        self.store_path = store_path
        self.sessions: Dict[str, bytes] = {}

    def __call__(self, environ, start_response):  # type: ignore[override]
        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET").upper()

        if path == "/init":
            if method == "GET":
                return self._render_init(start_response, None)
            if method == "POST":
                return self._handle_init(environ, start_response)
            return self._method_not_allowed(start_response, ["GET", "POST"])

        has_vault = self._vault_exists()
        if not has_vault:
            return self._redirect(start_response, "/init")

        if path == "/login":
            if method == "GET":
                return self._render_login(start_response, message=None)
            if method == "POST":
                return self._handle_login(environ, start_response)
            return self._method_not_allowed(start_response, ["GET", "POST"])

        if path == "/logout" and method == "POST":
            return self._handle_logout(environ, start_response)

        session = self._get_session(environ)
        if session is None:
            return self._redirect(start_response, "/login")

        session_id, master_key = session
        try:
            store = VaultStore.load(self.store_path)
            store.validate_master_key(master_key)
        except VaultError:
            self.sessions.pop(session_id, None)
            return self._redirect(start_response, "/login?msg=Session expired")

        if path == "/" and method == "GET":
            return self._render_dashboard(start_response, store, session_id, master_key, environ)
        if path == "/view" and method == "GET":
            return self._render_view(environ, start_response, store, master_key)
        if path == "/create" and method == "POST":
            return self._handle_create(environ, start_response, store, master_key)
        if path == "/update" and method == "POST":
            return self._handle_update(environ, start_response, store, master_key)
        if path == "/delete" and method == "POST":
            return self._handle_delete(environ, start_response, store)
        if path == "/password":
            if method == "GET":
                return self._render_password(start_response, message=None)
            if method == "POST":
                return self._handle_password(environ, start_response, store, session_id)
            return self._method_not_allowed(start_response, ["GET", "POST"])

        return self._not_found(start_response)

    # --- session helpers -------------------------------------------------
    def _get_session(self, environ) -> Optional[Tuple[str, bytes]]:
        cookie_header = environ.get("HTTP_COOKIE")
        if not cookie_header:
            return None
        cookie = SimpleCookie()
        cookie.load(cookie_header)
        morsel = cookie.get("session_id")
        if not morsel:
            return None
        session_id = morsel.value
        master_key = self.sessions.get(session_id)
        if master_key is None:
            return None
        return session_id, master_key

    def _vault_exists(self) -> bool:
        try:
            VaultStore.load(self.store_path)
            return True
        except VaultError:
            return False

    # --- response helpers -----------------------------------------------
    def _wrap_page(self, title: str, inner_html: str, *, message: Optional[str] = None, message_class: str = "message") -> str:
        safe_title = escape(title)
        alert = ""
        if message:
            alert = f'<p class="{message_class}">{escape(message)}</p>'
        return (
            "<!DOCTYPE html>\n"
            "<html lang=\"en\">\n"
            "<head>\n"
            "<meta charset=\"utf-8\">\n"
            f"<title>{safe_title}</title>\n"
            f"{CRT_STYLE}\n"
            "</head>\n"
            "<body>\n"
            "<div class=\"container\">\n"
            f"<h1>{safe_title}</h1>\n"
            f"{alert}\n"
            f"{inner_html}\n"
            "</div>\n"
            "</body>\n"
            "</html>"
        )

    def _respond_html(self, start_response, status: HTTPStatus, body: str):
        headers = [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Length", str(len(body.encode("utf-8")))),
        ]
        start_response(f"{status.value} {status.phrase}", headers)
        return [body.encode("utf-8")]

    def _redirect(self, start_response, target: str):
        start_response(
            f"{HTTPStatus.SEE_OTHER.value} {HTTPStatus.SEE_OTHER.phrase}",
            [("Location", target)],
        )
        return [b""]

    def _not_found(self, start_response):
        return self._respond_html(start_response, HTTPStatus.NOT_FOUND, "<h1>404 Not Found</h1>")

    def _method_not_allowed(self, start_response, methods):
        headers = [
            ("Allow", ", ".join(methods)),
            ("Content-Type", "text/plain; charset=utf-8"),
        ]
        start_response(f"{HTTPStatus.METHOD_NOT_ALLOWED.value} {HTTPStatus.METHOD_NOT_ALLOWED.phrase}", headers)
        return [b"Method not allowed"]

    # --- initialization --------------------------------------------------
    def _render_init(self, start_response, message: Optional[str]):
        content = (
            "<p>This vault has not been initialized yet. Set a master password to begin.</p>"
            "<form method=\"post\">"
            "<label>Password<br><input type=\"password\" name=\"password\" required></label><br><br>"
            "<label>Confirm Password<br><input type=\"password\" name=\"confirm\" required></label><br><br>"
            "<button type=\"submit\">Initialize Vault</button>"
            "</form>"
        )
        msg_class = "message error" if message else "message"
        page = self._wrap_page("SecureVault Setup", content, message=message, message_class=msg_class)
        return self._respond_html(start_response, HTTPStatus.OK, page)

    def _handle_init(self, environ, start_response):
        form = self._parse_form(environ)
        password = form.get("password", "")
        confirm = form.get("confirm", "")
        if not password or not confirm:
            return self._render_init(start_response, "Both password fields are required.")
        if password != confirm:
            return self._render_init(start_response, "Passwords do not match.")
        try:
            VaultStore.init_new(self.store_path, password)
        except VaultError as exc:
            return self._render_init(start_response, str(exc))
        return self._redirect(start_response, "/login?msg=Vault+initialized.+Log+in.")

    # --- login/logout ---------------------------------------------------
    def _render_login(self, start_response, message: Optional[str]):
        content = (
            "<form method=\"post\">"
            "<label>Password<br><input type=\"password\" name=\"password\" autofocus required></label><br><br>"
            "<button type=\"submit\">Unlock</button>"
            "</form>"
        )
        msg_class = "message error" if message else "message"
        page = self._wrap_page("SecureVault Login", content, message=message, message_class=msg_class)
        return self._respond_html(start_response, HTTPStatus.OK, page)

    def _handle_login(self, environ, start_response):
        form = self._parse_form(environ)
        password = form.get("password", "")
        try:
            store = VaultStore.load(self.store_path)
            master_key = store.verify_password(password)
        except VaultError as exc:
            return self._render_login(start_response, message=str(exc))

        session_id = uuid4_hex()
        self.sessions[session_id] = master_key
        headers = [
            ("Location", "/"),
            ("Set-Cookie", f"session_id={session_id}; Path=/; HttpOnly"),
        ]
        start_response(f"{HTTPStatus.SEE_OTHER.value} {HTTPStatus.SEE_OTHER.phrase}", headers)
        return [b""]

    def _handle_logout(self, environ, start_response):
        session = self._get_session(environ)
        if session:
            session_id, _ = session
            self.sessions.pop(session_id, None)
        headers = [
            ("Location", "/login"),
            ("Set-Cookie", "session_id=; Path=/; HttpOnly; Max-Age=0"),
        ]
        start_response(f"{HTTPStatus.SEE_OTHER.value} {HTTPStatus.SEE_OTHER.phrase}", headers)
        return [b""]

    # --- dashboard / CRUD -----------------------------------------------
    def _render_dashboard(self, start_response, store: VaultStore, session_id: str, master_key: bytes, environ):
        query = parse_qs(environ.get("QUERY_STRING", ""))
        raw_message = query.get("msg", [""])[0]
        message = raw_message.strip() if raw_message else None

        rows = []
        for alias, meta in store.list_aliases():
            alias_display = escape(alias)
            alias_attr = escape(alias, quote=True)
            created_value = meta.get("created_at") or "unknown"
            updated_value = meta.get("updated_at")
            created_display = escape(created_value)
            updated_display = escape(updated_value) if updated_value else "-"
            alias_url = quote(alias)
            rows.append(
                "<tr>"
                f"<td>{alias_display}</td>"
                f"<td>{created_display}</td>"
                f"<td>{updated_display}</td>"
                f"<td><a href='/view?alias={alias_url}'>View</a></td>"
                "<td>"
                "<form class='inline' method='post' action='/delete'>"
                f"<input type='hidden' name='alias' value='{alias_attr}'>"
                "<button type='submit'>Delete</button>"
                "</form>"
                "</td>"
                "</tr>"
            )

        if rows:
            records_html = (
                "<table>"
                "<tr><th>Alias</th><th>Created</th><th>Updated</th><th></th><th></th></tr>"
                + "".join(rows)
                + "</table>"
            )
        else:
            records_html = "<p class='empty'>No records stored yet.</p>"

        content = (
            "<div class='top-actions'>"
            "<form class='inline' method='post' action='/logout'><button type='submit'>Log out</button></form>"
            "</div>"
            "<p><a href='/password'>Change master password</a></p>"
            "<h2>Stored Secrets</h2>"
            f"{records_html}"
            "<h2>Add Secret</h2>"
            "<form method='post' action='/create'>"
            "<label>Alias<br><input type='text' name='alias' required></label><br><br>"
            "<label>Secret<br><textarea name='data' rows='4' required></textarea></label><br><br>"
            "<button type='submit'>Save</button>"
            "</form>"
        )
        page = self._wrap_page("SecureVault", content, message=message)
        return self._respond_html(start_response, HTTPStatus.OK, page)

    def _render_view(self, environ, start_response, store: VaultStore, master_key: bytes):
        query = parse_qs(environ.get("QUERY_STRING", ""))
        alias = query.get("alias", [""])[0]
        if not alias:
            return self._redirect(start_response, "/?msg=Missing+alias")

        try:
            plaintext = store.read_record(alias, master_key)
        except VaultError as exc:
            return self._redirect(start_response, f"/?msg={quote(str(exc))}")

        alias_display = escape(alias)
        alias_attr = escape(alias, quote=True)
        plaintext_display = escape(plaintext)
        textarea_value = escape(plaintext, quote=True)
        content = (
            "<a class='link-back' href='/'>&larr; Back to list</a>"
            f"<h2>{alias_display}</h2>"
            f"<pre>{plaintext_display}</pre>"
            "<h2>Update Secret</h2>"
            "<form method='post' action='/update'>"
            f"<input type='hidden' name='alias' value='{alias_attr}'>"
            f"<textarea name='data' rows='8' required>{textarea_value}</textarea><br><br>"
            "<button type='submit'>Update</button>"
            "</form>"
        )
        page = self._wrap_page(f"Secret: {alias}", content)
        return self._respond_html(start_response, HTTPStatus.OK, page)

    def _handle_create(self, environ, start_response, store: VaultStore, master_key: bytes):
        form = self._parse_form(environ)
        alias = form.get("alias", "").strip()
        data = form.get("data", "")
        if not alias or not data:
            return self._redirect(start_response, "/?msg=Alias+and+data+required")
        try:
            store.create_record(alias, data, master_key)
        except VaultError as exc:
            return self._redirect(start_response, f"/?msg={quote(str(exc))}")
        return self._redirect(start_response, "/?msg=Secret+stored")

    def _handle_update(self, environ, start_response, store: VaultStore, master_key: bytes):
        form = self._parse_form(environ)
        alias = form.get("alias", "").strip()
        data = form.get("data", "")
        if not alias or not data:
            return self._redirect(start_response, "/?msg=Alias+and+data+required")
        try:
            store.update_record(alias, data, master_key)
        except VaultError as exc:
            return self._redirect(start_response, f"/?msg={quote(str(exc))}")
        return self._redirect(start_response, f"/view?alias={quote(alias)}")

    def _handle_delete(self, environ, start_response, store: VaultStore):
        form = self._parse_form(environ)
        alias = form.get("alias", "").strip()
        if not alias:
            return self._redirect(start_response, "/?msg=Alias+required")
        try:
            store.delete_record(alias)
        except VaultError as exc:
            return self._redirect(start_response, f"/?msg={quote(str(exc))}")
        return self._redirect(start_response, "/?msg=Secret+deleted")

    def _render_password(self, start_response, message: Optional[str], *, error: bool = False):
        content = (
            "<form method='post'>"
            "<label>Current password<br><input type='password' name='current' required></label><br><br>"
            "<label>New password<br><input type='password' name='new' required></label><br><br>"
            "<label>Confirm new password<br><input type='password' name='confirm' required></label><br><br>"
            "<button type='submit'>Update password</button>"
            "</form>"
            "<p><a href='/'>Back to dashboard</a></p>"
        )
        msg_class = "message error" if error and message else "message"
        page = self._wrap_page("Change Master Password", content, message=message, message_class=msg_class)
        return self._respond_html(start_response, HTTPStatus.OK, page)

    def _handle_password(self, environ, start_response, store: VaultStore, session_id: str):
        form = self._parse_form(environ)
        current = form.get("current", "")
        new_password = form.get("new", "")
        confirm = form.get("confirm", "")
        if not current or not new_password or not confirm:
            return self._render_password(start_response, "All fields are required.", error=True)
        if new_password != confirm:
            return self._render_password(start_response, "New passwords do not match.", error=True)
        try:
            store.change_password(current, new_password)
        except VaultError as exc:
            return self._render_password(start_response, str(exc), error=True)

        try:
            refreshed_store = VaultStore.load(self.store_path)
            new_master_key = refreshed_store.verify_password(new_password)
        except VaultError:
            # If verification fails, force re-login.
            self.sessions.pop(session_id, None)
            return self._redirect(start_response, "/login?msg=Re-authenticate+after+password+change")

        self.sessions[session_id] = new_master_key
        return self._redirect(start_response, "/?msg=Password+updated")

    # --- utilities ------------------------------------------------------
    def _parse_form(self, environ) -> Dict[str, str]:
        try:
            size = int(environ.get("CONTENT_LENGTH", "0") or "0")
        except ValueError:
            size = 0
        body = environ["wsgi.input"].read(size).decode("utf-8") if size > 0 else ""
        parsed = parse_qs(body, keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items()}


def uuid4_hex() -> str:
    import uuid

    return uuid.uuid4().hex
