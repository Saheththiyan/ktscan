"""Uploads, against a stand-in for the hub and against the real one, which needs Django (server/requirements.txt)."""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

from ktscan import hub
from ktscan.issues import make
from test_core import serve  # noqa: F401
from test_ui import wait_for, window  # noqa: F401

MANAGE = str(Path(__file__).parents[1] / "server/manage.py")
TOKEN = "ktscan_" + "x" * 43
PNG = b"\x89PNG\r\n\x1a\nnot really a picture"


class Refusing(BaseHTTPRequestHandler):
    status, answer, seen = 200, b"<html>", []

    def do_GET(self):
        self.seen.append((self.command, self.path, self.headers["Authorization"]))
        self.send_response(self.status)
        self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", str(len(self.answer)))
        self.end_headers()
        self.wfile.write(self.answer)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def test_address_and_token():
    assert hub.parse_server(" ktscan.example.com/hub/ ") == "https://ktscan.example.com/hub"
    assert hub.parse_server("http://localhost:8765") == "http://localhost:8765"
    for bad in ("", "http://ktscan.example.com", "http://localhost.example.com", "ftp://x", "https://a:b@x.example"):
        with pytest.raises(ValueError):
            hub.parse_server(bad)
    assert hub.parse_token(f" {TOKEN}\n") == TOKEN
    for bad in ("", "secret", TOKEN + "\nX: y", TOKEN + "é"):
        with pytest.raises(ValueError):
            hub.parse_token(bad)


def test_failures_are_explained(serve, monkeypatch):  # noqa: F811
    server = serve(Refusing).rstrip("/")
    for status, text in ((200, "does not answer like"), (302, "does not answer like"), (404, "does not answer like"),
                         (401, "did not accept the token"), (413, "too large"), (400, "could not read")):
        monkeypatch.setattr(Refusing, "status", status)
        monkeypatch.setattr(Refusing, "seen", [])
        with pytest.raises(hub.HubError, match=text):
            hub.upload(server, TOKEN, "{}")
        # The report is sent only after the token was accepted, and never to where a redirect points.
        assert Refusing.seen == [("GET", "/upload/", f"Bearer {TOKEN}")]
    with pytest.raises(hub.HubError, match="cannot be reached"):
        hub.check("http://127.0.0.1:1", TOKEN)
    monkeypatch.setattr(hub, "MAX_UPLOAD", 1)
    with pytest.raises(hub.HubError, match="too large to upload"):
        hub.upload(server, TOKEN, "{}")


def test_a_certificate_is_trusted_only_if_the_system_does(serve, tmp_path, monkeypatch):  # noqa: F811
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=x",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
                    "-keyout", tmp_path / "k", "-out", tmp_path / "c"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "c", tmp_path / "k")
    monkeypatch.setattr(Refusing, "answer", b'{"user": "ann"}')
    server = serve(Refusing, context).rstrip("/")
    with pytest.raises(hub.HubError, match="may not trust its certificate"):
        hub.check(server, TOKEN)
    monkeypatch.setattr(hub, "CERTIFICATES", str(tmp_path / "c"))
    assert hub.check(server, TOKEN) == "ann"


@pytest.fixture
def real_hub(tmp_path):
    """A running hub with an account for ann. Yields its address, a token, and a way to run code in it."""
    pytest.importorskip("django")
    env = os.environ | {"KTSCAN_HUB_DATA": str(tmp_path / "hub"), "KTSCAN_HUB_DEV": "1"}

    def run(code):
        return subprocess.run([sys.executable, MANAGE, "shell", "-v0", "-c", code], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()
    subprocess.run([sys.executable, MANAGE, "migrate", "-v0"], env=env, check=True)
    token = run("from django.contrib.auth.models import User; from hub.models import Token; "
                "print(Token.issue(User.objects.create_user('ann'), 'laptop'))")
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    address = f"127.0.0.1:{port}"
    server = subprocess.Popen([sys.executable, MANAGE, "runserver", "--noreload", address], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def answers():
        with socket.socket() as probe:
            return probe.connect_ex(("127.0.0.1", port)) == 0
    try:
        wait_for(answers, 30)
        yield f"http://{address}", token, run
    finally:
        server.terminate()
        server.wait()


def test_upload_from_the_window_to_a_real_hub(window, real_hub):  # noqa: F811
    server, token, run = real_hub
    db, history, settings = window.db, window.history, window.preferences
    scan_id = db.new_scan("https://a.example/")
    finding = make("banner", "https://a.example/", "Server: x", "test")
    db.add_finding(scan_id, finding)
    db.add_screenshot(scan_id, finding, PNG)
    db.move([scan_id], [], db.add_folder("2026", db.add_folder("Client")))
    window.go("history")

    def upload():
        next(item for item in history._items() if item.text(0) == "https://a.example/").setSelected(True)
        history.upload_button.click()
        wait_for(lambda: not history.uploading)
        return history.upload_note.text()
    window._load_history()
    next(item for item in history._items() if item.text(0) == "https://a.example/").setSelected(True)
    assert not history.upload_button.isEnabled()  # it is still running
    db.set_status(scan_id, "done")
    window._load_history()
    assert "address of your hub" in upload() and not db.scan(scan_id)["uploaded_at"]

    settings.hub_server.setText(server)
    settings.hub_token.setText(TOKEN)
    settings.hub_test.click()
    wait_for(settings.hub_test.isEnabled)
    assert "did not accept the token" in settings.hub_note.text()
    settings.hub_token.setText(token)
    settings.hub_test.click()
    wait_for(settings.hub_test.isEnabled)
    assert settings.hub_note.text() == "Connected. Reports will be uploaded as ann."

    assert upload() == "Uploaded." and re.fullmatch(server + r"/reports/\d+/", history.address)
    assert db.scan(scan_id)["uploaded_at"] and not history.show_button.isHidden()
    run("from hub.models import Issue; Issue.objects.update(note='Agreed')")
    address = history.address
    db.set_vector(db.findings(scan_id)[0]["id"], "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert upload() == "Uploaded." and history.address == address
    saved = json.loads(run("import json; from hub.models import Issue; i = Issue.objects.get(); print(json.dumps("
                           "[i.note, i.score, i.report.folder, bytes(i.screenshot).hex()]))"))
    assert saved == ["Agreed", 9.3, ["Client", "2026"], PNG.hex()]
