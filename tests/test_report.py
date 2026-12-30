import json
import subprocess
import sys
from base64 import b64decode, b64encode
from dataclasses import replace
from io import BytesIO

import docx

from ktscan.db import Database
from ktscan.documents import to_pdf
from ktscan.issues import make
from ktscan.report import export, to_html, to_json


def test_reports():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    assert "No issues detected" in to_html(db.scan(scan_id), [], [], [])
    nasty = "<script>alert(1)</script>"
    db.add_finding(scan_id, make("exposed-git", f"https://a.example/{nasty}", nasty, "test", param=nasty))
    db.add_technology(scan_id, nasty, "1.0", "", "test")
    data = db.scan(scan_id), db.findings(scan_id), db.technologies(scan_id), [{"url": nasty, "access": ""}]
    page = to_html(*data)
    assert "<script" not in page and page.count("&lt;script&gt;") == 5 and "High 8.7" in page
    parsed = json.loads(to_json(*data))
    assert parsed["issues"][0]["score"] == 8.7 and parsed["technologies"][0]["name"] == nasty
    assert "did not finish" not in page and parsed["status"] == "running"
    assert parsed["uid"] == db.scan(scan_id)["uid"] and "folder" not in parsed  # exported files go to clients
    db.set_status(scan_id, "stopped")
    assert "did not finish" in to_html(db.scan(scan_id), [], [], [])


def test_notes_from_the_web_app():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    db.add_finding(scan_id, make("banner", "https://a.example/", "x", "test"))
    findings = [dict(f) | {"note": "Agreed <b>today</b>"} for f in db.findings(scan_id)]
    assert "<strong>Notes:</strong> Agreed &lt;b&gt;today&lt;/b&gt;" in to_html(db.scan(scan_id), findings, [], [])
    assert "Notes:" not in to_html(db.scan(scan_id), db.findings(scan_id), [], [])


def test_report_code_does_not_need_qt():
    code = "import sys, ktscan.report; sys.exit(any(name.startswith('PySide6') for name in sys.modules))"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_cves_are_a_table_with_links():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    text = ("X 1.0 was detected, see below.\n\n 9.8  CVE-2021-41773  Bad <b>flaw</b>\n n/a  CVE-2022-1  No score yet"
            "\n\nDetails: https://nvd.nist.gov/vuln/detail/<CVE number>")
    db.add_finding(scan_id, replace(make("eol", "https://a.example/", text, "test"), kind="known-cves"))
    page = to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert page.count("<tr><td>") == 2 and "Bad &lt;b&gt;flaw&lt;/b&gt;" in page
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-41773"' in page
    assert "Medium 1<" in page
    db.add_finding(scan_id, make("eol", "https://a.example/b", "x", "test", confidence="Unconfirmed"))
    assert "Medium 2 (1 unconfirmed)" in to_html(db.scan(scan_id), db.findings(scan_id), [], [])
    assert "<p>X 1.0 was detected, see below.</p>" in page and "&lt;CVE number&gt;" not in page


def test_coverage_says_what_was_not_checked():
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    assert "Not recorded for this scan" in to_html(db.scan(scan_id), [], [], [])
    db.set_coverage(scan_id, {
        "login": False, "checks": {"Cookies": "Done", "Encryption": "Could not finish: <b>"}, "gaps": ["No version"],
        "skipped": {"Over the page limit": {"count": 3, "urls": ["https://a.example/<i>"]}}, "forms": ["x", "y"]})
    page = to_html(db.scan(scan_id), [], [], [])
    for text in ("<p>Cookies</p>", "Encryption: Could not finish: &lt;b&gt;", "No version", "Over the page limit: 3",
                 "a.example/&lt;i&gt;", "…and 2 more", "2 form(s)", "was not logged in", "Test attacks",
                 "Needs testing by hand"):
        assert text in page, text
    assert json.loads(to_json(db.scan(scan_id), [], [], []))["coverage"]["login"] is False
    # When a deep scan ran, it is listed as checked and the forms were submitted, not left untested.
    db.set_coverage(scan_id, {"login": True, "checks": {"Cookies": "Done"}, "gaps": [], "skipped": {},
                              "forms": ["x", "y"], "deep": {"done": True, "attacked": True, "text": "Finished."}})
    page = to_html(db.scan(scan_id), [], [], [])
    assert "Deep scan with OWASP ZAP: Finished." in page.partition("<h3>Not checked</h3>")[0]
    assert "form(s) were found" not in page


PIXEL = b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def test_pdf_and_word():
    """Text from the scanned site stays text, and a damaged screenshot does not cost the report."""
    db = Database(":memory:")
    scan_id = db.new_scan("https://a.example/")
    nasty = "<img src='file:///etc/passwd'>\x0b\x00 \u65e5\u672c"
    for param in ("1", "2"):
        db.add_finding(scan_id, make("exposed-git", f"https://a.example/{nasty}", f"one\ntwo {nasty}", "test", param=param))
    cves = "X 1.0 was detected.\n\n 9.8  CVE-2021-41773  Bad flaw"
    db.add_finding(scan_id, replace(make("eol", "https://a.example/", cves, "test"), kind="known-cves"))
    findings = [dict(f) | {"note": "Agreed"} for f in db.findings(scan_id)]
    images = {findings[0]["id"]: PIXEL, findings[1]["id"]: b"\x89PNG\r\n\x1a\nbroken"}
    data = db.scan(scan_id), findings, [], [{"url": "https://a.example/", "access": ""}], images
    assert export("pdf", *data).startswith(b"%PDF")
    document = docx.Document(BytesIO(export("docx", *data)))
    text = "\n".join(p.text for p in document.paragraphs)
    assert text.count("two <img src='file:///etc/passwd'>\ufffd\ufffd \u65e5\u672c") == 2 and "Notes: Agreed" in text
    assert "High 8.7" in text and "How to fix: " in text and "Needs testing by hand" in text
    assert len(document.inline_shapes) == 1 and "could not be read" in text
    assert [cell.text for cell in document.tables[0].rows[1].cells][2] == "Bad flaw"
    assert [round(column.width.mm) for column in document.tables[0].columns] == [16, 36, 118]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in [r.target_ref for r in document.part.rels.values()]


def test_pdf_loads_nothing_from_outside(tmp_path, caplog):
    (tmp_path / "x.png").write_bytes(PIXEL)
    inside = f"data:image/png;base64,{b64encode(PIXEL).decode()}"
    assert b"/Image" in to_pdf(f"<img src='{inside}'>")
    assert b"/Image" not in to_pdf(f"<img src='{(tmp_path / 'x.png').as_uri()}'>")
    to_pdf("<img src='data:image/png;base64,c2VjcmV0'>")
    assert "c2VjcmV0" not in caplog.text  # a screenshot can hold secrets, which do not belong in a log


def test_left_out_issues_come_back_when_they_change():
    db = Database(":memory:")

    def scan(address="https://a.example/", evidence="Server: x", vector=None):
        scan_id = db.new_scan(address)
        db.add_finding(scan_id, make("banner", address, evidence, "test"))
        if vector:
            db.set_vector(db.findings(scan_id)[0]["id"], vector)
        db.keep_hidden(scan_id)
        return db.findings(scan_id)[0]
    seen = "Seen on {} pages. Example from the first:\nServer: x\n\nPages:\n{}"
    first = scan(evidence=seen.format(2, "a\nb"))
    assert not first["hidden"]
    db.set_hidden(first["id"], True)
    assert scan(evidence=seen.format(3, "a\nb\nc"))["hidden"]
    assert not scan("https://b.example/", seen.format(2, "a\nb"))["hidden"]
    worse = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    changed = scan(evidence="Server: y")
    assert not changed["hidden"]
    db.set_hidden(changed["id"], True)
    assert not scan(evidence="Server: y", vector=worse)["hidden"]
