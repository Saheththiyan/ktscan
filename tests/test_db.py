import sqlite3

import pytest

from ktscan.db import Database, still_hidden


def test_old_database_is_upgraded(tmp_path):
    path = tmp_path / "scans.sqlite3"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE scans (id INTEGER PRIMARY KEY, url TEXT NOT NULL, authorised_at TEXT NOT NULL);
        INSERT INTO scans VALUES (1, 'https://a.example/', '2026-01-01 10:00:00'),
                                 (2, 'https://b.example/', '2026-01-02 10:00:00');
        CREATE TABLE pages (scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, url TEXT,
                            UNIQUE (scan_id, url));
        INSERT INTO pages VALUES (1, 'https://a.example/x');""")
    old.close()
    db = Database(path)
    first, second = db.scan(1), db.scan(2)
    assert first["url"] == "https://a.example/" and first["status"] == "" and first["folder_id"] is None
    assert first["uid"] and first["uid"] != second["uid"]
    assert [tuple(page) for page in db.pages(1)] == [("https://a.example/x", "")]
    running = db.new_scan("https://c.example/")
    again = Database(path)
    assert again.scan(1)["uid"] == first["uid"]
    assert again.scan(running)["status"] == "stopped"  # the app closed during this scan


def test_folders():
    db = Database(":memory:")
    client = db.add_folder(" Client ")
    year = db.add_folder("2026", client)
    db.add_folder("2026")
    scan = db.new_scan("https://a.example/")
    db.move([scan], [], year)
    for bad in (lambda: db.add_folder(" "), lambda: db.add_folder("CLIENT"), lambda: db.rename_folder(client, "2026"),
                lambda: db.move([scan], [client], year), lambda: db.move([scan], [year], None)):
        with pytest.raises(ValueError):
            bad()
    assert db.scan(scan)["folder_id"] == year  # a refused move changes nothing
    assert db.folder_path(scan) == ["Client", "2026"]
    db.rename_folder(client, "client")
    db.delete_folder(client)
    assert [f["name"] for f in db.folders()] == ["2026", "2026 (2)"]
    assert db.scan(scan)["folder_id"] == year
    db.delete_folder(year)
    assert db.scan(scan)["folder_id"] is None and db.folder_path(scan) == []


@pytest.mark.parametrize("before, now, same", [
    ("Set-Cookie: a=[value hidden]; Expires=Thu, 01 Jan 2026 10:00:00 GMT; Path=/",
     "Set-Cookie: a=[value hidden]; Expires=Fri, 02 Jan 2026 11:22:33 GMT; Path=/", True),
    ("Set-Cookie: a=[value hidden]; expires=Thu, 01 Jan 2026 10:00:00 GMT\nSet by https://a.example/",
     "Set-Cookie: a=[value hidden]; expires=Fri, 02 Jan 2026 11:22:33 GMT\nSet by https://a.example/", True),
    ("Set-Cookie: a=[value hidden]; expires=Thu, 01 Jan 2026 10:00:00 GMT; Path=/",
     "Set-Cookie: a=[value hidden]; expires=Thu, 01 Jan 2026 10:00:00 GMT; Path=/; Domain=example.com", False),
    ("Set-Cookie: a=[value hidden]; expires=Thu, 01 Jan 2026 10:00:00 GMT", "Set-Cookie: a=[value hidden];", False),
    ("script-src 'nonce-aB3+/x==' 'unsafe-eval'", "script-src 'nonce-Zz9_-y' 'unsafe-eval'", True),
    ("script-src 'nonce-aB3+/x==' 'unsafe-eval'", "script-src 'nonce-Zz9_-y' 'unsafe-eval' data:", False),
    ("Requested https://a.example/29edc282.php?id%5B%5D=%27 (status 500)\n\nat /29edc282.php",
     "Requested https://a.example/b93e5b2c.php?id%5B%5D=%27 (status 500)\n\nat /b93e5b2c.php", True),
    ("Requested https://a.example/29edc28229edc282 (status 500)\n\nFile x",
     "Requested https://a.example/b93e5b2cb93e5b2c (status 500)\n\nFile y", False),
    ("ref: refs/heads/main", "ref: refs/heads/dev", False),
])
def test_an_issue_stays_left_out_until_its_evidence_really_changes(before, now, same):
    assert still_hidden({"hidden": 1, "score": 2, "evidence": before}, {"score": 2, "evidence": now}) == same
    assert not still_hidden({"hidden": 1, "score": 2, "evidence": before}, {"score": 5, "evidence": now})
