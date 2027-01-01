import json
import re
from base64 import b64encode
from io import BytesIO
from unittest.mock import patch
from zipfile import ZipFile

from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone
from django.views.defaults import server_error

from ktscan.db import Database
from ktscan.documents import DocumentError
from ktscan.issues import make
from ktscan.report import to_json

from .models import MAX_DEPTH, NOT_A_REPORT, FailedLogin, Issue, Report, Token

NASTY = "<script>alert(1)</script>"
PNG = b"\x89PNG\r\n\x1a\nnot really a picture"
PASSWORD = "correct horse battery"


def exported(url="https://a.example/"):
    """What the desktop app writes for a scan with three issues, one of them with a screenshot."""
    db = Database(":memory:")
    scan = db.new_scan(url)
    for finding in (make("exposed-git", url + NASTY, NASTY, "test", param=NASTY), make("banner", url, "Server: x", "test"),
                    make("robots", url, "/admin", "test")):
        db.add_finding(scan, finding)
    db.add_technology(scan, NASTY, "1.0", "", "test")
    db.add_page(scan, url + NASTY)
    db.set_status(scan, "done")
    db.set_coverage(scan, {"login": False, "checks": {NASTY: "Done"}, "gaps": [NASTY], "skipped": {}, "forms": [],
                          "tools": [{"tool": "test", "text": NASTY, "command": NASTY, "gaps": [NASTY]}]})
    found = db.findings(scan)
    return json.loads(to_json(db.scan(scan), found, db.technologies(scan), db.pages(scan), {found[0]["id"]: PNG}))


class HubTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.ann = User.objects.create_user("ann", password=PASSWORD)
        cls.bob = User.objects.create_user("bob", password=PASSWORD)
        cls.admin = User.objects.create_user("boss", password=PASSWORD, is_staff=True)
        cls.report = Report.load(cls.ann, exported(), ["Client", "items"])
        cls.git = cls.report.issues.get(kind="exposed-git")

    def pages_of_the_report(self):
        report, issue = [self.report.pk], [self.git.pk]
        return [("get", reverse("report", args=report)), ("get", reverse("export", args=[*report, "html"])),
                ("get", reverse("export", args=[*report, "json"])), ("get", reverse("screenshot", args=issue)),
                ("post", reverse("review", args=issue)), ("post", reverse("delete-report", args=report))]

    def test_every_page_needs_a_login(self):
        others = [("get", reverse(name)) for name in ("dashboard", "reports", "account", "people")]
        others += [("post", reverse("add-token")), ("post", reverse("revoke-token", args=[1])),
                   ("post", reverse("change-person", args=[1])), ("get", reverse("set-password", args=[1]))]
        for method, url in self.pages_of_the_report() + others:
            response = getattr(self.client, method)(url)
            self.assertRedirects(response, f"/login/?next={url}", msg_prefix=url)

    def test_members_cannot_reach_the_reports_of_others(self):
        self.client.force_login(self.bob)
        for method, url in self.pages_of_the_report():
            response = getattr(self.client, method)(url, {"note": "x"})
            self.assertEqual(response.status_code, 404, url)
            self.assertNotContains(response, "a.example", status_code=404)
        self.git.refresh_from_db()
        self.assertEqual(self.git.note, "")
        for name in ("dashboard", "reports"):
            self.assertNotContains(self.client.get(reverse(name)), "a.example")
        self.assertNotContains(self.client.get("/reports/?q=git"), "a.example")

    def test_owner_and_administrator_can(self):
        for user in (self.ann, self.admin):  # the last of these pages deletes the report
            self.client.force_login(user)
            for method, url in self.pages_of_the_report()[:-1]:
                self.assertIn(getattr(self.client, method)(url, {"note": "x"}).status_code, (200, 302), url)
        self.client.post(self.pages_of_the_report()[-1][1])
        self.assertFalse(Report.objects.exists() or Issue.objects.exists())

    def test_only_administrators_manage_accounts(self):
        self.client.force_login(self.ann)
        for url in (reverse("people"), reverse("change-person", args=[self.ann.pk]),
                    reverse("set-password", args=[self.admin.pk])):
            self.assertEqual(self.client.post(url, {"change": "admin"}).status_code, 404)
        self.ann.refresh_from_db()
        self.assertFalse(self.ann.is_staff)

    def test_text_from_a_scanned_site_is_harmless(self):
        self.client.force_login(self.admin)
        for url in (reverse("report", args=[self.report.pk]), "/reports/", "/", f"/reports/?q={NASTY}"):
            response = self.client.get(url)
            self.assertNotContains(response, "<script")
            self.assertIn("default-src 'none'", response["Content-Security-Policy"])
            self.assertEqual(response["Cache-Control"], "no-store")
        page = self.client.get(reverse("export", args=[self.report.pk, "html"]))
        self.assertNotContains(page, "<script")
        self.assertTrue(page["Content-Disposition"].startswith("attachment"))
        image = self.client.get(reverse("screenshot", args=[self.git.pk]))
        self.assertEqual((image.content, image["Content-Type"], image["X-Content-Type-Options"]),
                         (PNG, "image/png", "nosniff"))

    def test_missing_pages_say_nothing(self):
        def text(url):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 404)
            return re.sub('value="[^"]+"', "", response.content.decode())  # the form token
        self.assertIn("Page not found", text("/nothing/"))
        self.client.force_login(self.bob)
        lost = text("/nothing/")
        for url in (f"/reports/{self.report.pk}/", "/reports/999/", "/people/"):
            self.assertEqual(re.sub(' aria-current="page"', "", text(url)), lost, url)
        strict = self.client_class(enforce_csrf_checks=True).post("/login/")
        self.assertContains(strict, "This form has expired", status_code=403)
        self.assertNotContains(strict, "Django", status_code=403)
        self.assertIn("Something went wrong", server_error(RequestFactory().get("/")).content.decode())

    def test_dashboard_counts_only_the_latest_finished_scan(self):
        def scan(started, status="done", kinds=("exposed-git", "banner", "robots"), owner=self.ann):
            data = exported() | {"started": started, "status": status}
            data["issues"] = [issue for issue in data["issues"] if issue["kind"] in kinds]
            return Report.load(owner, data)
        Report.objects.all().delete()
        first = scan("2026-01-01 10:00:00")
        self.client.force_login(self.ann)
        site, = self.client.get("/").context["sites"]
        self.assertEqual((site, site.urgent, site.compared, site.new), (first, True, False, 0))
        second = scan("2026-02-01 10:00:00", kinds=["robots"])
        scan("2026-03-01 10:00:00", "failed", [])
        site, = self.client.get("/").context["sites"]
        self.assertEqual((site, site.urgent, site.new, site.gone), (second, False, 0, 2))
        third = scan("2026-04-01 10:00:00", kinds=["exposed-git"])
        page = self.client.get("/")
        self.assertEqual([(r, r.new, r.gone) for r in page.context["urgent"]], [(third, 1, 1)])
        self.assertContains(page, "1 not found again")
        other = scan("2026-01-01 10:00:00", "stopped", [], self.bob)
        self.client.force_login(self.admin)
        page = self.client.get("/")
        self.assertEqual((page.context["urgent"], page.context["others"]), ([third], [other]))
        first_folder = self.client.get("/reports/").context["top"].folders[0]
        self.assertEqual([r.started[5:7] for r in first_folder.reports], ["04", "03", "02", "01"])  # newest first
        self.assertContains(page, "Stopped early")

    def test_folders_and_search(self):
        Report.load(self.bob, exported("https://b.example/"))
        self.client.force_login(self.admin)
        top = self.client.get("/reports/").context["top"]
        self.assertEqual([folder.name for folder in top.folders], ["ann", "bob"])
        self.assertEqual(top.folders[0].folders[0].folders[0].reports, [self.report])
        for wanted, total in (("B.EXAMPLE", 1), ("client", 1), ("bob", 1), ("git repository", 2), ("nothing", 0)):
            self.assertEqual(self.client.get("/reports/", {"q": wanted}).context["total"], total, wanted)
        self.client.force_login(self.ann)
        self.assertEqual([folder.name for folder in self.client.get("/reports/").context["top"].folders], ["Client"])
        Report.load(self.ann, exported("https://clean.example/") | {"issues": []})
        page = self.client.get("/reports/", {"q": "clean.example"})
        self.assertContains(page, "<span>None</span><span>Complete</span>")  # the same words as in the desktop's History

    def test_notes_are_kept_and_exported(self):
        self.client.force_login(self.ann)
        page = reverse("report", args=[self.report.pk])
        response = self.client.post(reverse("review", args=[self.git.pk]), {"note": f"Agreed {NASTY}"})
        self.assertRedirects(response, f"{page}?open={self.git.pk}#issue-{self.git.pk}")
        self.assertContains(self.client.get(response.url), "<details class=\"issue\" id=\"issue-%d\" open>" % self.git.pk)
        html = self.client.get(reverse("export", args=[self.report.pk, "html"])).content.decode()
        self.assertIn("<strong>Notes:</strong> Agreed &lt;script&gt;", html)
        self.assertEqual(html.count("Notes:"), 1)  # not on the issues without any
        data = self.client.get(reverse("export", args=[self.report.pk, "json"])).json()
        self.assertEqual({i["kind"]: i["note"] for i in data["issues"]},
                         {"exposed-git": f"Agreed {NASTY}", "banner": "", "robots": ""})
        original = exported()
        self.assertEqual({k: v for k, v in data.items() if k not in ("issues", "started", "uid")},
                         {k: v for k, v in original.items() if k not in ("issues", "started", "uid")})
        self.assertEqual(data["uid"], str(self.report.uid))
        self.assertEqual(data["issues"][0]["screenshot"], b64encode(PNG).decode())

    def test_bad_reports_are_refused(self):
        def broken(**issue):
            data = exported()
            data["issues"][0] |= issue
            return data
        for data in ({}, {**exported(), "status": "odd"}, broken(severity="Huge"), broken(score="high"),
                     broken(screenshot=b64encode(b"<svg>").decode()), broken(screenshot="?"), [], broken(score=99),
                     broken(score=float("nan")), {**exported(), "uid": "x"}, {**exported(), "pages": [NASTY]},
                     {**exported(), "technologies": [{}]}, {**exported(), "coverage": {"tools": 5}},
                     {**exported(), "coverage": {"checks": []}},
                     {**exported(), "issues": exported()["issues"][:1] * 2}):
            with self.assertRaises(NOT_A_REPORT):
                Report.load(self.ann, data)
        self.assertEqual(Report.objects.count(), 1)
        with self.assertRaises(CommandError):
            call_command("load_report", "nobody", "x.json")

    def test_accounts(self):
        self.client.force_login(self.admin)
        new = {"username": "carol", "password1": PASSWORD, "password2": PASSWORD}
        self.client.post(reverse("people"), new | {"password1": "short", "password2": "short", "username": "dave"})
        self.assertFalse(User.objects.filter(username="dave").exists())
        self.client.post(reverse("people"), new)
        carol = User.objects.get(username="carol")
        self.assertFalse(carol.is_staff or carol.is_superuser)
        other = self.client_class()
        self.assertRedirects(other.post("/login/", {"username": "carol", "password": PASSWORD}), "/")
        self.client.post(reverse("change-person", args=[carol.pk]), {"change": "disable"})
        self.assertRedirects(other.get("/"), "/login/?next=/")  # at once, not at the next login
        self.assertEqual(other.post("/login/", {"username": "carol", "password": PASSWORD}).status_code, 200)
        self.client.post(reverse("change-person", args=[self.admin.pk]), {"change": "member"})
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_staff)
        self.client.post(reverse("set-password", args=[self.bob.pk]), {"new_password1": PASSWORD + "2",
                                                                       "new_password2": PASSWORD + "2"})
        self.bob.refresh_from_db()
        self.assertTrue(self.bob.check_password(PASSWORD + "2"))

    @patch.object(FailedLogin, "MAX", 3)
    def test_guessing_passwords_is_stopped(self):
        def login(password, name="ann", address="10.0.0.5"):
            page = self.client_class().post("/login/", {"username": name, "password": password},
                                            headers={"X-Forwarded-For": address})
            return "in" if page.status_code == 302 else "paused" if b"Too many wrong" in page.content else "wrong"
        self.assertEqual([login("x"), login("x"), login(PASSWORD)], ["wrong", "wrong", "in"])  # starts again from 0
        self.assertEqual([login("x"), login("x"), login(""), login("x")], ["wrong", "wrong", "wrong", "paused"])
        self.assertEqual([login(PASSWORD), login(PASSWORD, address="1.2.3.4, 10.0.0.5")], ["paused", "paused"])
        self.assertEqual([login(PASSWORD, "bob"), login(PASSWORD, address="10.0.0.6")], ["in", "in"])
        self.assertNotIn("ann", repr(FailedLogin.objects.values()))
        FailedLogin.objects.update(at=timezone.now() - FailedLogin.PAUSE)
        self.assertEqual(login(PASSWORD), "in")
        self.assertFalse(FailedLogin.objects.exists())

    def test_password_and_tokens(self):
        self.client.force_login(self.ann)
        self.client.post("/account/", {"old_password": PASSWORD, "new_password1": PASSWORD + "2",
                                       "new_password2": PASSWORD + "2"})
        self.assertContains(self.client.get("/account/"), "was changed")  # and still logged in here
        page = self.client.post(reverse("add-token"), {"name": "laptop"})
        secret = page.context["secret"]
        self.assertIn("script-src 'self'", page["Content-Security-Policy"])  # for the copy button, and only here
        self.assertNotIn("script-src", self.client.get("/account/")["Content-Security-Policy"])
        self.assertNotContains(page, "autofocus")  # it would scroll the token out of sight
        token = Token.objects.get()
        self.assertEqual((token.owner, token.digest), (self.ann, Token.hash(secret)))
        self.assertNotIn(secret, repr(vars(token)))
        self.assertNotContains(self.client.get("/account/"), secret)
        self.client.force_login(self.bob)
        self.assertEqual(self.client.post(reverse("revoke-token", args=[token.pk])).status_code, 404)
        self.ann.refresh_from_db()  # the new password
        self.client.force_login(self.ann)
        self.client.post(reverse("revoke-token", args=[token.pk]))
        self.assertFalse(Token.objects.exists())

    def send(self, data, secret=None, **headers):
        """Upload like the desktop app: no login and no cookies, only a token."""
        client = self.client_class(enforce_csrf_checks=True)
        return client.post("/upload/", data if isinstance(data, bytes) else json.dumps(data), "application/json",
                           headers={"Authorization": f"Bearer {secret or Token.issue(self.ann, 'laptop')}"} | headers)

    def test_upload_needs_a_token_that_works(self):
        data, secret = exported("https://new.example/"), Token.issue(self.bob, "laptop")
        token = {"Authorization": f"Bearer {secret}"}
        self.assertEqual(self.client.get("/upload/", headers=token).json(), {"user": "bob"})
        self.assertEqual(self.client.put("/upload/", headers=token).status_code, 404)
        self.assertRedirects(self.client.get("/", headers=token), "/login/?next=/")  # it opens nothing else
        self.client.force_login(self.ann)
        self.assertEqual(self.client.post("/upload/", data, "application/json").status_code, 401)  # nor does a login do
        for header in (secret, f"Basic {secret}", "Bearer ", f"Bearer {secret}x", f"Bearer {Token.hash(secret)}"):
            self.assertEqual(self.send(data, Authorization=header).status_code, 401, header)
        User.objects.filter(pk=self.bob.pk).update(is_active=False)
        self.assertEqual(self.send(data, secret).status_code, 401)
        self.assertEqual(Report.objects.count(), 1)
        User.objects.filter(pk=self.bob.pk).update(is_active=True)
        found = Report.objects.get(pk=self.send(data | {"folder": ["Client", "2026"]}, secret).json()["id"])
        self.assertEqual((found.owner, found.folder, found.issues.count()), (self.bob, ["Client", "2026"], 3))

    def test_bad_uploads_are_refused(self):
        deep = ["x"] * MAX_DEPTH
        for data in (b"", b"{", b"\xff", b"[" * 100_000, [], {}, "x", exported() | {"folder": "Client"},
                     exported() | {"folder": [1]}, exported() | {"folder": [*deep, "x"]}):
            self.assertEqual(self.send(data).status_code, 400, str(data)[:80])
        with patch("hub.views.shared.MAX_UPLOAD", 1000):
            self.assertEqual(self.send(b" " * 1001).status_code, 413)
        self.assertEqual(Report.objects.count(), 1)
        self.assertEqual(self.send(exported() | {"folder": deep}).status_code, 200)
        big = exported()  # over the 2.5 MB that Django allows by itself
        big["issues"][0]["screenshot"] = b64encode(PNG + bytes(4_000_000)).decode()
        self.assertEqual(self.send(big).status_code, 200)
        self.client.force_login(self.ann)
        self.assertEqual(self.client.get("/reports/").status_code, 200)

    def test_uploading_again_updates_the_report_and_keeps_the_notes(self):
        data = exported()
        pk = self.send(data | {"folder": ["Old"]}).json()["id"]
        issues = {issue.kind: issue for issue in Report.objects.get(pk=pk).issues.all()}
        for kind in ("exposed-git", "banner"):
            Issue.objects.filter(pk=issues[kind].pk).update(note=f"About {kind}")
        extra = data["issues"][0] | {"param": "another"}
        robots = next(issue for issue in data["issues"] if issue["kind"] == "robots")
        for issue in data["issues"]:
            issue |= {"evidence": "changed", "score": 9.9, "severity": "Critical"}
        data["issues"] = [issue for issue in data["issues"] if issue is not robots] + [extra]
        self.assertEqual(self.send(data | {"folder": ["New"], "status": "stopped"}).json()["id"], pk)
        report = Report.objects.get(pk=pk)
        self.assertEqual((report.folder, report.status), (["New"], "stopped"))
        now = {(issue.kind, issue.param): issue for issue in report.issues.all()}
        self.assertEqual(len(now), 3)
        git, banner = now["exposed-git", NASTY], now["banner", ""]
        self.assertEqual((git.pk, git.note, git.evidence, git.score),
                         (issues["exposed-git"].pk, "About exposed-git", "changed", 9.9))
        self.assertEqual((banner.pk, banner.note), (issues["banner"].pk, "About banner"))
        self.assertEqual(now["exposed-git", "another"].note, "")
        self.assertEqual(Report.load(self.ann, data).folder, ["New"])  # a file says nothing about the folder
        # Someone who has the file cannot replace this report.
        self.assertNotEqual(self.send(data, Token.issue(self.bob, "laptop")).json()["id"], pk)
        self.assertEqual(Report.objects.filter(uid=data["uid"]).count(), 2)

    def test_a_report_is_compared_with_the_scan_before(self):
        def scan(started, kinds, status="done", url="https://b.example/", owner=self.ann):
            data = exported(url) | {"started": started, "status": status}
            data["issues"] = [issue for issue in data["issues"] if issue["kind"] in kinds]
            return Report.load(owner, data)

        def groups(report):
            url = reverse("report", args=[report.pk])
            return {name: [issue.kind for issue in self.client.get(f"{url}?show={name}").context["issues"]]
                    for name, *_ in self.client.get(url).context["filters"]}
        self.client.force_login(self.ann)
        first = scan("2026-01-01", ["exposed-git", "banner"])
        first.issues.filter(kind="exposed-git").update(note="Told the client")
        first.issues.filter(kind="banner").update(note="Known")
        self.assertEqual(groups(first), {"": ["exposed-git", "banner"]})
        self.assertEqual(self.client.get(f"/reports/{first.pk}/?show=gone").status_code, 404)
        self.assertContains(self.client.get(f"/reports/{first.pk}/"), "no earlier finished scan")
        # None of these count: another address, another person, a scan that did not finish, and a later one.
        scan("2026-01-02", ["robots"], url="https://c.example/")
        scan("2026-01-02", ["robots"], owner=self.bob)
        stopped = scan("2026-01-02", [], "stopped")
        second = scan("2026-01-03", ["banner", "robots"])
        scan("2026-01-04", ["robots"])
        self.assertEqual(groups(second), {"": ["banner", "robots"], "new": ["robots"], "same": ["banner"],
                                          "gone": ["exposed-git"]})
        page = self.client.get(f"/reports/{second.pk}/?show=gone")
        old = first.issues.get(kind="exposed-git")
        self.assertContains(page, "Told the client")
        self.assertContains(page, f"/reports/{first.pk}/?open={old.pk}#issue-{old.pk}")
        self.assertNotContains(page, "<textarea")  # it belongs to the earlier report
        self.assertNotContains(page, "<script")
        self.assertContains(self.client.get(f"/reports/{stopped.pk}/?show=gone"), "because it did not finish")
        self.assertEqual({i.kind: i.note for i in second.issues.all()}, {"banner": "Known", "robots": ""})
        # Notes last through a scan that did not find the issue.
        self.assertEqual(scan("2026-01-05", ["exposed-git"]).issues.get().note, "Told the client")
        response = self.client.post(reverse("review", args=[second.issues.get(kind="robots").pk]),
                                    {"note": "x", "showing": "new"})
        self.assertIn(f"/reports/{second.pk}/?show=new&open=", response.url)

    def test_hidden_issues_are_left_out_of_all_but_the_json(self):
        self.client.force_login(self.ann)
        save, page = reverse("review", args=[self.git.pk]), reverse("report", args=[self.report.pk])
        self.assertNotContains(self.client.get(page), "leaves out")
        self.client.post(save, {"note": "Not real", "hidden": "on"})
        shown = self.client.get(page)
        self.assertContains(shown, "1 issue left out of the HTML, PDF and Word reports<")
        self.assertIn(self.git, shown.context["issues"])
        html = self.client.get(reverse("export", args=[self.report.pk, "html"])).content.decode()
        for text in (self.git.title, "Not real", b64encode(PNG).decode()):
            self.assertNotIn(text, html)
        self.assertIn("robots.txt", html)
        with patch("ktscan.report.to_pdf", side_effect=str.encode) as to_pdf:
            self.client.get(reverse("export", args=[self.report.pk, "pdf"]))
        self.assertEqual(to_pdf.call_args[0][0], html)
        word = self.client.get(reverse("export", args=[self.report.pk, "docx"]))
        text = ZipFile(BytesIO(word.content)).read("word/document.xml").decode()
        self.assertNotIn(self.git.title, text)
        self.assertIn("robots.txt", text)
        data = self.client.get(reverse("export", args=[self.report.pk, "json"])).json()
        self.assertEqual({i["kind"]: i["hidden"] for i in data["issues"]},
                         {"exposed-git": True, "banner": False, "robots": False})
        self.client.post(save, {"note": "Not real"})
        self.assertContains(self.client.get(reverse("export", args=[self.report.pk, "html"])), "Not real")

    def test_what_the_desktop_app_leaves_out_is_hidden(self):
        data = exported("https://c.example/")
        report = Report.load(self.ann, data)
        self.assertFalse(report.issues.filter(hidden=True).exists())
        for issue in data["issues"]:
            issue["hidden"] = issue["kind"] == "banner"
        Report.load(self.ann, data)  # uploaded again
        self.assertEqual([i.kind for i in report.issues.filter(hidden=True)], ["banner"])
        report.issues.filter(kind="robots").update(hidden=True)  # what is hidden here stays so
        Report.load(self.ann, data)
        self.assertEqual({i.kind for i in report.issues.filter(hidden=True)}, {"banner", "robots"})

    def test_pdf(self):
        self.client.force_login(self.ann)
        address = reverse("export", args=[self.report.pk, "pdf"])
        file = self.client.get(address)
        self.assertTrue(file.content.startswith(b"%PDF"))
        self.assertEqual((file["Content-Type"], file["Content-Disposition"]),
                         ("application/pdf", f'attachment; filename="security-report-{self.report.pk}.pdf"'))
        self.assertEqual(self.client.get(address.replace("pdf", "exe")).status_code, 404)
        with patch("ktscan.report.to_pdf", side_effect=DocumentError("x")):  # a server without Pango
            self.assertContains(self.client.get(address, follow=True), "cannot make this kind of file yet")

    def test_hidden_carries_over_unless_the_issue_changed(self):
        def scan(started, **changes):
            data = exported("https://b.example/") | {"started": started}
            for issue in data["issues"]:
                issue |= changes if issue["kind"] == "banner" else {}
            return data, Report.load(self.ann, data).issues.get(kind="banner")
        seen = "Seen on {} of 9 pages. Example from the first:\nServer: x\n\nPages:\n{}"
        data, first = scan("2026-01-01", evidence=seen.format(2, "a\nb"))
        Issue.objects.filter(pk=first.pk).update(hidden=True, note="Not real")
        Report.load(self.ann, data)  # uploaded again
        first.refresh_from_db()
        self.assertTrue(first.hidden)
        same = {"evidence": seen.format(3, "a\nb\nc")}
        self.assertTrue(scan("2026-01-02", **same)[1].hidden)
        for number, change in enumerate(({"evidence": "Server: y"}, same | {"score": 9.9}), 3):
            issue = scan(f"2026-01-0{number}", **change)[1]
            self.assertEqual((issue.hidden, issue.note), (False, "Not real"))
            issue.report.delete()
