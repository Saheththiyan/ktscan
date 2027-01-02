"""Takes screenshots as evidence: a real browser window on a virtual screen, with DevTools open to show headers.

Requests to the target are answered through ctx.client, so the request limit and Stop button apply to them as well.
Content from other hosts is fetched without the pasted login. The browser itself can reach nothing, except that it opens
the page directly on HTTPS, because only then does its address bar tell the truth about the connection, and for
pictures of headers, because DevTools shows only what the browser received itself.
Reports are for the owner of the site, so secrets the site exposes are shown. The tester's own login is not.
"""
import ipaddress
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from html import escape
from pathlib import Path
from urllib.parse import unquote, urljoin

import requests
from bs4 import BeautifulSoup, Comment
from PySide6.QtCore import QBuffer, QRect
from PySide6.QtGui import QColor, QImage, QPainter, QPen

from . import devtools
from .checks import crawl
from .checks.content import page_content
from .checks.disclosure import COMMENT_RE, FILES, LISTING_RE, TRACE_RE, banners
from .checks.headers import hide_cookie, security_headers, weak_cookies
from .checks.leaked_keys import find_keys
from .issues import COOKIES, HEADERS
from .net import Blocked, Client, OutOfScope, firewall_in, join, parse_target

BROWSERS = ("chromium", "google-chrome")
SANDBOX = True
WIDTH, HEIGHT = 1280, 900
MAX_REQUESTS, MAX_SECONDS, MAX_WAIT = 300, 25, 3  # for one page; the last is for each request
BLOCKED = (403, 429, 503)  # what firewalls and request limits answer

# Issues that can be seen by opening the address.
ON_PAGE = {"exposed-env", "exposed-git", "exposed-status", "found-path", "listing", "login-http", "no-https", "robots",
           "error-trace", "http-no-redirect"}
# The header whose absence is the issue.
ABSENT = {"csp-missing": "Content-Security-Policy", "hsts-missing": "Strict-Transport-Security",
          "framing": "X-Frame-Options", "nosniff-missing": "X-Content-Type-Options",
          "referrer-missing": "Referrer-Policy", "permissions-missing": "Permissions-Policy"}
FLAGS = {"cookie-secure": "Secure", "cookie-httponly": "HttpOnly", "cookie-samesite": "SameSite"}

STYLE = """
* { box-sizing: border-box; } body { margin: 0; width: 1280px; padding: 20px 24px; background: #fff; color: #17211e;
    font: 16px/1.5 system-ui, "DejaVu Sans", sans-serif; }
h2 { font-size: 17px; margin: 16px 0 6px; } h2:first-child { margin-top: 0; }
table { width: 100%; border-collapse: collapse; font: 15px/1.5 "DejaVu Sans Mono", monospace; }
td { border: 1px solid #d9e0dd; padding: 5px 10px; vertical-align: top; overflow-wrap: anywhere; }
td:first-child { width: 330px; font-weight: 600; }
.found td { background: #ffe88a; } .absent td { background: #fde4e1; color: #8c1d18; }
"""

# A page of another site, as an attacker would make it. The browser itself decides whether the target shows in it.
ATTACKER = """<!DOCTYPE html><meta charset="utf-8"><title>Clickjacking Test</title>
<style>iframe { position: absolute; inset: 0; width: 100%; height: 100%; border: 0; opacity: 0.5; }</style>
<h1>Clickjacking Test</h1><h2>URL: {shown} is vulnerable to Clickjacking</h2><iframe src="{address}"></iframe>
"""


class ScreenshotError(Exception):
    """No screenshots can be taken. The message is written for the user."""


@contextmanager
def _open_screen():
    """A virtual screen, so that the browser window never appears on the tester's own."""
    program = shutil.which("Xvfb")
    if not program:
        raise ScreenshotError("Screenshots need a new component. Install KTScan again to add it.")
    with tempfile.TemporaryDirectory() as folder:
        reader, writer = os.pipe()
        with subprocess.Popen([program, "-displayfd", str(writer), "-screen", "0", f"{devtools.WIDTH}x{devtools.HEIGHT}x24", "-nolisten",
                               "tcp", "-fbdir", folder], pass_fds=[writer], stderr=subprocess.DEVNULL) as process:
            os.close(writer)
            try:
                with os.fdopen(reader) as pipe:
                    number = pipe.readline().strip()  # empty if it could not start
                if not number:
                    raise ScreenshotError("The virtual screen for screenshots did not start.")
                yield f":{number}", Path(folder, "Xvfb_screen0")
            finally:
                process.terminate()


def _lockdown(target):
    """Routing covers what a page loads. This stops what it does not: preconnects, WebRTC and anything new."""
    host = f"[{target.host}]" if ":" in target.host else target.host
    return {"args": [f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {target.host}",
                     "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--force-webrtc-ip-handling-policy"],
            "proxy": {"server": "http://127.0.0.1:9", "bypass": f"<-loopback>,{host}"}}


@contextmanager
def _open_browser(target):
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        raise ScreenshotError("Screenshots need a new component. Install KTScan again to add it.") from None
    program = next(filter(None, map(shutil.which, BROWSERS)), None)
    if not program:
        raise ScreenshotError("Screenshots need Chromium. Install KTScan again to add it.")
    if SANDBOX and os.geteuid() == 0:
        raise ScreenshotError("Screenshots are off while the app runs as root, because the browser cannot protect "
                              "itself there. Start the app as a normal user.")
    with _open_screen() as (display, screen), sync_playwright() as playwright:
        # Without this a Wayland desktop would show the window to the tester.
        environment = {k: v for k, v in os.environ.items() if k != "WAYLAND_DISPLAY"} | {"DISPLAY": display}
        options = _lockdown(target)
        options["args"] += ["--ozone-platform=x11", f"--window-size={WIDTH},{HEIGHT}", "--window-position=0,0"]
        try:
            browser = playwright.chromium.launch(executable_path=program, chromium_sandbox=SANDBOX, headless=False,
                                                 env=environment, ignore_default_args=["--enable-automation"],
                                                 **options)
        except Error as error:
            reason = error.message.splitlines()[0]
            raise ScreenshotError(f"The browser for screenshots did not start: {reason}") from None
        yield browser, screen


def take(ctx, findings, on_image):
    """Call on_image(finding, PNG) for each finding that can be shown. One that fails is logged and the rest go on."""
    with _open_browser(ctx.target) as (browser, screen):
        from playwright.sync_api import Error
        camera, blocked = _Camera(ctx, browser, screen), []
        try:
            for finding in findings:
                ctx.check_stop()
                camera.blocked = None
                try:
                    image = camera.shoot(finding)
                    reason = "there is nothing to show in a browser, or it is no longer there"
                except (Error, requests.RequestException, OutOfScope) as error:
                    ctx.check_stop()
                    image, reason = None, ctx.client.session.redact(str(error)).partition("\n")[0]
                    if isinstance(error, Blocked):
                        camera.blocked = error.status
                if image:
                    on_image(finding, image)
                elif camera.blocked:
                    blocked.append(camera.blocked)
                else:
                    ctx.log(f"No screenshot of “{finding.title}”: {reason}.")
        finally:  # also if it was stopped, because the report must say it
            if blocked:
                login = ", or the login has ended" if ctx.client.session else ""
                ctx.gap(f"The site seems to have started blocking KTScan{login}: it answered {blocked[0]} to addresses "
                        f"that worked before. {len(blocked)} issue(s) have no screenshot because of that, and checks late "
                        "in the scan may have missed something. Ask the owner of the site to allow the scan, or wait and "
                        "scan again with a lower request limit.")


class _Camera:
    def __init__(self, ctx, browser, screen):
        self.ctx, self.browser, self.screen = ctx, browser, screen
        self.paper = browser.new_context(java_script_enabled=False,
                                         viewport={"width": WIDTH, "height": HEIGHT}).new_page()
        self.responses = {}  # url: (response, time)
        self.outside = {}  # host: client without the login
        self.same = {}  # response: whether it is still the page that was checked
        self.blocked = None  # the status, if the site refused an address of the current finding that worked before

    def shoot(self, finding):
        """A PNG that proves the finding, or None if there is nothing to show beyond the written evidence."""
        kind, url, evidence = finding.kind, finding.url, finding.evidence
        if "[hidden]" in url:
            return None  # the real address held a login secret and was not stored
        if kind == "error-trace":  # reported for the whole site, but seen at one address
            url = re.match(r"Requested (\S+)|", evidence)[1] or url
        if kind == "http-no-redirect" or kind == "no-https" and evidence.startswith("http"):
            url = evidence.split()[0]
            if "[hidden]" in url:
                return None
        if kind == "cert-invalid":
            return self._window(url, warn=True)
        if kind in ON_PAGE:
            response = self._live(url)
            return self._window(url, response=response) if self._shows(finding, url, response) else None
        if kind == "clickjacking":
            if not self._is_same(url, self._live(url)):
                return None
            if not (image := self._window(url, framed=True)) and not self.blocked:
                self.ctx.gap(f"{url} did not show inside a page of another site, although its headers allow that. Test "
                             "clickjacking by hand there.")
            return image
        if kind in ("leaked-key", "google-key"):
            return self._key(finding)
        if kind == "html-comment":
            comments = BeautifulSoup(self._live(url).text, "html.parser").find_all(
                string=lambda text: isinstance(text, Comment) and COMMENT_RE.search(text))
            return self._source(url, comments[0]) if comments else None
        if kind in ("mixed-content", "no-integrity"):
            addresses = re.findall(r"https?://\S+", evidence)
            text = self._live(url).text
            # A page may write //host/file or escape the address, so look for the part after the scheme.
            shown = (address.partition("://")[2] for address in addresses)
            return next((self._source(url, address) for address in shown if address in text), None)
        if kind.startswith("cors"):
            origin = re.match(r"Sent Origin: (\S+)|", evidence)[1] or "null"
            names, sent = ("Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"), {"Origin": origin}
            response = self.ctx.client.get(url, headers=sent)
            self._note_block(url, response.status_code)
            if names[0] not in response.headers or not self._is_same(url, response):
                return None
            return self._headers(url, names, sent=sent, live=response)
        if finding.category == COOKIES:
            return self._cookie(finding)
        if finding.category == HEADERS or kind == "banner":
            response = self._live(url)
            still = {(kind, param) for check in (security_headers, banners) for kind, _, param in check(response)}
            if (kind, finding.param) not in still or not self._is_same(url, response):
                return None
            return self._headers(url, evidence, absent=ABSENT.get(kind))
        if detected := re.match(r"(.+?) (\S+) was detected", evidence):
            return self._version(*detected.groups())
        return None

    # Whether it is still there. A firewall that has had enough of the scan answers with a page of its own, which lacks
    # the same headers as the site and opens at the same address as an exposed file.

    def _shows(self, finding, url, response):
        """Whether the answer of an address in ON_PAGE still is the issue."""
        kind, text, found = finding.kind, response.text, response.status_code == 200
        if kind.startswith("exposed"):
            start = response.content[:200_000]
            return found and any(kind == name and pattern.search(start) for _, name, pattern in FILES)
        if kind == "listing":
            return found and bool(LISTING_RE.search(text))
        if kind == "robots":
            return found and "html" not in response.headers.get("Content-Type", "") and "disallow" in text.lower()
        if kind == "login-http":
            return kind in {kind for kind, *_ in page_content(response)}
        if kind == "error-trace":
            return bool(TRACE_RE.search(text))
        if kind == "found-path" and (status := re.search(r" answered (\d+) ", finding.evidence)):
            return (response.history or [response])[0].status_code == int(status[1])
        if kind in ("no-https", "http-no-redirect") and not response.url.startswith("http:"):
            return False
        return self._is_same(url, response)

    def _seen(self, url):
        """The page that the scan got at an address, or None."""
        return next((page for page in vars(self.ctx).get("pages", ()) if page.url == url), None)

    def _note_block(self, url, status):
        page = self._seen(url)  # the entered address may have been refused from the start, and then this is nothing new
        if status in BLOCKED and (page is None or page.status_code != status):
            self.blocked = status

    def _is_same(self, url, response):
        """Whether an answer is still the page that the scan looked at. Retake has not seen it before, and can only tell
        that it is no error."""
        if response not in self.same:
            page = self._seen(url)
            if page is None:  # an answer with an error status counts as false
                self.same[response] = response.status_code < 400
            elif (response.status_code, response.url) != (page.status_code, page.url):
                self.same[response] = False
            else:  # news and dates change, but most of a page stays
                before, now = (crawl.words(crawl.parsed(answer)) for answer in (page, response))
                self.same[response] = len(before & now) * 3 >= len(before | now)
        return self.same[response]

    # What to show

    def _window(self, url, find="", source=False, warn=False, response=None, frame_headers=None,
                framed=False):
        """A photo of the browser window at an address, or None if it leaves the target. If find is given, that text is
        selected and framed. source shows the page's code, and warn lets the browser stop at a bad certificate.
        frame_headers opens DevTools: it gets the response headers and returns which to frame, or None. framed shows the
        address inside ATTACKER."""
        response = response or self.ctx.client.get(url)
        self._note_block(url, response.status_code)
        if response.is_redirect:
            return None
        session = self.ctx.client.session
        echoed = session.redact(response.text) != response.text
        shown_as = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        readable = shown_as.startswith("text/") or shown_as.endswith(("html", "json", "xml", "javascript"))
        direct = (response.url.startswith("https:") or frame_headers or framed) and readable and not echoed
        if (frame_headers or framed) and not direct:
            return None
        address = ("view-source:" if source else "") + response.url
        if framed:
            address = "file:///clickjacking.html"  # answered below, because a Chromium from snap cannot read our files
            attacker = ATTACKER.replace("{shown}", self._safe(response.url)).replace("{address}", escape(response.url))
        requested, deadline = 0, time.monotonic() + MAX_SECONDS
        received = []  # the answer with the page, if the browser opened it itself
        hanging = set()  # live-update addresses that answer only when there is news, and are asked again and again

        def answer(route):
            nonlocal requested
            request = route.request
            if framed and request.url == address:
                return route.fulfill(body=attacker, content_type="text/html")
            requested += 1
            if request.method != "GET" or _risky(request.url) or self._leaves(request):
                return route.abort()
            path = request.url.partition("?")[0]
            if requested == 1 and (direct or warn):
                if self.ctx.client.stop.is_set():
                    return route.abort()
                self.ctx.client._wait()
                login = {"Authorization": session.authorization} if session.authorization else {}
                return route.continue_(headers=request.headers | login)
            if requested > MAX_REQUESTS or time.monotonic() > deadline or path in hanging:
                return route.abort()
            try:
                found = response if requested == 1 else self._fetch(request.url)
            except requests.Timeout:
                hanging.add(path)
                return route.abort()
            except Exception:  # the page goes on without it; take() notices if it was the Stop button
                return route.abort()
            kind = found.headers.get("Content-Type", "")
            if requested == 1 and not readable:
                kind = "text/plain; charset=utf-8"  # show it instead of downloading it
            # Pages can echo the login back. Latin-1 maps every byte, so nothing else changes.
            body = self.ctx.client.session.redact(found.content.decode("latin-1")).encode("latin-1")
            headers = {"Content-Type": kind}
            if shared := found.headers.get("Access-Control-Allow-Origin"):  # fonts and modules need it
                headers["Access-Control-Allow-Origin"] = shared
            # The browser cannot be handed a redirect.
            route.abort() if found.is_redirect else route.fulfill(status=found.status_code, body=body, headers=headers)

        from playwright.sync_api import Error
        context = self.browser.new_context(no_viewport=True, service_workers="block", accept_downloads=False,
                                           ignore_https_errors=not warn)
        try:
            if direct and session.cookie:
                context.add_cookies([{"name": name.strip(), "value": value.strip(), "url": response.url}
                                     for name, _, value in (pair.partition("=") for pair in session.cookie.split(";"))
                                     if name.strip()])
            context.route("**/*", answer)
            context.route_web_socket("**/*", lambda socket: socket.close())
            page = context.new_page()
            page.on("response", lambda answer: answer.url == response.url and received.append(answer))
            tools = devtools.DevTools(self.browser, context, page) if frame_headers else None
            try:
                page.goto(address, timeout=MAX_SECONDS * 1000)
            except Error:  # slow, so show what has loaded, or stopped at the certificate as wanted
                if not (warn or requested):
                    raise
            self.ctx.check_stop()
            if received and (firewall := firewall_in(received[0].headers)):
                raise Blocked(firewall, received[0].status)
            if received and received[0].status != response.status_code:
                self._note_block(url, received[0].status)
                return None  # the site answers the browser in another way
            if not (warn or framed) and not self.ctx.client.in_scope(page.url.removeprefix("view-source:")):
                return None
            frames = [page.evaluate(FIND, find)] if find else []
            if frames == [None]:
                return None
            if tools:
                sent, listed = tools.headers(response.url)
                listed = [(name, self._hide(name, value)) for name, value in listed]
                if (chosen := frame_headers(listed)) is None:
                    return None  # the browser got another answer, so the picture would not prove the issue
                places = tools.show(response.url, [(name, self._hide(name, value)) for name, value in sent], listed)
                if not places:
                    return None
                frames = [places[0][n] for n in chosen] or [places[1]]
            page.bring_to_front()
            page.wait_for_timeout(700)  # lets scripts and the window itself finish drawing
            inside = [frame for frame in page.main_frame.child_frames if self.ctx.client.in_scope(frame.url)]
            if framed and not (page.url == address and inside and inside[0].evaluate(VISIBLE)):
                return None  # the browser refused, or the page's own script broke out of the frame or hid itself
            self.ctx.check_stop()
            size = (devtools.WIDTH, devtools.HEIGHT) if tools else (WIDTH, HEIGHT)
            return _photo(self.screen, frames, size)
        finally:
            context.close()

    def _leaves(self, request):
        """Whether the page itself, rather than a frame inside it, is going to another site."""
        from playwright.sync_api import Error
        if not request.is_navigation_request() or self.ctx.client.in_scope(request.url):
            return False
        try:
            return not request.frame.parent_frame
        except Error:  # a new window, which has no frame yet
            return True

    def _fetch(self, url):
        """Get something a page asks for, from the target or from another host as a normal browser would."""
        for _ in range(5):
            if self.ctx.client.in_scope(url):
                response = self.ctx.client.get(url, wait=MAX_WAIT)
            else:
                target = parse_target(url)
                if _is_private(target.host) and not _is_private(self.ctx.target.host):
                    raise OutOfScope(url)  # a public site has no business in the tester's own network
                if target.host not in self.outside:
                    self.outside[target.host] = Client(target, rate=100, stop=self.ctx.client.stop)
                response = self.outside[target.host].get(url, wait=MAX_WAIT)
            if not response.is_redirect:
                break
            url = join(response.url, response.headers["Location"])
        return response

    def _live(self, url):
        if url not in self.responses:
            self.responses[url] = self.ctx.client.get(url)
        self._note_block(url, self.responses[url].status_code)
        return self.responses[url]

    def _source(self, url, text):
        """The page's source with the first line of some text selected."""
        lines = [line.strip() for line in text.split("\n") if line.strip()]
        return self._window(url, lines[0][:100], source=True) if lines else None

    def _key(self, finding):
        """The leaked key where it stands in the file, or None if it is no longer there."""
        response = self._live(finding.url)
        is_page = "html" in response.headers.get("Content-Type", "")
        if not is_page:
            response.encoding = "utf-8"
        text = response.text
        for place in find_keys(text).get((finding.kind, finding.param), []):
            numbers = re.match(r"line (\d+), column (\d+):.*?(\d+) characters", place).groups()
            line, column, length = map(int, numbers)
            key = text.split("\n")[line - 1][column - 1:column - 1 + length]
            return self._window(finding.url, key, source=is_page)

    def _cookie(self, finding):
        """The response that sets the cookie, or None if none does any more. It may be a redirect."""
        setter = re.search(r"^Set by (\S+)( for a visitor without the login)?", finding.evidence, re.M)
        address, without = setter.groups() if setter else (finding.url, None)
        if "[hidden]" in address:
            return None
        live = self.ctx.client.get(address, login=False) if without else self._live(address)
        for response in (*live.history, live):
            for kind, shown, name in weak_cookies(response):
                if (kind, name) == (finding.kind, finding.param):
                    # A cookie often gets another date or value each time, so DevTools is asked for the flag alone.
                    lacks = re.compile(rf"^{re.escape(name)}=(?!.*;\s*{FLAGS[kind]}\b)", re.I)
                    return (None if without else self._devtools(response, lacks)) or self._headers(
                        response.url, shown, note=(f"Cookie {name}", f"{FLAGS[kind]} is not set"), live=response)

    def _hide(self, name, value):
        """The value of a header without anything that logs someone in."""
        if name.lower() == "set-cookie":
            return hide_cookie(value).removeprefix("Set-Cookie: ")
        if name.lower() in ("cookie", "authorization"):
            return "[value hidden]"
        return self.ctx.client.session.redact(value)

    def _devtools(self, response, important, absent=None):
        """The page with DevTools open at its headers, or None if that does not prove the issue."""
        def choose(headers):
            names = {name.lower() for name, _ in headers}
            found = [n for n, (name, value) in enumerate(headers) if _matches(important, name, value)]
            # Unlike a missing header, a missing flag is proof only next to the cookie it belongs to.
            return found if found or absent and absent.lower() not in names else None
        try:
            return self._window(response.url, response=response, frame_headers=choose)
        except devtools.DevToolsError as error:
            self.ctx.log(f"DevTools could not be used for a screenshot ({str(error)[:200]}), so it shows the headers as a table.")

    def _headers(self, url, important, absent=None, note=None, sent=None, live=None):
        """The headers the server sent. Lines that occur in important are marked, and so is the one that is absent."""
        response = live or self._live(url)
        if not live and (image := self._devtools(response, important, absent)):
            return image
        rows = []
        for name, value in response.raw.headers.items():
            value = self._hide(name, value)
            rows.append(self._row(name, value, "found" if _matches(important, name, value) else ""))
        if absent and absent not in response.headers:
            note = absent, "not sent by the server"
        if note:
            rows.append(self._row(*note, "absent"))
        request = "".join(self._row(*pair) for pair in [("GET", response.url), *(sent or {}).items()])
        status = f"{response.status_code} {response.reason or ''}"
        self.paper.set_content(f"<!DOCTYPE html><style>{STYLE}</style><h2>Request</h2><table>{request}</table>"
                               f"<h2>Response: {self._safe(status)}</h2><table>{''.join(rows)}</table>")
        return self.paper.locator("body").screenshot()

    def _row(self, name, value, mark=""):
        return f"<tr class='{mark}'><td>{self._safe(name)}</td><td>{self._safe(value)}</td></tr>"

    def _version(self, name, version):
        """The place where the site itself gives the version away, or None if it is not found."""
        # The name must come just before the number, or an unrelated number would pass as proof.
        word = re.escape(name.split()[0])
        clue = re.compile(rf"{word}(?:(?!{word}).){{0,60}}?(?<![\d.]){re.escape(version)}(?!\d)", re.I)
        for url, text in self.ctx.scripts:
            if match := clue.search(text):
                return self._window(url, match[0])
        for page in self.ctx.pages:
            if match := clue.search(page.text):
                seen = clue.search(BeautifulSoup(page.text, "html.parser").get_text(" "))
                return seen and self._window(page.url, seen[0]) or self._window(page.url, match[0], source=True)
        missing = urljoin(self.ctx.target.url, "/" + secrets.token_hex(8))  # many servers sign their error pages
        response = self.ctx.client.get(missing)
        if match := clue.search(BeautifulSoup(response.text, "html.parser").get_text()):
            return self._window(missing, match[0], response=response)
        for page in self.ctx.pages:
            if any(clue.search(value) for value in page.headers.values()):
                still = any(clue.search(value) for value in self._live(page.url).headers.values())
                return self._headers(page.url, clue) if still else None

    def _safe(self, text):
        return escape(self.ctx.client.session.redact(text))


# Some pages hide themselves when they are in a frame.
VISIBLE = """() => [document.documentElement, document.body].every(part => part && part.checkVisibility(
    {opacityProperty: true, visibilityProperty: true}))"""

# Selects the text as a person would with the mouse, and returns where it is inside the window.
FIND = """text => {
    getSelection().removeAllRanges();
    if (!window.find(text, true)) return null;
    const range = getSelection().getRangeAt(0);
    const node = range.startContainer.nodeType === 1 ? range.startContainer : range.startContainer.parentElement;
    let box = range.getBoundingClientRect();
    if (box.top < 0 || box.bottom > innerHeight || box.left < 0 || box.right > innerWidth) {
        node.scrollIntoView({block: 'center'});
        box = range.getBoundingClientRect();
        scrollBy(Math.max(0, box.left - 200), box.top - innerHeight / 3);
        box = range.getBoundingClientRect();
    }
    return [box.left, box.top + outerHeight - innerHeight, box.width, box.height];
}"""


def _matches(important, name, value):
    if isinstance(important, tuple):
        return name in important
    if isinstance(important, re.Pattern):
        return bool(important.search(value))
    return f"{name}: {value}".lower() in important.lower()  # over HTTP/2 the names are in small letters


def _photo(screen, frames, size):
    """Read the virtual screen, which is a file in X's own image format, and frame the evidence in red."""
    data = screen.read_bytes()
    header = struct.unpack(">25I", data[:100])
    start, width, height, stride = header[0] + header[19] * 12, header[4], header[5], header[12]
    image = QImage(data[start:start + stride * height], width, height, stride, QImage.Format.Format_RGB32).copy(
        0, 0, *size)
    painter = QPainter(image)
    painter.setPen(QPen(QColor("#e00000"), 3))
    for frame in frames:
        painter.drawRect(QRect(*map(round, frame)).adjusted(-6, -5, 6, 5) & image.rect().adjusted(1, 1, -3, -3))
    painter.end()
    return _png(image)


def _png(image):
    buffer = QBuffer()
    buffer.open(QBuffer.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def _is_private(host):
    # shortcut: the name is looked up again to connect, so a DNS server that changes its answer could get past this.
    # Connect to the address checked here if hostile targets become common.
    return any(not ipaddress.ip_address(info[4][0].partition("%")[0]).is_global
               for info in socket.getaddrinfo(host, None))


def _risky(url):
    """A page's own script must not log out or delete something either."""
    path, _, query = unquote(url).partition("?")
    return crawl._risky(f"{path}?{query}") and not crawl.FILES.search(path)
