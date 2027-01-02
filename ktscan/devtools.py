"""Opens the browser's own DevTools next to a page and shows one response under Network > Headers.

There is no public way to do this, so it uses the inner parts of DevTools, which can change with any browser version.
Whatever goes wrong is a DevToolsError, and the caller then takes another kind of picture."""
import json
import time
from itertools import count

WIDTH, HEIGHT, PANEL = 1600, 1000, 860  # of the window, and the width of DevTools in it

# DevTools fetches source maps and settings from the target by itself, around the app, so that is off before the page opens.
OPEN = """
const {Settings} = await load('core/common/common.js'), {PageResourceLoader, TargetManager} = await load('core/sdk/sdk.js');
PageResourceLoader.PageResourceLoader.prototype.loadResource = async () => { throw new Error('Off'); };
const {ViewManager, InspectorView} = await load('ui/legacy/legacy.js');
for (let tries = 0; ; tries++) {
    try {
        Settings.Settings.instance();
        if (TargetManager.TargetManager.instance().primaryPageTarget() && InspectorView.InspectorView.instance().isShowing()) break;
    } catch (error) { if (tries > 100) throw error; }
    if (tries > 100) throw new Error('DevTools did not start');
    await new Promise(done => setTimeout(done, 50));
}
Settings.Settings.instance().createSetting('network-log-show-overview', true).set(false);  // more room for the headers
await ViewManager.ViewManager.instance().showView('network');
let split = InspectorView.InspectorView.instance();
while (split && !split.setSidebarSize) split = split.parentWidget();
split.setSidebarSize(PANEL);
"""
FIND = """
const {NetworkLog} = await load('models/logs/logs.js');
const request = NetworkLog.NetworkLog.instance().requests().findLast(r => r.url() === URL && r.resourceType().name() === 'document');
if (!request) throw new Error('The request is not listed');
"""
READ = FIND + """
const pairs = headers => headers.map(({name, value}) => [name, value]);
return {sent: pairs(request.requestHeaders()), received: pairs(request.sortedResponseHeaders)};
"""
# Puts back what READ returned, without its secrets, and gives the places of the wanted rows in the window.
SHOW = FIND + """
const {Revealer} = await load('core/common/common.js'), {UIRequestLocation} = await load('panels/network/forward/forward.js');
const headers = pairs => pairs.map(([name, value]) => ({name, value}));
request.setRequestHeaders(headers(SENT));
request.responseHeaders = headers(RECEIVED);
request.originalResponseHeaders = headers(RECEIVED);  // or it marks hidden values as changed by the user
await Revealer.reveal(UIRequestLocation.UIRequestLocation.tab(request, 'headers-component'));
const all = (root, selector) => [...root.querySelectorAll('*')].flatMap(
    e => [...(e.matches(selector) ? [e] : []), ...(e.shadowRoot ? all(e.shadowRoot, selector) : [])]);
let part, rows = [];
for (let tries = 0; tries < 40 && rows.length !== RECEIVED.length; tries++) {
    await new Promise(done => setTimeout(done, 50));
    part = all(document, 'details[aria-label="Response headers" i]')[0];
    rows = part ? all(part, '.row').filter(row => row.querySelector('.header-name')) : [];
}
if (rows.length !== RECEIVED.length) throw new Error('The headers are not shown as expected');
document.activeElement?.blur();
if (part.getBoundingClientRect().bottom > innerHeight)
    all(document, 'details[aria-label="General" i] > summary')[0]?.click();
await new Promise(done => setTimeout(done, 300));
const box = e => { const {left, top, width, height} = e.getBoundingClientRect(); return [left, top, width, height]; };
return {rows: rows.map(row => [row.querySelector('.header-name').textContent.trim(), box(row)]),
        part: box(part), height: innerHeight};
"""


class DevToolsError(Exception):
    pass


class DevTools:
    """Open it before the page loads, because it lists only what is requested after that."""

    def __init__(self, browser, context, page):
        from playwright.sync_api import Error
        self.page, self.answers, self.numbers = page, {}, count(1)
        try:
            self.browser, own = browser.new_browser_cdp_session(), context.new_cdp_session(page)
            window = own.send("Browser.getWindowForTarget")["windowId"]
            own.send("Browser.setWindowBounds", {"windowId": window, "bounds": {"left": 0, "top": 0, "width": WIDTH, "height": HEIGHT}})
            target = own.send("Target.getTargetInfo")["targetInfo"]["targetId"]
            opened = self.browser.send("Target.openDevTools", {"targetId": target})["targetId"]
            self.browser.on("Target.receivedMessageFromTarget", self._receive)
            self.session = self.browser.send("Target.attachToTarget", {"targetId": opened, "flatten": False})["sessionId"]
        except Error as error:
            raise DevToolsError(error.message.partition("\n")[0]) from None
        self._wait_until_loaded()
        self._run(OPEN, PANEL=PANEL)

    def _wait_until_loaded(self):
        """On a slow computer the window is still empty at first, and nothing of DevTools can be loaded there."""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if self._run("return location.protocol;") == "devtools:":
                    return
            except DevToolsError:  # the empty page was replaced before it could answer
                pass
            self.page.wait_for_timeout(50)
        raise DevToolsError("DevTools did not open")

    def headers(self, url):
        """The request and response headers of the page as DevTools has them, in the order in which it lists them."""
        found = self._run(READ, URL=url)
        return found["sent"], found["received"]

    def show(self, url, sent, received):
        """Show these headers. Returns the place of each response header in the window and that of their whole list, or
        None if they do not all fit, because then nobody could see that one is missing."""
        shown = self._run(SHOW, URL=url, SENT=sent, RECEIVED=received)
        if [name.lower() for name, _ in shown["rows"]] != [name.lower() for name, _ in received]:
            raise DevToolsError("The headers are in another order")
        _, top, _, height = shown["part"]
        if top < 0 or top + height > shown["height"]:
            return None
        above = self.page.evaluate("outerHeight") - shown["height"]
        places = [[left, top + above, width, height]
                  for left, top, width, height in (*(place for _, place in shown["rows"]), shown["part"])]
        return places[:-1], places[-1]

    def _receive(self, event):
        if event["sessionId"] == self.session:
            answer = json.loads(event["message"])
            self.answers[answer.get("id")] = answer

    def _run(self, code, **values):
        """Run code inside DevTools and return its result. Values are passed as JSON, so a site cannot add code."""
        from playwright.sync_api import Error
        names = "".join(f"const {name} = {json.dumps(value)};" for name, value in values.items())
        number = next(self.numbers)
        message = {"id": number, "method": "Runtime.evaluate", "params": {
            "expression": f"(async () => {{ const load = path => import('./' + path); {names} {code} }})()",
            "awaitPromise": True, "returnByValue": True}}
        try:
            self.browser.send("Target.sendMessageToTarget", {"sessionId": self.session, "message": json.dumps(message)})
            for _ in range(200):
                if number in self.answers:
                    break
                self.page.wait_for_timeout(50)
        except Error as error:
            raise DevToolsError(error.message.partition("\n")[0]) from None
        answer = self.answers.pop(number, {}).get("result", {})
        if "result" not in answer or "exceptionDetails" in answer:
            raise DevToolsError(str(answer.get("exceptionDetails", {}).get("exception", {}).get("description", "No answer")))
        return answer["result"].get("value")
