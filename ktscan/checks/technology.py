import re
from copy import copy

from ..lookup import fingerprint_cpes
from .crawl import parsed

# Version comments that popular libraries keep at the top of their files, even when minified.
LIBRARIES = {
    "jQuery": r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
    "jQuery UI": r"jQuery UI - v(\d+\.\d+\.\d+)",
    "Bootstrap": r"Bootstrap(?:\.js|:[\w.-]+\.js)? v(\d+\.\d+\.\d+)",
    "AngularJS": r"AngularJS v(\d+\.\d+\.\d+)",
    "Vue.js": r"Vue\.js v(\d+\.\d+\.\d+)",
    "Moment.js": r"moment\.js[\s/!]*version\s*:\s*(\d+\.\d+\.\d+)",
    "Lodash": r"lodash (?:\(Custom Build\) )?(?:lodash\.com/license \| )?v?(\d+\.\d+\.\d+)",
}
MAX_ELEMENTS = 5000  # the library takes about a millisecond for each, and Stop has to wait for it


def technologies(ctx):
    """Fingerprint the pages we already fetched, then read version comments in the site's own scripts."""
    import tldextract
    import wappalyzer.core.analyzer as analyzer
    # The library would download a domain list we do not need; use its built-in copy.
    analyzer.tldextract.extract = tldextract.TLDExtract(suffix_list_urls=())

    # "fast" analyses this response only and sends no requests of its own, so the scope lock holds.
    found, signatures = set(_script_versions(ctx)), set()
    for page in ctx.pages:
        ctx.check_stop()
        # Fingerprinting is slow, and pages that load the same files give the same answer.
        signature = _signature(page)
        if signature not in signatures:
            signatures.add(signature)
            try:
                found |= {(name, tech["version"])
                          for name, tech in analyzer.analyze_from_response(_shortened(ctx, page), "fast").items()}
            except ValueError:  # the library does not expect malformed script addresses
                ctx.gap(f"Technologies could not be read from {page.url}, because it has a malformed script address.")
    versioned = {name for name, version in found if version}
    found = sorted((name, version) for name, version in found if version or name not in versioned)
    for name, version in found:
        ctx.technologies.append((name, version, fingerprint_cpes().get(name.lower(), "")))
        ctx.on_technology(name, version, fingerprint_cpes().get(name.lower(), ""), ctx.source)
    ctx.log(f"Technologies found: {len(found)}")


def _shortened(ctx, page):
    """The page, or if it is very large a copy with only the elements that say most about its software."""
    soup = parsed(page)
    if len(soup.find_all(True)) <= MAX_ELEMENTS:
        return page
    ctx.gap(f"Technologies were read from only the headers, scripts and links of {page.url}, because the page is very "
            "large.")
    short = copy(page)
    short._content = "".join(map(str, soup.find_all(["meta", "script", "link"], limit=MAX_ELEMENTS))).encode()
    short.encoding = "utf-8"
    return short


def _signature(page):
    soup = parsed(page)
    files = {tag.get("src") or tag.get("href") for tag in soup.find_all(["script", "link"])}
    generator = {tag.get("content") for tag in soup.find_all("meta", attrs={"name": "generator"})}
    return frozenset(files), frozenset(generator), page.headers.get("Server"), page.headers.get("X-Powered-By")


def _script_versions(ctx):
    for _, text in ctx.scripts:
        for name, pattern in LIBRARIES.items():
            match = re.search(pattern, text)
            if match:
                yield name, match[1]


def versions(ctx):
    """Check each detected version for end of support and known CVEs."""
    known = [tech for tech in ctx.technologies if tech[1]]
    if hidden := [name for name, version, _ in ctx.technologies if not version]:
        ctx.gap(f"No version was visible for {', '.join(hidden)}, so known vulnerabilities were not looked up.")
    for name, version, cpe in known:
        for finding in ctx.lookup.assess(name, version, cpe, ctx.places.get((name, version, cpe), ctx.target.origin + "/"),
                                         ctx.source):
            ctx.add(finding)
    ctx.gaps += ctx.lookup.missed
