"""Uploads a report to KTScan Hub, the web app in server/. Nothing is sent unless the user presses a button."""
import re

import requests

from .net import parse_target
from .report import MAX_UPLOAD

LOCAL = ("localhost", "127.0.0.1", "::1")
CERTIFICATES = "/etc/ssl/certs/ca-certificates.crt"  # the system's, so that it can trust a company's own authority


class HubError(Exception):
    """A failure with a message written for the user."""


def parse_server(text):
    """The hub's address without a slash at the end, or raise ValueError with a message fit for the UI."""
    try:
        target = parse_target(text)
    except ValueError:
        raise ValueError("Enter the address of your hub in Settings, for example https://ktscan.example.com.") from None
    if target.scheme != "https" and target.host not in LOCAL:
        raise ValueError("The hub's address must start with https://, because reports can hold passwords.")
    return target.origin + target.path.rstrip("/")


def parse_token(text):
    if not re.fullmatch(r"ktscan_[\w-]+", text.strip(), re.A):
        raise ValueError("Paste an upload token in Settings. You create it on the Account page of the hub, and it "
                         "starts with ktscan_.")
    return text.strip()


def _send(method, server, token, body=None):
    with requests.Session() as http:
        http.trust_env = False  # a password for this host in ~/.netrc would replace the token
        http.verify = CERTIFICATES
        try:
            # Redirects are not followed, because they could take the report to another server.
            response = http.request(method, f"{server}/upload/", data=body, timeout=(8, 120), allow_redirects=False,
                                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        except requests.exceptions.SSLError:
            raise HubError("The secure connection to the hub failed. This computer may not trust its "
                           "certificate.") from None
        except requests.RequestException:
            raise HubError("The hub cannot be reached. Check its address, and if you are out of the office, connect to "
                           "the VPN first. Your scans are safe on this computer.") from None
    if response.status_code == 401:
        raise HubError("The hub did not accept the token. It may have been revoked. Create a new one on the Account "
                       "page of the hub.")
    if response.status_code == 413:
        raise HubError("The report is too large for the hub.")
    if response.status_code == 400:
        raise HubError("The hub could not read this report. It may be older than this app and need an update.")
    try:
        return response.json()["id" if body else "user"]
    except (ValueError, KeyError, TypeError):
        raise HubError(f"This address does not answer like a KTScan Hub (status {response.status_code}).") from None


def check(server, token):
    """The name of the person whose token this is."""
    return str(_send("GET", server, token))


def upload(server, token, text):
    """Send a report as report.to_json wrote it. Returns its address in the hub."""
    body = text.encode()
    if len(body) > MAX_UPLOAD:
        raise HubError(f"The report is too large to upload. The limit is {MAX_UPLOAD // 1024 // 1024} MB. Removing some "
                       "screenshots makes it smaller.")
    check(server, token)  # a server that refuses the token hangs up on a large report, and then cannot say why
    return f"{server}/reports/{int(_send('POST', server, token, body))}/"
