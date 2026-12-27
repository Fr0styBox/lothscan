"""Small bounded HTTP transport with public-address-only DNS pinning."""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit, urljoin

MAX_BODY = 1_048_576
MAX_REDIRECTS = 3
REDIRECTS = {301, 302, 303, 307, 308}


class ScanError(Exception):
    """A request was refused or failed."""


def normalize(url):
    if not isinstance(url, str) or len(url) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise ScanError("Invalid URL.")
    try:
        p = urlsplit(url)
        if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None:
            raise ValueError()
        port = p.port
        expected = 443 if p.scheme == "https" else 80
        if port is not None and port != expected:
            raise ValueError()
        if p.query or p.fragment:
            raise ScanError("Query strings and fragments are not accepted; scan a public page URL.")
        host = p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if "%" in host or len(host) > 253:
            raise ValueError()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) or any(len(x)>63 or x.startswith("-") or x.endswith("-") for x in host.split(".")):
                raise ValueError()
        netloc = "[" + host + "]" if ":" in host else host
        path = p.path or "/"
        if not path.isascii():
            raise ScanError("Use a percent-encoded ASCII path.")
        return urlunsplit((p.scheme, netloc, path, "", ""))
    except (ValueError, UnicodeError):
        raise ScanError("Only public HTTP(S) URLs on standard ports, without credentials, are allowed.") from None


def permitted(addr):
    ip = ipaddress.ip_address(addr)
    if getattr(ip, "ipv4_mapped", None) is not None:
        return False
    # Conservative exclusions also cover translation/transition and special-use
    # ranges whose ipaddress flags differ across supported Python versions.
    excluded = ("192.0.0.0/24","192.88.99.0/24","198.18.0.0/15","240.0.0.0/4") if ip.version == 4 else (
        "2001::/23","2002::/16","3fff::/20")
    if ip.version == 6 and ip not in ipaddress.ip_network("2000::/3"):
        return False
    if any(ip in ipaddress.ip_network(cidr) for cidr in excluded):
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local)


def resolve_public(host, port, resolver=socket.getaddrinfo):
    try:
        raw = resolver(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        addresses = []
        for family, kind, proto, _, sockaddr in raw:
            if family not in (socket.AF_INET, socket.AF_INET6) or not permitted(sockaddr[0]):
                raise ScanError("Host resolves to a non-public or unsupported address.")
            if (family, sockaddr) not in addresses:
                addresses.append((family, sockaddr))
        if not addresses:
            raise ScanError("No public address found.")
        return addresses
    except (OSError, ValueError):
        raise ScanError("Could not resolve a public address.") from None


class PinnedConnection(http.client.HTTPConnection):
    def __init__(self, url, address, timeout):
        p = urlsplit(url)
        super().__init__(p.hostname, port=443 if p.scheme == "https" else 80, timeout=timeout)
        self.address = address
        self.tls = p.scheme == "https"

    def connect(self):
        family, sockaddr = self.address
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(sockaddr)
            if self.tls:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
            self.sock = sock
        except BaseException:
            sock.close()
            raise


@dataclass
class Page:
    url: str
    status: int
    headers: list
    body: bytes
    header_ms: float
    elapsed_ms: float
    redirects: int = 0
    truncated: bool = False


def request_page(url, timeout=10, max_bytes=MAX_BODY):
    p = urlsplit(url)
    port = 443 if p.scheme == "https" else 80
    addresses = resolve_public(p.hostname, port)
    start = time.monotonic()
    # No retry on failure: one connection attempt per hop, no proxy or cookie jar.
    c = PinnedConnection(url, addresses[0], timeout)
    try:
        c.request("GET", p.path, headers={"User-Agent": "LOTHSCAN/0.1 (+passive website quality check)",
                  "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1", "Accept-Encoding": "identity", "Connection": "close"})
        r = c.getresponse()
        header_ms = (time.monotonic() - start) * 1000
        headers = r.getheaders()
        body = bytearray()
        truncated = False
        if r.status not in REDIRECTS:
            while len(body) <= max_bytes:
                if time.monotonic() - start > timeout:
                    raise ScanError("Response exceeded the time budget.")
                chunk = r.read1(min(65536, max_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    truncated = True
                    break
        return Page(url, r.status, headers, bytes(body[:max_bytes]), header_ms, (time.monotonic()-start)*1000, truncated=truncated)
    except (OSError, http.client.HTTPException, ValueError):
        raise ScanError("HTTP request failed or TLS certificate validation failed.") from None
    finally:
        c.close()


def fetch(url, timeout=10, request=request_page):
    url = normalize(url)
    start = urlsplit(url)
    visited = set()
    for hop in range(MAX_REDIRECTS + 1):
        if url in visited:
            raise ScanError("Redirect loop.")
        visited.add(url)
        page = request(url, timeout)
        page.redirects = hop
        if page.status not in REDIRECTS:
            return page
        locs = [v for k,v in page.headers if k.lower() == "location"]
        if len(locs) != 1:
            raise ScanError("Redirect lacks one unambiguous location.")
        next_url = normalize(urljoin(url, locs[0]))
        target = urlsplit(next_url)
        if target.hostname != start.hostname or (urlsplit(url).scheme == "https" and target.scheme != "https"):
            raise ScanError("Cross-host or HTTPS downgrade redirect refused; scan the intended URL directly.")
        url = next_url
    raise ScanError("Redirect limit reached.")
