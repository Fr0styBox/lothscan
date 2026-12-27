"""Passive signals, not vulnerability discovery or WCAG certification."""
from html.parser import HTMLParser
from urllib.parse import urlsplit
from collections import Counter
import re


class Signals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = []
        self.in_title = False
        self.lang = ""
        self.meta = {}
        self.canonical = False
        self.h1 = 0
        self.images = 0
        self.missing_alt = 0

    def handle_starttag(self, tag, attrs):
        d = {k: v or "" for k, v in attrs}
        if tag == "html":
            self.lang = d.get("lang", "").strip()
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            name = d.get("name", "").lower()
            if name:
                self.meta.setdefault(name, []).append(d.get("content", "").strip())
        elif tag == "link" and "canonical" in d.get("rel", "").lower().split():
            self.canonical |= bool(d.get("href", "").strip())
        elif tag == "h1":
            self.h1 += 1
        elif tag == "img":
            self.images += 1
            self.missing_alt += int("alt" not in d)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)


def audit(page):
    h = {}
    for key, val in page.headers:
        h.setdefault(key.lower(), []).append(val)
    checks = []
    def add(group, name, condition, good, review, unknown=None):
        state = "unknown" if condition is None else "pass" if condition else "review"
        detail = (unknown or "Not assessed.") if condition is None else good if condition else review
        checks.append({"category":group, "check":name, "state":state, "detail":detail})

    https = urlsplit(page.url).scheme == "https"
    add("Security", "HTTPS", https, "TLS certificate validated by the transport.", "Use HTTPS.")
    for key, name in [("content-security-policy","Content Security Policy"),("referrer-policy","Referrer Policy"),("permissions-policy","Permissions Policy")]:
        add("Security", name, any(x.strip() for x in h.get(key,[])), "Header present; policy strength not assessed.", "Consider a policy suited to the site.")
    add("Security", "MIME sniffing", any(x.lower().strip()=="nosniff" for x in h.get("x-content-type-options",[])), "nosniff present.", "Consider X-Content-Type-Options: nosniff.")
    add("Security", "HSTS", any(re.search(r"(?i)(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*\s*(?:;|$)", v) for v in h.get("strict-transport-security",[])) if https else None, "Positive max-age present.", "Consider HSTS after reviewing HTTPS readiness.", "Only meaningful on HTTPS.")
    frame = any(v.upper().strip() in {"DENY","SAMEORIGIN"} for v in h.get("x-frame-options",[])) or any(re.search(r"(?:^|;)\s*frame-ancestors\s+[^;]+",v,re.I) for v in h.get("content-security-policy",[]))
    add("Security", "Frame embedding policy", frame, "Embedding policy declared; effectiveness not assessed.", "Consider X-Frame-Options or CSP frame-ancestors.")
    add("Delivery", "HTTP status", 200 <= page.status < 300, "Successful HTTP response.", f"HTTP status {page.status}.")
    add("Delivery", "Bounded body", not page.truncated, "Body fit within the reading limit.", "HTML checks omitted for truncated responses.")
    media = h.get("content-type",[""])[0].split(";")[0].lower().strip()
    identity = all(x.lower().strip() in {"","identity"} for x in h.get("content-encoding",[]))
    html_ok = 200 <= page.status < 300 and media in {"text/html","application/xhtml+xml"} and not page.truncated and identity
    p = Signals()
    if html_ok:
        full = h.get("content-type",[""])[0]
        m = re.search(r"charset\s*=\s*['\"]?([a-zA-Z0-9_-]+)",full,re.I)
        enc = m.group(1) if m else "utf-8"
        try:
            p.feed(page.body.decode(enc,errors="replace"))
            p.close()
        except (LookupError, ValueError, AssertionError):
            html_ok = False
    def htmlcheck(group,name,cond,yes,no):
        add(group,name,cond if html_ok else None,yes,no,"HTML unavailable, unsupported, incomplete or non-successful.")
    htmlcheck("SEO","Page title",bool("".join(p.title).strip()),"Nonempty title found.","Add a descriptive title.")
    htmlcheck("SEO","Meta description",any(p.meta.get("description",[])),"Description present.","Consider a concise description.")
    htmlcheck("SEO","Canonical link",p.canonical,"Canonical link declared; destination not validated.","Consider a canonical URL when appropriate.")
    robot_values = p.meta.get("robots", []) + h.get("x-robots-tag",[])
    noindex = any(re.search(r"(?i)(?:^|[\s,:])(?:noindex|none)(?:$|[\s,])",v) for v in robot_values)
    htmlcheck("SEO","Indexing directive",not noindex,"No generic noindex/none detected.","Noindex/none declared; review against intended indexing.")
    htmlcheck("Accessibility","Document language",bool(p.lang),"Language declared; value not validated.","Specify the document language.")
    htmlcheck("Accessibility","Primary heading",p.h1==1,"One H1 found.","Review heading hierarchy (heuristic).")
    htmlcheck("Accessibility","Image alt attributes",p.missing_alt==0,f"All {p.images} observed images declare alt (text quality not evaluated).",f"{p.missing_alt} of {p.images} observed images lack alt.")
    htmlcheck("Accessibility","Viewport",any(p.meta.get("viewport",[])),"Viewport declaration present.","Consider a mobile viewport declaration.")
    states = dict(Counter(c["state"] for c in checks))
    return {"schema":1,"tool":"LOTHSCAN","url":page.url,"http_status":page.status,"redirects":page.redirects,
            "final_response_header_ms":round(page.header_ms,1),"final_response_elapsed_ms":round(page.elapsed_ms,1),
            "body_bytes_read":len(page.body),"body_truncated":page.truncated,"counts":{s:states.get(s,0) for s in ("pass","review","unknown")},"checks":checks,
            "limitations":"One bounded HTTP response; observations are not a security audit, search ranking, full accessibility test, or browser performance benchmark."}
