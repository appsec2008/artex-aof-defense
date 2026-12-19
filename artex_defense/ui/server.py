"""Local web UI for the ARTEX AOF defensive use cases.

Chapter: shared (all 24 chapters).
Pattern: every defensive use case gets a page a reader can test with —
plain-language explanation, a prefilled example, a run button that
executes the real chapter code, and a clear result with reasons.
Threat: example code nobody can run teaches nothing; a UI that executes
arbitrary input or binds beyond localhost would create the risk the book
warns about.
Defence: standard-library http.server only, binds 127.0.0.1 only, no
external network, form values are data passed to the defensive checks
(never executed as code) and are HTML-escaped wherever they are shown
back, request and field sizes are capped, and every page carries the
disclaimer in its footer. Binding localhost is not enough
on its own: the Host header must name this machine (a DNS-rebinding
site resolving to 127.0.0.1 gets 403), cross-origin form posts are
refused, malformed requests get clean 4xx pages (never a traceback or
a dropped connection), and responses carry CSP/no-store/nosniff
headers with no server banner.
Limits: a local teaching UI. No accounts, no persistence, no TLS; do not
expose it beyond your own machine.

Run:  python3 -m artex_defense.ui          (from the repository root)
Then open http://127.0.0.1:8765/
"""

import html
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from artex_defense.disclaimer import DISCLAIMER  # noqa: E402
from artex_defense.ui.demos_ch01_08 import DEMOS as _D1  # noqa: E402
from artex_defense.ui.demos_ch09_16 import DEMOS as _D2  # noqa: E402
from artex_defense.ui.demos_ch17_24 import DEMOS as _D3  # noqa: E402

DEMOS = sorted(_D1 + _D2 + _D3, key=lambda d: d["chapter"])
BY_ID = {d["id"]: d for d in DEMOS}

MAX_BODY = 64 * 1024          # bytes per POST
MAX_FIELD = 8000              # characters per form field

CSS = """
:root{--cream:#f7f0e2;--paper:#fffdf7;--ink:#26201a;--muted:#6b5d4f;
--navy:#1f4e79;--clay:#c15f3c;--line:#e2d5bd;--ok:#1e6b3a;--okbg:#e6f2e8;
--bad:#9c2b1b;--badbg:#f9e8e3;--infobg:#e9eff6}
*{box-sizing:border-box}
body{margin:0;background:var(--cream);color:var(--ink);
font-family:Georgia,'Times New Roman',serif;line-height:1.55}
header{background:var(--paper);border-bottom:3px solid var(--clay);
padding:1.4rem 1rem 1.1rem}
.wrap{max-width:980px;margin:0 auto;padding:0 1rem}
.eyebrow{font-family:Helvetica,Arial,sans-serif;letter-spacing:.14em;
text-transform:uppercase;font-size:.72rem;color:var(--clay);margin:0}
h1{margin:.25rem 0 .3rem;font-size:2rem;line-height:1.15;color:var(--navy)}
.sub{margin:0;color:var(--muted);max-width:44rem}
main{padding:1.4rem 0 2.2rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));
gap:1rem}
.card{background:var(--paper);border:1px solid var(--line);border-radius:10px;
padding:1rem 1.1rem}
.card h2{font-size:1.05rem;margin:.35rem 0 .4rem;line-height:1.3}
.card h2 a{color:var(--navy);text-decoration:none}
.card h2 a:hover{text-decoration:underline}
.card p{margin:.3rem 0;font-size:.93rem;color:#453a2f}
.chip{display:inline-block;font-family:Helvetica,Arial,sans-serif;
font-size:.7rem;letter-spacing:.1em;text-transform:uppercase;
color:#fff;background:var(--navy);border-radius:999px;padding:.15rem .6rem}
.pattern{font-style:italic;color:var(--muted);font-size:.88rem}
.panel{background:var(--paper);border:1px solid var(--line);border-radius:10px;
padding:1.2rem 1.3rem;margin-bottom:1.1rem}
.panel h2{color:var(--navy);margin:.2rem 0 .6rem;font-size:1.25rem}
label{display:block;font-family:Helvetica,Arial,sans-serif;font-size:.85rem;
font-weight:bold;margin:.9rem 0 .3rem}
input[type=text],textarea,select{width:100%;padding:.55rem .65rem;
border:1px solid #c9b992;border-radius:6px;background:#fff;color:var(--ink);
font-family:'Courier New',monospace;font-size:.92rem}
textarea{min-height:5.2rem;resize:vertical}
button{margin-top:1.1rem;background:var(--clay);color:#fff;border:0;
border-radius:6px;padding:.7rem 1.6rem;font-size:1rem;cursor:pointer;
font-family:Helvetica,Arial,sans-serif;font-weight:bold}
button:hover{background:#a34e30}
button:focus-visible,a:focus-visible,input:focus-visible,
textarea:focus-visible,select:focus-visible{outline:3px solid var(--navy);
outline-offset:2px}
.verdict{border-radius:10px;padding:1rem 1.2rem;margin-bottom:1.1rem;
border:1px solid var(--line)}
.verdict.allow{background:var(--okbg);border-left:6px solid var(--ok)}
.verdict.deny{background:var(--badbg);border-left:6px solid var(--bad)}
.verdict.info{background:var(--infobg);border-left:6px solid var(--navy)}
.verdict h2{margin:.1rem 0 .5rem;font-size:1.2rem}
.verdict ul{margin:.3rem 0 .3rem 1.1rem;padding:0}
.verdict li{margin:.25rem 0;overflow-wrap:anywhere}
.tag{font-family:Helvetica,Arial,sans-serif;font-weight:bold;
letter-spacing:.08em;text-transform:uppercase;font-size:.75rem}
.allow .tag{color:var(--ok)} .deny .tag{color:var(--bad)}
.info .tag{color:var(--navy)}
ol.exp li{margin:.55rem 0}
.expected{background:#f3ead6;border-radius:8px;padding:.7rem .9rem}
nav.pager{display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;
font-family:Helvetica,Arial,sans-serif;font-size:.9rem;margin-top:1.2rem}
nav.pager a{color:var(--navy)}
footer{border-top:1px solid var(--line);padding:1.2rem 0 2rem;
color:var(--muted);font-size:.88rem}
footer strong{color:var(--ink)}
@media (max-width:560px){h1{font-size:1.55rem}.panel{padding:1rem}}
"""


def esc(value):
    return html.escape(str(value), quote=True)


def page(title, body):
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            f"<title>{esc(title)} — ARTEX AOF Defensive Examples</title>\n"
            f"<style>{CSS}</style>\n</head>\n<body>\n{body}\n"
            "<footer><div class=\"wrap\"><p><strong>Disclaimer.</strong> "
            f"{esc(DISCLAIMER)}</p>"
            "<p>Local teaching UI for the defensive companion code of "
            "<em>ARTEX Design Patterns for Agentic Offensive Frameworks "
            "(AOF)</em> by Ken Huang and Jerry Huang (DistributedApps.ai). "
            "It runs on your machine only and makes no network calls.</p>"
            "</div></footer>\n</body>\n</html>\n")


def render_index():
    cards = []
    for d in DEMOS:
        cards.append(
            "<article class=\"card\">"
            f"<span class=\"chip\">Chapter {d['chapter']}</span>"
            f"<h2><a href=\"/{d['id']}\">{esc(d['title'])}</a></h2>"
            f"<p class=\"pattern\">{esc(d['pattern'])}</p>"
            f"<p>{esc(d['teach'])}</p></article>")
    body = (
        "<header><div class=\"wrap\">"
        "<p class=\"eyebrow\">ARTEX Design Patterns for Agentic Offensive "
        "Frameworks (AOF)</p>"
        "<h1>Defensive code examples</h1>"
        "<p class=\"sub\">One working defensive use case per chapter: "
        "detection, mitigation, or verification. Open a chapter, read what "
        "it teaches, change the example inputs, and run the real code. "
        "Everything runs locally; nothing is sent anywhere.</p>"
        "</div></header>"
        f"<main><div class=\"wrap\"><div class=\"grid\">{''.join(cards)}"
        "</div></div></main>")
    return page("All chapters", body)


def field_html(field, value):
    name, label, kind = field["name"], field["label"], field["kind"]
    fid = "f-" + name
    if kind == "textarea":
        control = (f"<textarea id=\"{fid}\" name=\"{name}\" "
                   f"maxlength=\"{MAX_FIELD}\">{esc(value)}</textarea>")
    elif kind == "select":
        options = "".join(
            f"<option value=\"{esc(o)}\""
            f"{' selected' if o == value else ''}>{esc(o)}</option>"
            for o in field["options"])
        control = f"<select id=\"{fid}\" name=\"{name}\">{options}</select>"
    else:
        control = (f"<input type=\"text\" id=\"{fid}\" name=\"{name}\" "
                   f"value=\"{esc(value)}\" maxlength=\"{MAX_FIELD}\">")
    return f"<label for=\"{fid}\">{esc(label)}</label>{control}"


def render_demo(demo, values=None, outcome=None):
    values = values or {f["name"]: f["default"] for f in demo["fields"]}
    idx = DEMOS.index(demo)
    prev_d = DEMOS[idx - 1] if idx > 0 else None
    next_d = DEMOS[idx + 1] if idx + 1 < len(DEMOS) else None
    pager = ["<a href=\"/\">All chapters</a>"]
    if prev_d:
        pager.append(f"<a href=\"/{prev_d['id']}\">&larr; Chapter "
                     f"{prev_d['chapter']}</a>")
    if next_d:
        pager.append(f"<a href=\"/{next_d['id']}\">Chapter "
                     f"{next_d['chapter']} &rarr;</a>")

    result_html = ""
    if outcome is not None:
        items = "".join(f"<li>{esc(ln)}</li>" for ln in outcome["lines"])
        label = {"allow": "Allowed", "deny": "Denied / flagged",
                 "info": "Result"}[outcome["verdict"]]
        result_html = (
            f"<section class=\"verdict {outcome['verdict']}\" "
            "aria-live=\"polite\">"
            f"<p class=\"tag\">{label}</p><h2>{esc(outcome['headline'])}</h2>"
            f"<ul>{items}</ul></section>")

    experiments = "".join(
        f"<li><strong>{esc(e['title'])}.</strong> {esc(e['instruction'])} "
        f"<em>Expected:</em> {esc(e['expected'])}</li>"
        for e in demo["experiments"])
    fields = "".join(field_html(f, values.get(f["name"], f["default"]))
                     for f in demo["fields"])
    body = (
        "<header><div class=\"wrap\">"
        f"<p class=\"eyebrow\">Chapter {demo['chapter']} · "
        f"{esc(demo['pattern'])}</p>"
        f"<h1>{esc(demo['title'])}</h1>"
        f"<p class=\"sub\">{esc(demo['teach'])}</p></div></header>"
        "<main><div class=\"wrap\">"
        f"{result_html}"
        "<section class=\"panel\"><h2>What this defends against</h2>"
        f"<p><strong>Threat.</strong> {esc(demo['threat'])}</p>"
        f"<p><strong>Defence.</strong> {esc(demo['defence'])}</p></section>"
        "<section class=\"panel\"><h2>Try it</h2>"
        f"<p class=\"expected\"><strong>Prefilled example:</strong> "
        f"{esc(demo['expected'])}</p>"
        f"<form method=\"post\" action=\"/{demo['id']}\">{fields}"
        "<button type=\"submit\">Run the defensive check</button></form>"
        "</section>"
        "<section class=\"panel\"><h2>Experiments</h2>"
        f"<ol class=\"exp\">{experiments}</ol></section>"
        f"<nav class=\"pager\">{''.join(pager)}</nav>"
        "</div></main>")
    return page(f"Chapter {demo['chapter']}: {demo['title']}", body)


_LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def _host_is_local(host_header):
    """True if a Host/Origin authority names this machine only."""
    if not host_header or not isinstance(host_header, str):
        return False
    authority = host_header.strip().lower()
    if authority.startswith("["):
        name, _, rest = authority[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        if rest and not rest.startswith(":"):
            return False
    else:
        name, _, port = authority.partition(":")
    if port and not port.isdigit():
        return False
    return name in _LOCAL_HOSTS


def _origin_is_local(origin):
    if origin == "null":
        return False
    parsed = urlparse(origin)
    return parsed.scheme in ("http", "https") \
        and _host_is_local(parsed.netloc)


def run_demo(demo, form):
    """Run one demo with size-capped string inputs; never raise to the user.

    A crafted value outside a <select>'s options, or a field longer
    than the cap, is refused outright: silently treating it as the
    benign default (or truncating it) could flip the verdict the
    reader is shown.
    """
    values = {}
    problems = []
    for f in demo["fields"]:
        submitted = form.get(f["name"]) or [f["default"]]
        raw = str(submitted[0])
        if len(raw) > MAX_FIELD:
            problems.append(
                f"{f['label']} is too long ({len(raw)} characters; "
                f"the limit is {MAX_FIELD}). Shorten it and run again.")
        if f["kind"] == "select" and raw not in f["options"]:
            problems.append(
                f"{f['label']} is not one of the choices on the form; "
                "pick a listed choice and run again.")
        values[f["name"]] = raw[:MAX_FIELD]
    if problems:
        return values, {"verdict": "deny",
                        "headline": "Input not accepted",
                        "lines": problems}
    try:
        outcome = demo["run"](dict(values))
        if outcome["verdict"] not in ("allow", "deny", "info"):
            raise ValueError("bad verdict")
        outcome = {"verdict": outcome["verdict"],
                   "headline": str(outcome["headline"])[:300],
                   "lines": [str(ln)[:2000] for ln in outcome["lines"]][:60]}
    except Exception as exc:  # defensive: a demo bug must not 500 the page
        # Keep the actionable part of the message; strip local paths.
        message = re.sub(r"(?:/[\w.-]+){2,}", "<path>", str(exc))[:300]
        outcome = {"verdict": "info",
                   "headline": "The check could not run on those inputs",
                   "lines": [f"{type(exc).__name__}: {message}",
                             "Try the prefilled example values."]}
    return values, outcome



class Handler(BaseHTTPRequestHandler):
    server_version = "ArtexDefenseUI"
    sys_version = ""            # no Python version in the banner
    timeout = 10                # slow clients cannot hold threads forever

    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, status, text, extra_headers=()):
        data = text.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                "form-action 'self'; base-uri 'none'; "
                "frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error_page(self, status, title, message, extra_headers=()):
        self._send(status, page(
            title,
            f"<main><div class=\"wrap\"><h1>{esc(title)}</h1>"
            f"<p>{esc(message)}</p>"
            "<p><a href=\"/\">All chapters</a></p></div></main>"),
            extra_headers)

    def _route(self):
        """Exact chapter route, or None. No traversal, no // tricks."""
        raw_path = self.path.split("?", 1)[0].split("#", 1)[0]
        if not raw_path.startswith("/") or raw_path.startswith("//") \
                or "\\" in raw_path or "%" in raw_path:
            return None
        path = raw_path.rstrip("/") or "/"
        return path

    def _host_ok(self, required):
        host = self.headers.get("Host")
        if host is None:
            return not required
        return _host_is_local(host)

    def do_GET(self):
        if not self._host_ok(required=False):
            self._error_page(403, "Forbidden",
                             "This local UI only answers to localhost "
                             "names (127.0.0.1 or localhost).")
            return
        path = self._route()
        if path == "/":
            self._send(200, render_index())
        elif path is not None and path[1:] in BY_ID:
            self._send(200, render_demo(BY_ID[path[1:]]))
        else:
            self._error_page(404, "Not found", "No such chapter page.")

    def do_POST(self):
        if not self._host_ok(required=True):
            self._error_page(403, "Forbidden",
                             "This local UI only answers to localhost "
                             "names (127.0.0.1 or localhost).")
            return
        origin = self.headers.get("Origin")
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        if (origin is not None and not _origin_is_local(origin)) \
                or fetch_site == "cross-site":
            self._error_page(403, "Forbidden",
                             "Cross-origin form posts are refused; open "
                             "the chapter page on this machine and use "
                             "its form.")
            return
        path = self._route()
        demo = BY_ID.get(path[1:]) if path else None
        if demo is None:
            self._error_page(404, "Not found", "No such chapter page.")
            return
        content_type = (self.headers.get("Content-Type") or "") \
            .split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self._error_page(415, "Unsupported media type",
                             "Submit the chapter form as-is "
                             "(application/x-www-form-urlencoded).")
            return
        if self.headers.get("Transfer-Encoding"):
            self._error_page(400, "Bad request",
                             "Chunked request bodies are not accepted; "
                             "send a Content-Length instead.")
            return
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.strip().isdigit():
            self._error_page(400, "Bad request",
                             "A numeric Content-Length header is "
                             "required.")
            return
        length = int(raw_length)
        if length > MAX_BODY:
            self._error_page(413, "Input too large",
                             "Keep each field short; this is a "
                             "teaching example.")
            return
        raw = self.rfile.read(length).decode("utf-8", "replace")
        # keep_blank_values: a field the reader cleared must run as
        # empty, not silently fall back to the prefilled example.
        form = parse_qs(raw, keep_blank_values=True, max_num_fields=100)
        values, outcome = run_demo(demo, form)
        self._send(200, render_demo(demo, values, outcome))

    def _method_not_allowed(self):
        self._error_page(405, "Method not allowed",
                         "Use GET to read a chapter page and POST to "
                         "run its check.",
                         extra_headers=(("Allow", "GET, POST"),))

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed

    def do_HEAD(self):
        # Same as GET; _send suppresses the body for HEAD.
        self.do_GET()


def make_server(port=8765):
    """Bind localhost only. Port 0 picks a free port (used by tests)."""
    if not isinstance(port, int) or isinstance(port, bool) \
            or not 0 <= port <= 65535:
        raise ValueError(
            f"port must be a whole number from 0 to 65535, got {port!r}")
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    return httpd


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) > 1 or (argv and not (argv[0].isdigit()
                                       and len(argv[0]) <= 5)):
        print("Usage: python3 -m artex_defense.ui [port]", file=sys.stderr)
        print("Then open http://127.0.0.1:8765/ (default port).",
              file=sys.stderr)
        return 2
    port = int(argv[0]) if argv else 8765
    try:
        server = make_server(port)
    except (ValueError, OSError) as exc:
        print(f"Cannot start the UI on port {port}: {exc}",
              file=sys.stderr)
        print("Pick a free port, e.g. python3 -m artex_defense.ui 8766",
              file=sys.stderr)
        return 2
    print(f"ARTEX defensive examples UI: http://127.0.0.1:{port}/")
    print("Local only. Press Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
