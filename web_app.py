#!/usr/bin/env python3
"""KevPriority web demo (standard library only, for Render free tier).

Shows the bundled SAMPLE ranking, clearly labelled as sample data.
The real tool (kevpriority.py) downloads the live CISA KEV catalog
and EPSS scores; this page never pretends sample data is live.
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from kevpriority import build_parser, load_inputs
from ranking import rank_items


def ranked_sample(top=20):
    args = build_parser().parse_args(["--demo"])
    kev_entries, epss_scores, label = load_inputs(args)
    cve_ids = sorted(set(kev_entries) | set(epss_scores))
    return rank_items(cve_ids, kev_entries, epss_scores)[:top], label


def render_page():
    ranked, label = ranked_sample()
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
        "<td>{}</td><td>{}</td></tr>".format(
            i, html.escape(str(r["score"])), html.escape(str(r["band"])),
            html.escape(str(r["cve"])), "YES" if r["in_kev"] else "no",
            html.escape("-" if r["epss"] is None else f"{r['epss']:.2f}"),
            html.escape(str(r["due_date"] or "-")))
        for i, r in enumerate(ranked, 1))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KevPriority — Patch This First</title>
<style>body{{font-family:system-ui,sans-serif;background:#0d0d0e;color:#eee;
max-width:900px;margin:2rem auto;padding:0 1rem}}h1{{color:#f5c518}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #444;
padding:.4rem .6rem;text-align:left}}.demo{{background:#332b00;
border:1px solid #f5c518;padding:.6rem 1rem;border-radius:8px}}</style>
</head><body><h1>KevPriority — Patch This First</h1>
<p>Which vulnerability do you patch first? Confirmed-exploited
(CISA KEV) beats predicted risk (EPSS), and predicted risk beats
severity scores.</p>
<p class="demo"><strong>Demo:</strong> {html.escape(label)}.
Run <code>python kevpriority.py</code> locally for the live
CISA KEV + EPSS ranking.</p>
<table><tr><th>Rank</th><th>Score</th><th>Band</th><th>CVE</th>
<th>KEV</th><th>EPSS</th><th>Due date</th></tr>{rows}</table>
<p>Built by Master Creox. Defensive tool — patch order only.</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"status": "ok", "app": "kevpriority"}).encode()
            ctype = "application/json"
        elif self.path in ("/", "/index.html"):
            body = render_page().encode()
            ctype = "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
