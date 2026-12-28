"""Command line and safe, self-contained report rendering."""
import argparse
import html
import json
import sys
from pathlib import Path
from . import __version__
from .audit import audit
from .transport import Page, ScanError, fetch

def fixture():
    return Page("https://example.invalid/",200,[
        ("Content-Type","text/html; charset=utf-8"),("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options","nosniff"),("Referrer-Policy","strict-origin-when-cross-origin"),
        ("Strict-Transport-Security","max-age=31536000")],
        b'<!doctype html><html lang="en"><head><title>Example documentation</title><meta name="description" content="A demo page"><meta name="viewport" content="width=device-width"></head><body><h1>Example</h1><img src="logo.svg"></body></html>', 42.0, 45.0)

def render_text(r):
    heading = f"LOTHSCAN v{__version__} | {'OFFLINE DEMO' if r.get('demo') else r['url']}"
    c = r["counts"]
    lines = [heading, f"HTTP {r['http_status']} | headers {r['final_response_header_ms']} ms | {r['body_bytes_read']} B",
             f"{c['pass']} pass / {c['review']} review / {c['unknown']} unknown", ""]
    category = None
    for check in r["checks"]:
        if category != check["category"]:
            lines += ["", check["category"].upper()]
            category = check["category"]
        lines.append(f"  [{check['state'].upper():7}] {check['check']}: {check['detail']}")
    return "\n".join(lines+["",r["limitations"]])

def render_html(r):
    esc = lambda x: html.escape(str(x), quote=True)
    items = []
    for x in r["checks"]:
        items.append(f'<tr><td>{esc(x["category"])}</td><td>{esc(x["check"])}</td><td><span class="{esc(x["state"])}">{esc(x["state"].upper())}</span></td><td>{esc(x["detail"])}</td></tr>')
    c = r["counts"]
    label = "Offline fixture · simulated timing" if r.get("demo") else "Single page · passive observation"
    cards = "".join(f'<div class="card"><small>{esc(k.upper())}</small><strong>{esc(v)}</strong></div>' for k,v in c.items())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>LOTHSCAN Quality Report</title>
    <style> *{{box-sizing:border-box}} body{{margin:0;background:#f3f6fb;color:#182334;font:15px/1.55 system-ui,sans-serif}}
    main{{max-width:1080px;margin:auto;padding:26px}} header{{background:#10233f;color:white;border-radius:18px;padding:30px}}
    .brand{{font-weight:800;letter-spacing:.18em;color:#83e3d0}} h1{{font-size:clamp(25px,5vw,42px);margin:12px 0 6px}}
    .url{{overflow-wrap:anywhere;color:#c1d7ee}} .grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:20px 0}}
    .card{{padding:18px;background:white;border:1px solid #dce4ed;border-radius:12px}} small{{font-weight:700;color:#546479}} strong{{display:block;font-size:32px}}
    .table{{overflow:auto;background:white;border-radius:12px;border:1px solid #dce4ed}} table{{border-collapse:collapse;width:100%}} th,td{{padding:12px 14px;text-align:left;border-bottom:1px solid #e1e7ef;vertical-align:top}} th{{background:#e6edf5}}
    span{{font-size:12px;font-weight:700;white-space:nowrap;border-radius:20px;padding:5px 8px}} .pass{{background:#dcfce7;color:#14532d}} .review{{background:#fef3c7;color:#78350f}} .unknown{{background:#e2e8f0;color:#334155}} footer{{color:#546479;margin-top:18px}}
    @media(max-width:480px){{main{{padding:12px}}header{{padding:20px}}.card{{padding:10px}} th,td{{padding:9px}}}}
    @media print{{
      @page{{margin:14mm}}
      body{{font-size:10pt;line-height:1.35}}
      main{{max-width:none;padding:0}}
      header,.grid,tr,footer{{break-inside:avoid}}
      header,.grid,thead{{break-after:avoid}}
      header{{padding:0}}
      h1{{font-size:18pt}}
      .grid{{margin:10pt 0;gap:6pt}}
      .card{{padding:6pt}}
      strong{{font-size:14pt}}
      .table{{overflow:visible;border:0}}
      table{{table-layout:fixed}}
      thead{{display:table-header-group}}
      th,td{{padding:5pt;overflow-wrap:anywhere;border:1px solid #777}}
      th:first-child{{width:18%}} th:nth-child(2){{width:24%}} th:nth-child(3){{width:16%}}
      span{{padding:0;white-space:normal;font-size:9pt}}
      body,header,.brand,.url,.card,small,.table,th,.pass,.review,.unknown,footer{{color:black;background:white;border-radius:0}}
    }}
    </style></head>
    <body><main><header><div class="brand">LOTHSCAN / v{esc(__version__)}</div><h1>Website quality report</h1><div>{esc(label)}</div><p class="url">{esc(r["url"])}</p><div>HTTP {esc(r["http_status"])} · Final headers {esc(r["final_response_header_ms"])} ms · {esc(r["body_bytes_read"])} bytes read</div></header>
    <div class="grid">{cards}</div><div class="table"><table><thead><tr><th scope="col">Area</th><th scope="col">Check</th><th scope="col">State</th><th scope="col">Observation</th></tr></thead><tbody>{"".join(items)}</tbody></table></div><footer>{esc(r["limitations"])}</footer></main></body></html>"""

def main(argv=None):
    ap = argparse.ArgumentParser(prog="lothscan",description="Passive, bounded one-page website quality report.")
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("url",nargs="?",help="Public URL; authorized sites only")
    target.add_argument("--demo",action="store_true",help="Offline example; no network")
    ap.add_argument("--format",choices=("text","json","html"),default="text")
    ap.add_argument("--output",type=Path,help="Write new report file (never overwrite)")
    ap.add_argument("--timeout",type=int,default=10,choices=range(1,31),metavar="1-30")
    ap.add_argument("--fail-on-review",action="store_true",help="Return code 2 if any review checks")
    ap.add_argument("--version",action="version",version=__version__)
    args = ap.parse_args(argv)
    try:
        r = audit(fixture() if args.demo else fetch(args.url,args.timeout))
        r["demo"]=args.demo
        data = (json.dumps(r,ensure_ascii=True,indent=2) if args.format=="json" else render_html(r) if args.format=="html" else render_text(r))+"\n"
        if args.output:
            with args.output.open("x",encoding="utf-8") as f:
                f.write(data)
        else:
            print(data,end="")
        return 2 if args.fail_on_review and r["counts"]["review"] else 0
    except (ScanError,OSError) as e:
        # No raw server values on errors.
        print("LOTHSCAN: "+(str(e) if isinstance(e,ScanError) else "Could not write report."),file=sys.stderr)
        return 1
