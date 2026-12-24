#!/usr/bin/env python3
"""Build artex_iocs.csv, the lookup file used by the ARTEX NG-SIEM dashboard.

    python build_artex_iocs.py <stix-bundle.json> [threatdefence_iocs.csv] [more ...]

Each run merges the given files with the fixed FBI indicators in fbi_iocs.csv, removes
duplicates, and rewrites artex_iocs.csv next to this script. It accepts:
  *.json  STIX 2.1 bundles, for example an AlienVault OTX pulse export
  *.csv   frameworks/artex/splunk/lookups/artex_iocs.csv from
          https://github.com/ThreatDefence/agentic-attack-detections (MIT license)
 Python 3.8+, standard library only.
"""
import csv, ipaddress, json, re, sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
COLS = ["indicator", "ioc_type", "ioc_source", "ioc_context", "ioc_actor", "ioc_confidence", "ioc_valid_until"]
PATTERN = re.compile(r"\[\s*(ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*'([^']+)'\s*\]")
# Hosts shared by many unrelated customers: keep the full URL, never the bare host.
SHARED = re.compile(r"(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|pastebin\.com|discord(app)?\.com|t\.me|"
                    r"telegram\.org|google\.com|googleapis\.com|dropbox\.com|live\.com|sharepoint\.com|amazonaws\.com|"
                    r"cloudfront\.net|windows\.net)$", re.I)

TD_TYPES = {"ipv4": "ip", "domain": "domain", "url": "url", "sha256": "sha256"}
# Legitimate services that ARTEX merely uses. Matching on them would flag normal traffic;
# the dashboard's "Callback, tunnel and LLM services" widget covers them instead.
CONTEXT_ONLY = re.compile(r"^(Legitimate|AI model API|Optional|ARTEX update check endpoint)", re.I)

def main(paths):
    rows, skipped = {}, []

    def add(ind, typ, src, ctx, until="", actor="", conf=""):
        ind = ind.strip().lower() if typ != "url" else ind.strip()
        if typ == "ip" and "/" in ind:
            net = ipaddress.ip_network(ind, strict=False)
            if net.num_addresses > 256: skipped.append((ind, "range larger than /24")); return
            for ip in net: add(str(ip), typ, src, f"{ctx} (range {ind})", until, actor, conf)
            return
        if typ == "ip":
            try: ip = ipaddress.ip_address(ind)
            except ValueError: skipped.append((ind, "not an IP")); return
            if not ip.is_global: skipped.append((ind, "not public")); return
        if ind not in rows:
            rows[ind] = dict(zip(COLS, (ind, typ, src, ctx, actor, conf, until)))
            return
        r = rows[ind]
        if src not in r["ioc_source"].split(" + "):
            r["ioc_source"] += " + " + src
            if ctx and ctx not in r["ioc_context"]: r["ioc_context"] += "; " + ctx
        r["ioc_actor"] = r["ioc_actor"] or actor
        r["ioc_confidence"] = r["ioc_confidence"] or conf
        r["ioc_valid_until"] = max(r["ioc_valid_until"], until)

    with open(HERE / "fbi_iocs.csv", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            add(r["indicator"], r["ioc_type"], r["ioc_source"], r["ioc_context"])
    for p in paths:
        if str(p).lower().endswith(".csv"):
            n = 0
            with open(p, newline="", encoding="utf-8") as f:
                for r in csv.DictReader(f):
                    typ = TD_TYPES.get(r["type"])
                    if not typ: continue
                    if typ != "sha256" and CONTEXT_ONLY.match(r["context"]): skipped.append((r["value"], "legitimate service")); continue
                    actor = "" if r["actor"].startswith(("ARTEX operators", "Unattributed", "Unknown")) else r["actor"]
                    src = "FBI I-120526-PSA" if "I-120526" in r["source"] else "FBI FLASH-20261113-001" if "FLASH-20261113" in r["source"] else r["source"]
                    add(r["value"], typ, src, r["context"][:160], "", actor, r["confidence"]); n += 1
            print(f"{Path(p).name}: {n} indicators read")
            continue
        with open(p, encoding="utf-8") as f: bundle = json.load(f)
        n = 0
        for o in bundle.get("objects", []):
            if o.get("type") != "indicator" or o.get("revoked"): continue
            found = PATTERN.findall(o.get("pattern", ""))
            if not found: skipped.append((o.get("pattern", "")[:80], "unsupported pattern")); continue
            ctx, until = o.get("description") or o.get("name") or "ARTEX", o.get("valid_until", "")[:10]
            for kind, val in found:
                n += 1
                if kind == "url":
                    add(val, "url", "OTX", ctx, until)
                    host = urlsplit(val).hostname or ""
                    if re.fullmatch(r"[\d.]+", host): add(host, "ip", "OTX", ctx + " (URL host)", until)
                    elif host and not SHARED.search(host): add(host, "domain", "OTX", ctx + " (URL host)", until)
                else:
                    add(val, "domain" if kind == "domain-name" else "ip", "OTX", ctx, until)
        print(f"{Path(p).name}: {n} indicators read")

    out = HERE / "artex_iocs.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, COLS); w.writeheader()
        w.writerows(sorted(rows.values(), key=lambda r: (r["ioc_type"], r["indicator"])))
    counts = {}
    for r in rows.values(): counts[r["ioc_type"]] = counts.get(r["ioc_type"], 0) + 1
    print(f"wrote {out.name}: {len(rows)} rows {counts}; skipped {len(skipped)}")
    for s in skipped[:20]: print("  skipped:", *s)

if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit(__doc__)
    main(sys.argv[1:])
