import json
import argparse
import re
import time
import traceback
import shutil
import socket
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
from sys import exit

# ----------------------------
# Configuration / constants
# ----------------------------
SYMBOLS = {
    "normal": "[-]",
    "info": "[*]",
    "warn": "[!]",
    "error": "[ㄨ]",
    "fatal": "[#]",
}

COLORS = {
    "normal": "green",
    "info": "cyan",
    "warn": "yellow",
    "error": "red",
    "fatal": "dark_red",
}

TRACKING_KEYWORDS = [
    "analytics", "ga-", "google-analytics", "gtag", "gtm", "facebook", "fbq", "mixpanel",
    "segment", "hotjar", "matomo", "cookie", "consent", "tracked", "doubleclick", "ads",
    "adservice", "advert", "tracker", "amplitude", "heap"
]

SENSITIVE_FIELD_TYPES = ["password", "email", "tel", "cc-number", "credit", "name", "ssn"]
SENSITIVE_PARAM_NAMES = ["password", "pass", "pwd", "token", "auth", "credit", "card", "ssn", "email"]

COMMON_SUBDOMAINS = [
    "www", "home", "site", "web", "start", "main",
    "login", "signin", "logout", "auth", "authentication", "register", "signup", "account", "user", "users", "sso", "oauth", "idp", "identity",
    "mail", "webmail", "smtp", "imap", "pop3", "email", "emails", "mx", "newsletters", "mail2",
    "admin", "admin2", "superadmin", "cpanel", "dashboard", "dashboard2", "panel", "console", "sys", "system", "control", "manage", "monitor", "root", "settings", "config", "setup",
    "dev", "dev1", "dev2", "dev-old", "test", "test1", "test2", "qa", "qa1", "ci", "build", "builds", "debug", "release", "staging", "sandbox", "demo", "alpha", "beta", "preprod", "pre-production", "preview", "internal", "experimental", "new", "old", "legacy",
    "api", "api1", "api2", "api-v1", "api-v2", "service", "services", "backend", "microservice", "gateway", "node", "edge",
    "cdn", "cdn1", "cdn2", "static", "assets", "files", "media", "img", "images", "js", "css", "resources", "fonts",
    "db", "database", "databases", "sql", "mysql", "pgsql", "postgres", "mongo", "redis", "cache", "data", "backup", "backups", "dump",
    "shop", "store", "cart", "buy", "checkout", "payment", "payments", "billing", "invoice", "orders", "order", "pay", "pricing", "subscribe", "subscription", "products", "product",
    "help", "support", "faq", "contact", "contacts", "chat", "zendesk", "assist", "care", "customer", "clients", "status", "uptime",
    "blog", "press", "media", "news", "promo", "campaign", "marketing", "ads", "newsletter", "stories", "video", "videos",
    "ns1", "ns2", "dns", "whois", "vpn", "firewall", "router", "proxy", "proxies", "ip", "bastion", "jump", "edge", "relay",
    "us", "uk", "eu", "au", "ca", "cn", "de", "fr", "es", "jp", "kr", "in", "br", "ru", "sa", "mx", "asia", "global", "intl", "locale", "en", "en-us", "mobile", "m", "wap",
    "honeypot", "trap", "testserver", "localhost", "null", "void", "zero", "0", "admin-dev", "config-old", "unsecure", "open", "trash", "garbage", "trial", "temp", "tmp", "test-env", "test-api", "broken", "error", "404", "403", "devnull",
    "partners", "affiliate", "affiliates", "vendor", "vendors", "external", "outsourcing", "thirdparty", "reseller", "partner", "integration", "integrations",
    "v1", "v2", "v3", "v4", "v5", "v1-api", "v2-api", "v1-dev", "v2-dev", "v1-staging", "v1-test", "v1beta", "v2beta", "v3beta"
]

# ----------------------------
# Rich console helpers
# ----------------------------
console = Console()

def symbol_text(level: str, message: str, bold: bool = False) -> Text:
    symbol = SYMBOLS.get(level, "[-]")
    color = COLORS.get(level, "green")
    t = Text.assemble((f"{symbol} ", color), (message, color))
    if bold:
        t.stylize("bold")
    return t

def log(level: str, message: str, bold: bool = False):
    console.print(symbol_text(level, message, bold=bold))

def log_panel(level: str, title: str, body: str):
    color = COLORS.get(level, "green")
    panel = Panel.fit(Text(body), title=Text(title, style=color), border_style=color)
    console.print(panel)

def safe_filename(url: str):
    # Use only hostname, replace non-alphanum with _
    host = urlparse(url).hostname or "site"
    return re.sub(r'[^A-Za-z0-9_-]', '_', host)

# ----------------------------
# Terminal UI: logo + divider
# ----------------------------
def render_header():
    width = shutil.get_terminal_size((80, 20)).columns
    logo = """
███   ██   ▄█▄    █  █▀     ▄███▄ ▀▄    ▄ ▄███▄   
█  █  █ █  █▀ ▀▄  █▄█       █▀   ▀  █  █  █▀   ▀  
█ ▀ ▄ █▄▄█ █   ▀  █▀▄       ██▄▄     ▀█   ██▄▄    
█  ▄▀ █  █ █▄  ▄▀ █  █      █▄   ▄▀  █    █▄   ▄▀ 
███      █ ▀███▀    █       ▀███▀  ▄▀     ▀███▀   
        █          ▀                              
       ▀
"""
    lines = logo.strip("\n").split("\n")
    for line in lines:
        left_pad = max((width - len(line)) // 2, 0)
        console.print(" " * left_pad + line)
    console.print("─" * width)

# ----------------------------
# Utilities
# ----------------------------
def is_third_party(request_url: str, main_host: str) -> bool:
    try:
        host = urlparse(request_url).hostname or ""
        return host and (host != main_host and not host.endswith("." + main_host))
    except Exception:
        return False

def looks_like_tracking_url(url: str) -> bool:
    lurl = url.lower()
    return any(k in lurl for k in TRACKING_KEYWORDS)

def extract_query_params(body_or_url: str):
    try:
        parts = re.split(r"[?&]", body_or_url)
        params = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                params[k] = v
        return params
    except Exception:
        return {}

def document_cookie_shim():
    # Placeholder for comparison, returns empty string
    return ""

# ----------------------------
# Subdomain scanner
# ----------------------------
import concurrent.futures

def sniffer_bruteforce(domain):
    found = []
    for sub in COMMON_SUBDOMAINS:
        full_domain = f"{sub}.{domain}"
        try:
            socket.gethostbyname(full_domain)
            found.append(full_domain)
            log("info", f"Subdomain found by bruteforce: {full_domain}")
        except socket.gaierror:
            pass
    return found

def sniffer_dummy_google(domain):
    # Dummy sniffer simulating cert/log scraping
    time.sleep(1)
    candidates = [f"accounts.{domain}", f"blog.{domain}"]
    for sub in candidates:
        log("info", f"Subdomain found by dummy_google: {sub}")
    return candidates

def sniffer_dummy_cert(domain):
    # Dummy sniffer simulating cert transparency logs
    time.sleep(1)
    candidates = [f"shop.{domain}", f"dev.{domain}"]
    for sub in candidates:
        log("info", f"Subdomain found by dummy_cert: {sub}")
    return candidates

def scan_subdomains(domain, timeout=10):
    sniffers = [
        sniffer_bruteforce,
        sniffer_dummy_google,
        sniffer_dummy_cert
    ]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(sniffers)) as executor:
        futures = {executor.submit(s, domain): s.__name__ for s in sniffers}
        try:
            for future in concurrent.futures.as_completed(futures, timeout=timeout):
                sniffer_name = futures[future]
                try:
                    subs = future.result()
                    if subs:
                        results.extend(subs)
                except Exception as e:
                    log("warn", f"Subdomain sniffer '{sniffer_name}' failed: {e}")
        except concurrent.futures.TimeoutError:
            log("warn", "Subdomain sniffers timed out")

    unique_subs = set(results)
    live_subdomains = []
    for sub in unique_subs:
        try:
            socket.gethostbyname(sub)
            live_subdomains.append(sub)
        except socket.gaierror:
            pass

    log("info", f"Total unique live subdomains found for {domain}: {len(live_subdomains)}")
    return live_subdomains


# ----------------------------
# JS helpers to run in page
# ----------------------------
PAGE_JS_INDEXEDDB = """
() => {
  const result = {supported:false, list:[], errors:[]};
  try {
    if (indexedDB && indexedDB.databases) {
      result.supported = true;
      return indexedDB.databases().then(dbs => {
        result.list = dbs.map(d => ({name: d.name, version: d.version}));
        return result;
      }).catch(e => { result.errors.push('databases() failed: ' + e.message); return result; });
    } else {
      result.supported = false;
      result.errors.push('indexedDB.databases() not available in this browser');
      return result;
    }
  } catch (err) {
    result.errors.push(err.message || String(err));
    return result;
  }
}
"""

PAGE_JS_STORAGE_SUMMARY = """
() => {
  try {
    const local = Object.keys(window.localStorage || {}).slice(0, 200);
    const session = Object.keys(window.sessionStorage || {}).slice(0, 200);
    return {
      localStorageKeys: local,
      sessionStorageKeys: session,
      userAgent: navigator.userAgent || null,
      cookies: document.cookie || ""
    }
  } catch (e) {
    return {error: e.message || String(e)}
  }
}
"""

PAGE_JS_TEXT_CONTENT = """
() => {
  try {
    const candidates = [];
    const all = Array.from(document.querySelectorAll('div,section,aside,form'));
    for (const el of all.slice(0, 120)) {
      const txt = (el.innerText || "").toLowerCase().trim().slice(0, 400);
      if (!txt) continue;
      candidates.push({tag: el.tagName, id: el.id || null, classes: el.className || null, text: txt});
    }
    return candidates;
  } catch (e) {
    return {error: e.message || String(e)}
  }
}
"""

# ----------------------------
# Analysis helpers
# ----------------------------
def analyze_script_text(url: str, text: str):
    findings = []
    low = (text or "").lower()
    for kw in TRACKING_KEYWORDS:
        if kw in low:
            findings.append(f"found keyword '{kw}' in resource ({url})")
    if re.search(r"[^\s]{200,}", text or ""):
        findings.append("very long continuous token detected — possible minified/obfuscated script")
    if "document.cookie" in low:
        findings.append("uses document.cookie (explicit setting/reading cookies detected)")
    if "localstorage" in low or "localStorage" in (text or ""):
        findings.append("accesses localStorage")
    if "indexeddb" in low:
        findings.append("mentions IndexedDB API")
    if re.search(r"\bfetch\s*\(", text or "") or "new XMLHttpRequest" in text:
        findings.append("contains fetch() or XMLHttpRequest usage (network calls from client-side code)")
    return findings

def summarize_request(req):
    try:
        return f"{req.method} {req.url} [{req.resource_type}]"
    except Exception:
        return f"{req.method} {req.url}"

# ----------------------------
# Main audit logic
# ----------------------------
def audit_url(url: str, headful: bool = False, timeout: int = 30000, wait_after_load: int = 3,
              output_json: str = None, scan_subdomains_flag: bool = False):
    render_header()
    log("info", f"Starting Back Eye audit for: {url}", bold=True)

    results = {
        "url": url,
        "timestamp": time.time(),
        "resources": [],
        "cookies": [],
        "localStorageKeys": [],
        "sessionStorageKeys": [],
        "indexedDB": {},
        "page_text_candidates": [],
        "events": [],
        "warnings": [],
        "errors": []
    }

    parsed_main = urlparse(url)
    main_host = parsed_main.hostname or ""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=not headful)
            context = browser.new_context()
            page = context.new_page()

            def on_request(req):
                results["events"].append({"type": "request", "timestamp": time.time(), "method": req.method, "url": req.url})
                short = summarize_request(req)
                log("normal", f"Requested: {short}")

            page.on("request", on_request)

            def on_response(resp):
                try:
                    status = resp.status
                    rtype = resp.request.resource_type
                    urlr = resp.url
                    host_third = is_third_party(urlr, main_host)
                    entry = {"url": urlr, "status": status, "resource_type": rtype, "third_party": host_third}

                    if rtype in ("document", "script", "stylesheet", "xhr", "fetch"):
                        try:
                            body_bytes = resp.body()
                            body_text = body_bytes.decode(errors="ignore")  
                            entry["body_snippet"] = body_text[:400]

                            findings = analyze_script_text(urlr, body_text)
                            if findings:
                                entry["findings"] = findings
                                for f in findings:
                                    log("info", f"Analysis: {f} — in resource {urlr}")
                                    if any(k in f.lower() for k in ("analytics","tracker","cookie","tracking")):
                                        results["warnings"].append({"url": urlr, "finding": f})

                        except Exception as e:
                            entry["body_error"] = str(e)
                            log("warn", f"Could not read body for {urlr}: {e}")

                    results["resources"].append(entry)

                    if host_third and looks_like_tracking_url(urlr):
                        log("warn", f"Third-party tracking-ish resource: {urlr}")
                        results["warnings"].append({"url": urlr, "reason": "third_party_tracking_keyword"})

                    if 500 <= status < 600:
                        log("error", f"Server error {status} from {urlr}")
                        results["errors"].append({"url": urlr, "status": status})
                except Exception as e:
                    log("error", f"Exception in response handler: {e}")

            page.on("response", on_response)

            def on_console(msg):
                text = msg.text
                log("info", f"Page console: {text}")
                results["events"].append({"type": "console", "text": text, "timestamp": time.time()})
            page.on("console", on_console)

            def on_page_error(err):
                log("error", f"Page error: {err}")
                results["errors"].append({"error": str(err)})
            page.on("pageerror", on_page_error)

            log("info", f"Navigating to {url} ...")
            try:
                page.goto(url, timeout=timeout, wait_until="domcontentloaded")
            except PWTimeout:
                log("warn", f"Navigation timed out after {timeout}ms, continuing with what loaded.")
                results["warnings"].append({"reason": "navigation_timeout", "timeout_ms": timeout})
            except Exception as e:
                log("fatal", f"Failed to navigate: {e}")
                results["errors"].append({"error": "navigation_failed", "detail": str(e)})

            log("normal", f"Waiting {wait_after_load}s for additional network activity...")
            time.sleep(wait_after_load)

            try:
                cookies = context.cookies()
                results["cookies"] = cookies
                if cookies:
                    log("info", f"Found {len(cookies)} cookies.")
                    for c in cookies:
                        cookie_line = f"{c.get('name')} (domain={c.get('domain')}, path={c.get('path')}, httpOnly={c.get('httpOnly')}, secure={c.get('secure')})"
                        if is_third_party(c.get("domain", ""), main_host):
                            log("warn", f"Third-party cookie: {cookie_line}")
                            results["warnings"].append({"cookie": c, "reason": "third_party_cookie"})
                        else:
                            log("normal", f"Cookie: {cookie_line}")
                else:
                    log("normal", "No cookies detected.")
            except Exception as e:
                log("error", f"Error fetching cookies: {e}")
                results["errors"].append({"error": "cookie_fetch_failed", "detail": str(e)})

            try:
                storage_summary = page.evaluate(PAGE_JS_STORAGE_SUMMARY)
                if "error" in storage_summary:
                    log("error", f"Storage JS error: {storage_summary['error']}")
                else:
                    results["localStorageKeys"] = storage_summary.get("localStorageKeys", [])
                    results["sessionStorageKeys"] = storage_summary.get("sessionStorageKeys", [])
                    ua = storage_summary.get("userAgent")
                    if ua:
                        log("info", f"User-Agent: {ua}")
                    if results["localStorageKeys"]:
                        log("warn", f"localStorage keys: {', '.join(results['localStorageKeys'][:10])} (showing up to 10)")
                    if results["sessionStorageKeys"]:
                        log("info", f"sessionStorage keys: {', '.join(results['sessionStorageKeys'][:10])}")
                    js_cookies = storage_summary.get("cookies", "")
                    if js_cookies:
                        # Compare with shim just to avoid useless prints; adjust as needed
                        if js_cookies != document_cookie_shim():
                            log("info", f"document.cookie (via JS): {js_cookies}")
            except Exception as e:
                log("error", f"Error querying storage: {e}")
                results["errors"].append({"error": "storage_eval_failed", "detail": str(e)})

            try:
                idb_result = page.evaluate(PAGE_JS_INDEXEDDB)
                results["indexedDB"] = idb_result
                if idb_result.get("supported"):
                    names = [d.get("name") for d in idb_result.get("list", []) if d.get("name")]
                    log("info", f"IndexedDB reported databases: {names}")
                else:
                    log("info", "IndexedDB enumeration not supported/available in this browser.")
                    if idb_result.get("errors"):
                        for e in idb_result.get("errors", []):
                            log("warn", f"IndexedDB note: {e}")
            except Exception as e:
                log("error", f"IndexedDB check failed: {e}")
                results["errors"].append({"error": "indexeddb_check_failed", "detail": str(e)})

            try:
                text_candidates = page.evaluate(PAGE_JS_TEXT_CONTENT)
                results["page_text_candidates"] = text_candidates
                found_banners = []
                for cand in (text_candidates or [])[:120]:
                    txt = (cand.get("text") or "").lower()
                    if any(k in txt for k in ["cookie", "consent", "privacy", "accept", "agree", "opt-in", "opt-out"]):
                        found_banners.append(cand)
                if found_banners:
                    log("warn", f"Possible cookie/consent banners detected (showing up to 5).")
                    for c in found_banners[:5]:
                        summary = f"tag={c.get('tag')} id={c.get('id')} classes={c.get('classes')}"
                        snippet = (c.get('text') or "")[:180].replace("\n", " ")
                        log("info", f"{summary} -> {snippet}")
                else:
                    log("normal", "No obvious cookie-consent banners found in visible candidate elements.")
            except Exception as e:
                log("error", f"Error analyzing page content for cookie banners: {e}")
                results["errors"].append({"error": "cookie_banner_text_check_failed", "detail": str(e)})

            try:
                forms = page.query_selector_all("form")
                if forms:
                    log("info", f"Found {len(forms)} form(s) on the page.")
                    for idx, frm in enumerate(forms[:10], start=1):
                        try:
                            action = frm.get_attribute("action") or "(no action)"
                            method = (frm.get_attribute("method") or "GET").upper()
                            inputs = frm.query_selector_all("input, textarea, select")
                            sensitive = False
                            for inp in inputs:
                                itype = (inp.get_attribute("type") or "text").lower()
                                name = inp.get_attribute("name") or ""
                                if itype in SENSITIVE_FIELD_TYPES or any(k in name.lower() for k in SENSITIVE_PARAM_NAMES):
                                    sensitive = True
                            summary = f"Form {idx}: action={action}, method={method}, inputs={len(inputs)}"
                            if sensitive:
                                log("warn", f"{summary} -> Likely collects sensitive input types.")
                                results["warnings"].append({"form_index": idx, "action": action, "reason": "sensitive_inputs"})
                            else:
                                log("normal", summary)
                        except Exception as e:
                            log("error", f"Error inspecting form {idx}: {e}")
                else:
                    log("normal", "No forms detected on page.")
            except Exception as e:
                log("error", f"Form detection failed: {e}")
                results["errors"].append({"error": "form_detection_failed", "detail": str(e)})

            tracker_hits = []
            for r in results["resources"]:
                if r.get("resource_type") in ("script", "stylesheet", "document", "xhr", "fetch"):
                    if looks_like_tracking_url(r.get("url", "")) or any("tracking" in (f.lower() if isinstance(f, str) else "") for f in r.get("findings", []) if r.get("findings")):
                        tracker_hits.append(r["url"])
            if tracker_hits:
                log("warn", f"Potential trackers detected: {len(tracker_hits)} resources flagged.")
                for t in tracker_hits[:10]:
                    log("info", f"Tracker-like resource: {t}")

            try:
                t = Table(title="Back Eye Summary", box=box.SIMPLE_HEAVY)
                t.add_column("Type", style="cyan", no_wrap=True)
                t.add_column("Count", style="magenta", justify="right")

                t.add_row("Total Requests", str(len(results["resources"])))
                t.add_row("Cookies", str(len(results["cookies"])))
                t.add_row("IndexedDB DBs", str(len(results["indexedDB"].get("list", []))))
                t.add_row("localStorage Keys", str(len(results["localStorageKeys"])))
                t.add_row("sessionStorage Keys", str(len(results["sessionStorageKeys"])))
                t.add_row("Forms Found", str(len(page.query_selector_all('form'))))
                t.add_row("Warnings", str(len(results["warnings"])))
                t.add_row("Errors", str(len(results["errors"])))
                console.print(t)
            except Exception:
                pass

            if scan_subdomains_flag:
                log("info", f"Scanning common subdomains for {main_host} ...")
                subd = scan_subdomains(main_host)
                results["subdomains_found"] = subd
                if subd:
                    for s in subd:
                        log("info", f"Subdomain found: {s}")
                else:
                    log("normal", "No common subdomains found.")


            # Ask user if want JSON report saved
            save_report = None
            try:
                save_report = input("\nSave full JSON report? (y/N): ").strip().lower()
            except EOFError:
                save_report = "n"

            if save_report == "y":
                out_path = output_json or f"BackEye_report.json"
                try:
                    with open(out_path, "w", encoding="utf-8") as f:
                        json.dump(results, f, indent=2)
                    log("info", f"JSON report saved to: {out_path}")
                except Exception as e:
                    log("error", f"Failed to write JSON report: {e}")

            browser.close()

    except Exception as e:
        log("fatal", f"Critical failure in audit: {e}")
        traceback.print_exc()

# ----------------------------
# CLI
# ----------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="Back Eye - Web site tracker and privacy audit tool")
    parser.add_argument("url", help="URL to audit")
    parser.add_argument("-H", "--headful", action="store_true", help="Run browser in headed mode")
    parser.add_argument("-t", "--timeout", type=int, default=30000, help="Navigation timeout in ms (default 30000)")
    parser.add_argument("-w", "--wait", type=int, default=3, help="Seconds to wait after page load (default 3)")
    parser.add_argument("-j", "--json", help="Output JSON report path")
    parser.add_argument("-sd", "--subdomains", action="store_true", help="Scan common subdomains")
    return parser.parse_args()

# ----------------------------
# Main entry
# ----------------------------
def main():
    args = parse_args()
    audit_url(
        url=args.url,
        headful=args.headful,
        timeout=args.timeout,
        wait_after_load=args.wait,
        output_json=args.json,
        scan_subdomains_flag=args.subdomains
    )

if __name__ == "__main__":
    main()
    exit(0)



