"""
site_cloner_server.py
Safe site asset cloner + local Flask server + benign visitor analytics with Rich output.
Do NOT use this tool to clone sites without permission.

Dependencies:
  pip install requests beautifulsoup4 flask rich user-agents pyngrok
"""

from os import makedirs, path
from requests import get
from threading import Thread
from webbrowser import open
from re import compile, IGNORECASE
from time import sleep
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from flask import Flask, request, send_from_directory
from rich.console import Console
from rich.panel import Panel
from user_agents import parse as parse_ua

try:
    from pyngrok import ngrok
    NGROK_AVAILABLE = True
except Exception:
    NGROK_AVAILABLE = False

# ---------------- Rich Setup ----------------
console = Console()
SYMBOLS = {"normal": "[-]", "info": "[*]", "warn": "[!]", "error": "[X]", "fatal": "[#]"}
COLORS = {"normal": "green", "info": "cyan", "warn": "yellow", "error": "red", "fatal": "dark_red"}

# ---------------- Config ----------------
DEFAULT_JS = """console.log("Default JS injected");"""
DATA_LOG_JS = """
(async function collectData() {
    try {
        await fetch("/log", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                referrer: document.referrer,
                userAgent: navigator.userAgent
            })
        });
    } catch(e) { console.error(e); }
})();
"""

CLONED_FOLDER = "cloned_site"
RECURSION_LIMIT = 2
HTML_RECURSION_LIMIT = 2

visited_pages = set()

# ---------------- Helper Functions ----------------
def safe_mkdir(path):
    makedirs(path, exist_ok=True)

def download_file(asset_url, folder):
    """Download an asset to folder and return the local filename, or None on failure."""
    try:
        r = get(asset_url, timeout=5)
        r.raise_for_status()
        # sanitize filename
        parsed = urlparse(asset_url)
        filename = path.basename(parsed.path) or "asset"
        # avoid querystrings in filename
        filename = filename.split("?")[0]
        local_path = path.join(folder, filename)
        with open(local_path, "wb") as f:
            f.write(r.content)
        console.print(f"{SYMBOLS['info']} Downloaded asset: {filename}", style=COLORS['info'])
        return filename
    except Exception as e:
        console.print(f"{SYMBOLS['warn']} Failed asset: {asset_url} — {e}", style=COLORS['warn'])
        return None

def rewrite_css_urls(css_text, base_url, folder):
    """Find url(...) in CSS, download referenced assets, and replace with local filenames."""
    url_regex = compile(r'url\(\s*([^\)]+)\s*\)', flags=IGNORECASE)
    def repl(m):
        inside = m.group(1).strip('\'" ')
        full = urljoin(base_url, inside)
        local = download_file(full, folder)
        return f"url({local})" if local else m.group(0)
    return url_regex.sub(repl, css_text)

def rewrite_js_fetch(js_text, base_url, folder):
    """Rewrite simple fetch('path') calls to local files when that file exists in folder."""
    url_regex = compile(r'fetch\(\s*[\'"]([^\'"]+)[\'"]\s*\)', flags=IGNORECASE)
    def repl(m):
        inside = m.group(1)
        full = urljoin(base_url, inside)
        parsed = urlparse(full)
        page_name = parsed.path.strip("/").replace("/", "_") or "index"
        local = f"{page_name}.html"
        if path.exists(path.join(folder, local)):
            return f'fetch("{local}")'
        return m.group(0)
    return url_regex.sub(repl, js_text)

def get_geo_info(ip):
    """Return basic geolocation for a public IP. If IP is local/unknown, return Unknowns."""
    try:
        r = get(f"https://ipapi.co/{ip}/json/", timeout=8)
        if r.status_code == 200:
            data = r.json()
            return {
                "city": data.get("city", "Unknown"),
                "region": data.get("region", "Unknown"),
                "country": data.get("country_name", "Unknown"),
            }
    except Exception:
        pass
    return {"city": "Unknown", "region": "Unknown", "country": "Unknown"}

# ---------------- HTML Downloader ----------------
def download_html_page(page_url, folder, js_choice, custom_js="", depth=0, root_page=True):
    """
    Downloads a page's HTML, CSS, and JS assets (depending on js_choice),
    rewrites links to local files when possible.
    js_choice:
      "1" default JS (safe)
      "2" copy original JS files
      "3" blank (remove scripts)
      "4" custom JS (pass custom_js string)
      "5" data logging (safe, non-sensitive)
    """
    if page_url in visited_pages or depth > 6:
        return
    visited_pages.add(page_url)

    parsed = urlparse(page_url)
    domain = parsed.netloc
    # root page saved as index.html in folder
    page_name = "index" if root_page else parsed.path.strip("/").replace("/", "_") or "page"
    # For non-root pages we keep them in folder too (flat), but links get rewritten
    page_folder = folder
    safe_mkdir(page_folder)
    html_path = path.join(page_folder, f"{page_name}.html")

    try:
        r = get(page_url, timeout=15)
        r.raise_for_status()
        soup = BeautifulSoup(r.text, "html.parser")
        console.print(f"{SYMBOLS['normal']} Downloaded HTML: {page_name}.html", style=COLORS['normal'])
    except Exception as e:
        console.print(f"{SYMBOLS['error']} Failed to fetch {page_url}: {e}", style=COLORS['error'])
        return

    # Download and rewrite CSS links
    for link in soup.find_all("link", rel="stylesheet"):
        href = link.get("href")
        if not href: 
            continue
        css_url = urljoin(page_url, href)
        filename = download_file(css_url, page_folder)
        if filename:
            link["href"] = filename
            css_file_path = path.join(page_folder, filename)
            try:
                with open(css_file_path, "r", encoding="utf-8", errors="ignore") as f:
                    css_text = f.read()
                css_text = rewrite_css_urls(css_text, css_url, page_folder)
                with open(css_file_path, "w", encoding="utf-8") as f:
                    f.write(css_text)
                console.print(f"{SYMBOLS['info']} Processed CSS: {filename}", style=COLORS['info'])
            except Exception:
                # leave as-is if cannot parse
                pass

    # Handle scripts according to js_choice
    for script in list(soup.find_all("script")):
        src = script.get("src")
        if js_choice == "1":
            # replace with safe default JS
            script.clear()
            script.string = DEFAULT_JS
            if src:
                del script["src"]
        elif js_choice == "2":
            # attempt to download referenced script files
            if src:
                js_url = urljoin(page_url, src)
                filename = download_file(js_url, page_folder)
                if filename:
                    script["src"] = filename
                    # rewrite basic fetch urls inside that JS
                    js_file = path.join(page_folder, filename)
                    try:
                        with open(js_file, "r", encoding="utf-8", errors="ignore") as f:
                            js_text = f.read()
                        js_text = rewrite_js_fetch(js_text, js_url, page_folder)
                        with open(js_file, "w", encoding="utf-8") as f:
                            f.write(js_text)
                    except Exception:
                        pass
        elif js_choice == "3":
            # remove script tag
            script.decompose()
        elif js_choice == "4":
            script.clear()
            script.string = custom_js
            if src:
                del script["src"]
        elif js_choice == "5":
            script.clear()
            script.string = DATA_LOG_JS
            if src:
                del script["src"]

    # Download common image assets referenced directly in img tags
    for img in soup.find_all("img", src=True):
        src = img.get("src")
        full = urljoin(page_url, src)
        fname = download_file(full, page_folder)
        if fname:
            img["src"] = fname

    # Rewrite a/href links for local files when possible (same domain)
    for a in soup.find_all("a", href=True):
        href = a.get("href")
        full = urljoin(page_url, href)
        parsed_href = urlparse(full)
        # if same domain, attempt to download linked HTML (simple heuristics)
        if parsed_href.netloc.endswith(domain):
            # treat directory root or .html as pages we should copy
            if full.endswith("/") or full.endswith(".html") or parsed_href.path == "":
                # attempt to download linked page recursively (avoid deep recursion)
                if depth < HTML_RECURSION_LIMIT:
                    download_html_page(full, folder, js_choice, custom_js, depth+1, root_page=False)
                # rewrite link to local filename (best-effort)
                page_local = parsed_href.path.strip("/").replace("/", "_") or "index"
                a["href"] = f"{page_local}.html"
            else:
                # for other files (pdfs etc.), try to fetch and save
                fname = download_file(full, page_folder)
                if fname:
                    a["href"] = fname

    # Rewrite other inline assets (links/scripts already handled) — links to local copies if exist
    for tag in soup.find_all(["link", "script", "img"]):
        attr = "href" if tag.name == "link" else "src"
        if tag.has_attr(attr):
            val = tag[attr]
            full = urljoin(page_url, val)
            localname = path.basename(urlparse(full).path)
            if path.exists(path.join(page_folder, localname)):
                tag[attr] = localname

    # Save final HTML
    try:
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(str(soup))
        console.print(f"{SYMBOLS['normal']} Saved HTML: {html_path}", style=COLORS['normal'])
    except Exception as e:
        console.print(f"{SYMBOLS['error']} Failed to save HTML {html_path}: {e}", style=COLORS['error'])

# ---------------- Flask Server & Visitor Logging ----------------
app = Flask(__name__)

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve_all(path):
    # default to index.html if directory or root
    target = path.join(CLONED_FOLDER, path)
    if path == "" or path.endswith("/"):
        target = path.join(CLONED_FOLDER, "index.html")
    if path.isdir(target):
        target = path.join(target, "index.html")
    if path.exists(target):
        rel = path.relpath(target, CLONED_FOLDER)
        return send_from_directory(CLONED_FOLDER, rel)
    return "Not Found", 404

def format_visitor_panel(ip, referrer, ua_string):
    ua = parse_ua(ua_string)
    geo = get_geo_info(ip)
    text = f"""[bold cyan]Visitor Data[/bold cyan]
IP: {ip}
City: {geo['city']}
Region: {geo['region']}
Country: {geo['country']}
Referrer: {referrer}
Browser: {ua.browser.family} {ua.browser.version_string}
OS: {ua.os.family} {ua.os.version_string}
Device: {ua.device.family}
"""
    return Panel(text)

@app.route("/log", methods=["POST"])
def log_data():
    # This endpoint accepts only non-sensitive metadata sent by pages using DATA_LOG_JS.
    data = request.get_json(force=True, silent=True) or {}
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    referrer = data.get("referrer", "unknown")
    ua_string = data.get("userAgent", request.headers.get("User-Agent", "unknown"))
    console.print(format_visitor_panel(ip, referrer, ua_string))
    return {"status": "ok"}, 200

def start_server(port=8080, host="0.0.0.0"):
    # Run Flask in a separate thread
    app.run(host=host, port=port, debug=False, use_reloader=False)

# ---------------- CLI / Main ----------------
def choose_js_option():
    console.print("\nChoose JS option for clones:\n1) Default safe JS\n2) Copy original JS files\n3) Blank (remove JS)\n4) Custom JS\n5) Benign Data Logging (IP + UA + referrer only)", style=COLORS['info'])
    choice = input("Option (1-5): ").strip()
    if choice == "4":
        console.print("Enter custom JS (end with a single line containing END):", style=COLORS['info'])
        lines = []
        while True:
            l = input()
            if l.strip().upper() == "END":
                break
            lines.append(l)
        return choice, "\n".join(lines)
    return choice, ""

def cloner_workflow():
    url = input("Enter site URL to clone (must start with http:// or https://): ").strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        console.print(f"{SYMBOLS['error']} URL must start with http:// or https://", style=COLORS['error'])
        return None, None
    js_choice, custom_js = choose_js_option()
    safe_mkdir(CLONED_FOLDER)
    # reset visited_pages for a fresh clone
    global visited_pages
    visited_pages = set()
    download_html_page(url, CLONED_FOLDER, js_choice, custom_js, root_page=True)
    return js_choice, url

def run():
    console.print(Panel("[bold yellow]Safe Site Cloner & Local Server[/bold yellow]\nOnly use on sites you own or have permission to test."), style="yellow")
    console.print("Menu:\n1) Clone site and serve locally\n2) Start server only (serve existing cloned_site)\n3) Clone + serve + optional public tunnel (ngrok)\n4) Exit", style=COLORS['info'])
    sel = input("Choice: ").strip()
    if sel == "1":
        js_choice, src = cloner_workflow()
        if src is None:
            return
        port = int(input("Enter port to serve on (default 8080): ") or "8080")
        # start server
        Thread(target=start_server, kwargs={"port": port}, daemon=True).start()
        sleep(2)
        local_url = f"http://0.0.0.0:{port}/"
        console.print(f"{SYMBOLS['info']} Server running at {local_url} (others on your LAN can use your LAN IP + port)", style=COLORS['info'])
        console.print("Opening browser in 3 seconds...", style=COLORS['info'])
        sleep(3)
        open(local_url)
        console.print("Press Ctrl+C to stop.", style=COLORS['normal'])
        try:
            while True:
                sleep(1)
        except KeyboardInterrupt:
            console.print("Shutting down.", style=COLORS['warn'])
            return

    elif sel == "2":
        port = int(input("Enter port to serve on (default 8080): ") or "8080")
        Thread(target=start_server, kwargs={"port": port}, daemon=True).start()
        sleep(2)
        local_url = f"http://0.0.0.0:{port}/"
        console.print(f"{SYMBOLS['info']} Serving {CLONED_FOLDER} at {local_url}", style=COLORS['info'])
        open(local_url)
        try:
            while True:
                sleep(1)
        except KeyboardInterrupt:
            console.print("Shutting down.", style=COLORS['warn'])
            return

    elif sel == "3":
        # Clone first
        js_choice, src = cloner_workflow()
        if src is None:
            return
        port = int(input("Enter port to serve on (default 8080): ") or "8080")
        Thread(target=start_server, kwargs={"port": port}, daemon=True).start()
        sleep(2)
        local_url = f"http://localhost:{port}/"
        console.print(f"{SYMBOLS['info']} Local server running at {local_url}", style=COLORS['info'])
        # Ngrok tunnel
        if not NGROK_AVAILABLE:
            console.print(f"{SYMBOLS['warn']} pyngrok not installed or available. Install pyngrok to use public tunnels.", style=COLORS['warn'])
            console.print("You can still port-forward on your router or run on a VPS.", style=COLORS['info'])
            open(local_url)
            try:
                while True:
                    sleep(1)
            except KeyboardInterrupt:
                return
        else:
            # create a tunnel
            console.print(f"{SYMBOLS['info']} Creating ngrok tunnel...", style=COLORS['info'])
            http_tunnel = ngrok.connect(port, "http")
            public_url = http_tunnel.public_url
            console.print(f"{SYMBOLS['info']} Public URL: {public_url}", style=COLORS['info'])
            open(public_url)
            console.print("Share that URL to allowed testers only. Press Ctrl+C to stop.", style=COLORS['warn'])
            try:
                while True:
                    sleep(1)
            except KeyboardInterrupt:
                ngrok.disconnect(public_url)
                ngrok.kill()
                console.print("Tunnel closed.", style=COLORS['warn'])
                return

    else:
        console.print("Goodbye.", style=COLORS['normal'])

if __name__ == "__main__":
    run()




