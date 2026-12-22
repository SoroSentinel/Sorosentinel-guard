# Optional real-browser check: serves dist/, checks every example at 320px
# in light and dark mode, and asserts no console errors and no
# request beyond the page's own files. Needs Python Playwright:
#   pip install playwright && playwright install chromium
#   python3 packages/playground/scripts/browser-check.py packages/playground/dist <screenshot dir>
import sys, http.server, threading, functools, re, json, os
from playwright.sync_api import sync_playwright
dist, out = sys.argv[1], sys.argv[2]
H = functools.partial(http.server.SimpleHTTPRequestHandler, directory=dist)
H.log_message = lambda *a: None
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{port}/"
RESULT_READY = "document.querySelector('#result').dataset.status !== 'idle' && !document.querySelector('#check').disabled"
HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "..", "..", "fixtures", "auth_entry")
def auth_fixture(name):
    with open(os.path.join(FIXTURES, name + ".json"), encoding="utf-8") as f:
        return json.load(f)
fails = []
def ok(c, m):
    print(("ok   " if c else "FAIL ") + m)
    if not c: fails.append(m)

def check_narrow(page, scheme, expected_count):
    page.goto(url)
    ok(page.evaluate(f"matchMedia('(prefers-color-scheme: {scheme})').matches"), f"[{scheme} 320px] color scheme")
    buttons = page.locator("button[data-example]")
    buttons.first.wait_for()
    presets = buttons.all()
    ok(len(presets) == expected_count, f"[{scheme} 320px] {len(presets)} example buttons")
    for button in presets:
        ex = button.get_attribute("data-example")
        button.click()
        page.wait_for_function(RESULT_READY)
        label = f"[{scheme} 320px] {ex}"
        # Mobile Chromium can widen innerWidth to fit overflowing content.
        width, scroll = page.evaluate("[window.innerWidth, document.documentElement.scrollWidth]")
        ok(width == 320 and scroll <= width, f"{label}: scrollWidth={scroll}, innerWidth={width}")
        visible = page.locator("#result").evaluate("""result => {
            // Text inside a collapsed <details> is hidden on purpose; check_details covers it open.
            const text = [...result.querySelectorAll('*')].filter(el =>
                [...el.childNodes].some(n => n.nodeType === Node.TEXT_NODE && n.data.trim())
                && (el.tagName === 'SUMMARY' || !el.closest('details:not([open])')));
            return text.length > 0 && text.every(el => {
                const panel = el.closest('.banner, #result');
                const color = getComputedStyle(el).color;
                return el.checkVisibility({opacityProperty: true, visibilityProperty: true})
                    && color !== 'rgba(0, 0, 0, 0)' && color !== getComputedStyle(panel).backgroundColor;
            });
        }""")
        ok(visible, f"{label}: result text visible")

def check_a11y(page, scheme):
    """#234: ARIA live status, a labelled result region that takes focus, and a visible focus ring everywhere."""
    page.goto(url); page.wait_for_selector("button[data-example]")
    status = page.locator("#status")
    ok(status.get_attribute("role") == "status" and status.get_attribute("aria-live") == "polite",
       f"[{scheme}] #status is a polite live region")
    result = page.locator("#result")
    ok(result.get_attribute("role") == "region" and bool(result.get_attribute("aria-label")),
       f"[{scheme}] #result is a labelled region")
    ok(page.locator("[aria-live]").count() == 1, f"[{scheme}] exactly one live region, so a result is not read twice")

    page.locator("button[data-example=payment]").focus(); page.keyboard.press("Enter")
    page.wait_for_function(RESULT_READY)
    ok(page.evaluate("document.activeElement && document.activeElement.id") == "result",
       f"[{scheme}] focus moves to the result after a keyboard-chosen example")
    announced = status.inner_text()
    ok(announced.startswith("Check finished.") and "Operations: 1" in announced, f"[{scheme}] status announces the check: {announced!r}")
    page.locator("button[data-example=address]").click(); page.wait_for_function(RESULT_READY)
    ok(status.inner_text().startswith("The check could not run."), f"[{scheme}] status announces a check that could not run")
    ok(page.evaluate("document.activeElement.id") == "result", f"[{scheme}] focus also moves to a failure")

    page.goto(url); page.wait_for_selector("button[data-example]")
    seen, stops = set(), []
    for _ in range(80):
        page.keyboard.press("Tab")
        info = page.evaluate("""() => {
            const el = document.activeElement;
            if (!el || el === document.body) return null;
            const cs = getComputedStyle(el);
            const key = el.id || el.dataset.example || el.tagName + ':' + (el.textContent || '').slice(0, 20);
            return {key, tag: el.tagName, style: cs.outlineStyle, width: parseFloat(cs.outlineWidth), color: cs.outlineColor};
        }""")
        if info is None or info["key"] in seen: break
        seen.add(info["key"]); stops.append(info)
    bad = [s["key"] for s in stops if s["style"] == "none" or s["width"] < 2 or s["color"] in ("rgba(0, 0, 0, 0)", "transparent")]
    ok(len(stops) >= 18 and not bad, f"[{scheme}] {len(stops)} tab stops, every one with a visible focus ring {bad}")
    ok({"TEXTAREA", "SELECT", "BUTTON", "INPUT", "SUMMARY", "A"} <= {s["tag"] for s in stops},
       f"[{scheme}] tab order reaches a textarea, select, button, checkbox, summary and link")
    ok("auth-entry" in {s["key"] for s in stops}, f"[{scheme}] the authorization-entry toggle is keyboard reachable")

def check_details(page, scheme):
    """#236: a collapsed native <details> with the hash, sequence, fee and operation count."""
    page.goto(url); page.wait_for_selector("button[data-example]")
    def rows():
        return page.locator("#result details.technical-details").evaluate(
            "d => Object.fromEntries([...d.querySelectorAll('.pair')].map(p => [p.querySelector('dt').textContent, p.querySelector('dd').textContent]))")
    page.click("button[data-example=payment]"); page.wait_for_function(RESULT_READY)
    box = page.locator("#result details.technical-details")
    ok(box.count() == 1 and box.locator("summary").count() == 1, f"[{scheme}] a <details> with a <summary> follows the result")
    ok(not box.evaluate("d => d.open"), f"[{scheme}] collapsed by default")
    ok(box.locator("summary").inner_text() == "Raw technical details", f"[{scheme}] summary text")
    box.locator("summary").focus(); page.keyboard.press("Enter")
    ok(box.evaluate("d => d.open"), f"[{scheme}] opens from the keyboard")
    got = rows()
    ok(re.fullmatch(r"[0-9a-f]{64}", got.get("Transaction hash", "")) is not None, f"[{scheme}] shows the 64-hex transaction hash")
    ok(got.get("Operations") == "1", f"[{scheme}] shows the operation count ({got.get('Operations')})")
    ok(re.fullmatch(r"\d+", got.get("Sequence number", "")) is not None and re.fullmatch(r"\d+ stroops", got.get("Fee", "")) is not None,
       f"[{scheme}] shows an integer sequence number and a fee in stroops")
    ok(box.locator("dd").first.evaluate("e => getComputedStyle(e).fontFamily").lower().count("mono") > 0, f"[{scheme}] values are monospace")
    page.click("button[data-example=buried]"); page.wait_for_function(RESULT_READY)
    ok(rows().get("Operations") == "50", f"[{scheme}] a 50-operation transaction shows 50")
    page.click("button[data-example=feeBump]"); page.wait_for_function(RESULT_READY)
    ok("Inner transaction hash" in rows() and "Outer fee (fee bump)" in rows(), f"[{scheme}] a fee bump adds the inner hash and the outer fee")
    page.click("button[data-example=truncated]"); page.wait_for_function(RESULT_READY)
    ok(rows().get("Transaction hash", "").startswith("Not available"), f"[{scheme}] a cut-off paste says not available, not zero")
    visible = page.locator("#result details.technical-details").evaluate("""d => {
        d.open = true;
        const bg = getComputedStyle(d.closest('#result')).backgroundColor;
        return [...d.querySelectorAll('dt, dd, summary')].every(el => getComputedStyle(el).color !== bg);
    }""")
    ok(visible, f"[{scheme}] details text differs from its background")

def check_auth_entry(page, scheme):
    """#237: the toggle, and that an entry reads as an entry while bad input is unanalyzable."""
    good, bad = auth_fixture("benign/credential_address"), auth_fixture("hostile/truncated_xdr")
    def run(xdr, net, toggle):
        page.goto(url); page.wait_for_selector("button[data-example]")
        page.fill("#input", xdr); page.select_option("#network", net)
        if toggle: page.check("#auth-entry")
        page.click("#check"); page.wait_for_function(RESULT_READY)
        return page.locator("#result").inner_text()
    ok(page.locator("#auth-entry").count() == 1, f"[{scheme}] the toggle exists")
    off = run(good["xdr"], "testnet", False)
    ok("GABAEAQC" in off and page.locator("#result details.technical-details").count() == 0,
       f"[{scheme}] a benign entry is recognised without the toggle, with no transaction panel")
    on = run(good["xdr"], "testnet", True)
    ok("GABAEAQC" in on and "Unanalyzable" not in on, f"[{scheme}] a benign entry reads cleanly with the toggle on")
    cut = run(bad["xdr"], "public", True)
    ok("Unanalyzable" in cut, f"[{scheme}] a truncated entry is Unanalyzable with the toggle on")
    tx = run(page.evaluate("document.querySelector('button[data-example=payment]').click(), document.querySelector('#input').value"), "input", True)
    ok("Unanalyzable" in tx, f"[{scheme}] a transaction read as an authorization entry is Unanalyzable")

with sync_playwright() as p:
    b = p.chromium.launch()
    for scheme in ["light", "dark"]:
        pg = b.new_page(viewport={"width": 1280, "height": 900}, color_scheme=scheme)
        errors, requests = [], []
        phone = b.new_page(viewport={"width": 320, "height": 844}, is_mobile=True, color_scheme=scheme)
        for page in (pg, phone):
            page.on("console", lambda m: m.type == "error" and errors.append(m.text))
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("request", lambda r: requests.append(r.url))
        pg.goto(url); pg.wait_for_selector("button[data-example]")
        ok(pg.locator("#heading").inner_text().startswith("Check a Stellar"), f"[{scheme}] heading rendered")
        n = pg.locator("button[data-example]").count(); ok(n == 12, f"[{scheme}] {n} example buttons")
        if scheme == "light": pg.screenshot(path=f"{out}/01-idle.png", full_page=True)
        for ex, expect in [("buried","G-SIGNER-ADDED"),("lookalike","LOOKALIKE"),("secret",None),("truncated",None),("payment",None),("otherSource",None),("sep7","example.org"),("address",None),("feeBump",None)]:
            pg.click(f"button[data-example={ex}]")
            pg.wait_for_function(RESULT_READY)
            st = pg.locator("#result").get_attribute("data-status"); txt = pg.locator("#result").inner_text()
            ok(len(txt) > 40, f"[{scheme}] {ex}: status={st}, {len(txt)} chars")
            if expect: ok(expect in txt, f"[{scheme}] {ex}: shows {expect}")
            if ex == "secret":
                seed = pg.locator("#input").input_value()
                ok(seed not in pg.content().replace(f'>{seed}<','') and pg.evaluate("location.hash") == "", f"[{scheme}] secret not echoed in result, not in URL")
            if ex == "buried": ok(pg.evaluate("location.hash").startswith("#tx="), f"[{scheme}] share hash set")
            if scheme == "light" and ex in ("buried","lookalike","secret"): pg.screenshot(path=f"{out}/02-{ex}.png", full_page=True)
            if scheme == "dark" and ex == "buried": pg.screenshot(path=f"{out}/03-dark-buried.png", full_page=True)
        # share link reload
        pg.click("button[data-example=buried]"); pg.wait_for_function("location.hash.startsWith('#tx=')")
        h = pg.evaluate("location.hash"); pg2 = b.new_page(); pg2.goto(url + h)
        pg2.wait_for_function("document.querySelector('#result').dataset.status === 'findings'")
        ok("G-SIGNER-ADDED" in pg2.locator("#result").inner_text(), f"[{scheme}] share link reproduces the check")
        pg2.close()
        check_a11y(pg, scheme)
        check_details(pg, scheme)
        check_auth_entry(pg, scheme)
        check_narrow(phone, scheme, n)
        phone.close()
        ok(not errors, f"[{scheme}] no console errors {errors[:2]}")
        ok(all(r.startswith(url) for r in requests), f"[{scheme}] only same-origin requests ({len(requests)})")
        pg.close()
    m = b.new_page(viewport={"width": 390, "height": 844}, is_mobile=True)
    m.goto(url); m.click("button[data-example=buried]"); m.wait_for_function("document.querySelector('#result').dataset.status === 'findings'")
    ow = m.evaluate("document.documentElement.scrollWidth <= window.innerWidth"); ok(ow, "mobile: no horizontal overflow")
    m.screenshot(path=f"{out}/04-mobile.png", full_page=True)
    b.close()
print("FAILURES:", len(fails))
sys.exit(1 if fails else 0)
