# Records the 30-second playground demo used in the READMEs.
#   pip install playwright && playwright install chromium   (and ffmpeg on PATH)
#   make playground
#   python3 packages/playground/scripts/record-demo.py packages/playground/dist media
# Writes <out>/playground-demo.mp4 and <out>/playground-demo.jpg. Only fixture
# data appears. Exits non-zero, saving nothing, if any step shows no result.
import functools, http.server, os, shutil, subprocess, sys, tempfile, threading
from playwright.sync_api import sync_playwright

dist, out = sys.argv[1], sys.argv[2]
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

H = functools.partial(Quiet, directory=dist)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{srv.server_address[1]}/"
W, Hh = 1280, 800
tmp = tempfile.mkdtemp()

def fail(msg):
    print(f"record-demo: {msg}", file=sys.stderr)
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1)

def pick(page, example, expect):
    page.click(f"button[data-example={example}]")
    page.wait_for_function("!document.querySelector('#check').disabled && document.querySelector('#result').dataset.status !== 'idle'")
    if expect not in page.locator("#result").inner_text():
        fail(f"{example}: result does not show {expect!r}")

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": W, "height": Hh}, color_scheme="light", record_video_dir=tmp, record_video_size={"width": W, "height": Hh})
    page = ctx.new_page()
    page.goto(url)
    page.wait_for_selector("button[data-example]")
    page.wait_for_timeout(2500)
    pick(page, "buried", "G-SIGNER-ADDED")
    page.wait_for_timeout(1200)
    page.evaluate("const h = [...document.querySelectorAll('#result h2')].find(e => e.textContent.startsWith('Findings')); window.scrollTo({top: h.getBoundingClientRect().top + window.scrollY - 140, behavior: 'smooth'})")
    page.wait_for_timeout(5500)
    page.screenshot(path=os.path.join(tmp, "poster.png"))
    page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
    page.wait_for_timeout(800)
    pick(page, "lookalike", "LOOKALIKE")
    page.locator("#result h2", has_text="Address book").scroll_into_view_if_needed()
    page.wait_for_timeout(6000)
    page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
    page.wait_for_timeout(800)
    pick(page, "secret", "Refused")
    page.wait_for_timeout(4500)
    page.locator(".terminal-box").scroll_into_view_if_needed()
    page.wait_for_timeout(4500)
    video = page.video.path()
    ctx.close()
    b.close()

os.makedirs(out, exist_ok=True)
mp4 = os.path.join(out, "playground-demo.mp4")
r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", video, "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "28", "-preset", "slow", "-movflags", "+faststart", "-an", mp4])
if r.returncode != 0:
    fail("ffmpeg failed")
r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", os.path.join(tmp, "poster.png"), "-vf", "scale=1280:-1", "-q:v", "6", os.path.join(out, "playground-demo.jpg")])
if r.returncode != 0:
    fail("poster conversion failed")
shutil.rmtree(tmp, ignore_errors=True)
print(f"record-demo: wrote {mp4}")
