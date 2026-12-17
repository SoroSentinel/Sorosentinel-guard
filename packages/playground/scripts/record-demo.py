# Records the 30-second playground demo (BUILD_PLAN_SOLID S4) from dist/.
# Needs Python Playwright (already used by browser-check.py) and ffmpeg:
#   python3 packages/playground/scripts/record-demo.py packages/playground/dist
# Writes media/playground-demo.mp4 and media/playground-demo.jpg, and exits
# non-zero if the page or any example fails, rather than saving a broken video.
import sys, http.server, threading, functools, subprocess, tempfile, shutil
from pathlib import Path
from playwright.sync_api import sync_playwright

dist = Path(sys.argv[1]).resolve()
repo = Path(__file__).resolve().parents[3]
media = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else repo / "media"
if shutil.which("ffmpeg") is None:
    sys.exit("ffmpeg is required to convert the recording")

H = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(dist))
H.log_message = lambda *a: None
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{port}/"

shots = [
    ("buried", "G-SIGNER-ADDED", 8000),
    ("lookalike", "LOOKALIKE", 8000),
    ("secret", None, 5000),
]
W, H_ = 1280, 800
media.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(
        viewport={"width": W, "height": H_},
        color_scheme="light",
        record_video_dir=tmp,
        record_video_size={"width": W, "height": H_},
    )
    pg = ctx.new_page()
    errors = []
    pg.on("console", lambda m: m.type == "error" and errors.append(m.text))
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(url)
    pg.wait_for_selector("button[data-example]")
    pg.wait_for_timeout(2000)  # 1. empty page

    for ex, expect, hold in shots:
        pg.click(f"button[data-example={ex}]")
        pg.wait_for_function(
            "document.querySelector('#result').dataset.status !== 'idle'"
            " && !document.querySelector('#check').disabled"
        )
        txt = pg.locator("#result").inner_text()
        if len(txt) < 40:
            sys.exit(f"example {ex} rendered no result")
        if expect:
            line = pg.locator("#result").get_by_text(expect, exact=False).first
            line.wait_for()
            line.scroll_into_view_if_needed()
        else:
            pg.locator("#result").scroll_into_view_if_needed()
        pg.wait_for_timeout(hold)

    # 5. end on the "Same checks from a terminal" box
    pg.locator("#terminal-heading").scroll_into_view_if_needed()
    pg.wait_for_timeout(5000)

    video = pg.video.path()
    ctx.close()
    b.close()

    if errors:
        sys.exit(f"console errors during recording: {errors[:3]}")

    mp4 = media / "playground-demo.mp4"
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-i", video,
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23",
         "-movflags", "+faststart", str(mp4)],
        check=True,
    )
    jpg = media / "playground-demo.jpg"
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-ss", "11", "-i", str(mp4),
         "-frames:v", "1", "-q:v", "4", str(jpg)],
        check=True,
    )
    size = jpg.stat().st_size
    if size > 300 * 1024:
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-ss", "11", "-i", str(mp4),
             "-frames:v", "1", "-q:v", "8", str(jpg)],
            check=True,
        )
        size = jpg.stat().st_size
    if size > 300 * 1024:
        sys.exit(f"poster is {size} bytes, over the 300 KB cap")
    print(f"wrote {mp4} ({mp4.stat().st_size} bytes) and {jpg} ({size} bytes)")
