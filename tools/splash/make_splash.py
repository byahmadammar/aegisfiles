"""Renders the self-contained AegisFiles splash (tools/splash/scene.html) to
crates/rf-app/assets/splash.webp (2x, 30 fps) and splash.gif (1x, 15 fps).

Uses a headless Chromium browser (Edge or Chrome on Windows/Linux) and encodes
with Pillow (or ffmpeg when requested)."""

import http.server
import pathlib
import shutil
import subprocess
import tempfile
import threading
import urllib.parse

from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ASSETS = ROOT / "crates" / "rf-app" / "assets"

W, H = 520, 300
SCALE = 2
FPS = 30


def find_browser() -> str:
    for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if pathlib.Path(candidate).exists():
            return candidate
    raise SystemExit("Edge or Chrome is needed to render the splash")


def capture_frames(frames: pathlib.Path):
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/scene.html"):
                self.send_file(HERE / "scene.html", "text/html; charset=utf-8")
            else:
                self.send_error(404)

        def send_file(self, file: pathlib.Path, mime: str):
            data = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            if parsed.path == "/frame":
                i = int(urllib.parse.parse_qs(parsed.query)["i"][0])
                (frames / f"f{i:04d}.png").write_bytes(body)
            elif parsed.path == "/done":
                done.set()
            self.send_response(200)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    url = f"http://127.0.0.1:{port}/scene.html?scale={SCALE}&fps={FPS}"
    proc = subprocess.Popen(
        [
            find_browser(),
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            f"--window-size={W * SCALE},{H * SCALE}",
            url,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not done.wait(timeout=60):
            raise SystemExit("browser did not finish rendering within 60 s")
    finally:
        proc.terminate()
        server.shutdown()


def encode(frames: pathlib.Path):
    pngs = sorted(frames.glob("f*.png"))
    if not pngs:
        raise SystemExit("no splash frames were captured")
    imgs = [Image.open(p).convert("RGBA") for p in pngs]
    delay_ms = round(1000 / FPS)

    webp = ASSETS / "splash.webp"
    imgs[0].save(
        webp,
        format="WEBP",
        save_all=True,
        append_images=imgs[1:],
        duration=delay_ms,
        loop=0,
        quality=92,
        method=4,
    )

    gif_imgs = [
        im.resize((W, H), Image.Resampling.LANCZOS).convert(
            "P", palette=Image.Palette.ADAPTIVE
        )
        for im in imgs[::2]
    ]
    gif = ASSETS / "splash.gif"
    gif_imgs[0].save(
        gif,
        format="GIF",
        save_all=True,
        append_images=gif_imgs[1:],
        duration=delay_ms * 2,
        loop=0,
        optimize=True,
    )
    print(f"{webp.name}: {webp.stat().st_size:,} bytes ({len(imgs)} frames)")
    print(f"{gif.name}:  {gif.stat().st_size:,} bytes ({len(gif_imgs)} frames)")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        frames = pathlib.Path(tmp)
        capture_frames(frames)
        encode(frames)


if __name__ == "__main__":
    main()
