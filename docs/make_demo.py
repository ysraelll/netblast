"""Record docs/demo.gif from the real map of the sample company.

Needs Google Chrome, and: pip install playwright pillow
Usage: python docs/make_demo.py
"""

import io
import sys
import tempfile
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from netblast.map import render  # noqa: E402
from netblast.network import Network  # noqa: E402

SIZE = {"width": 1120, "height": 720}
STEP_MS = 70
CURSOR = """
const c = document.createElement("div");
c.id = "cursor";
c.innerHTML = '<svg width="26" height="30" viewBox="0 0 26 30"><path d="M3 2v21l6-5 4 9 4-2-4-9h8z" fill="#111" stroke="#fff" stroke-width="2"/></svg>';
c.style.cssText = "position:fixed;z-index:9;left:0;top:0;pointer-events:none";
document.body.append(c);
"""


def main() -> None:
    frames: list[tuple[Image.Image, int]] = []
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as p:
        page_file = Path(folder) / "map.html"
        page_file.write_text(render(Network.load(ROOT / "samples" / "acme-corp")), encoding="utf-8")
        browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(viewport=SIZE)
        page.goto(page_file.as_uri())
        page.add_style_tag(content="::-webkit-scrollbar{display:none}")
        page.evaluate(CURSOR)
        page.wait_for_timeout(1200)

        def shoot(ms: int) -> None:
            frames.append((Image.open(io.BytesIO(page.screenshot())).convert("RGB"), ms))

        def cursor(x: float, y: float) -> None:
            page.evaluate("([x, y]) => document.getElementById('cursor').style.transform = `translate(${x}px,${y}px)`", [x, y])

        def move(start, end, steps=9) -> None:
            for i in range(1, steps + 1):
                t = i / steps
                t = t * t * (3 - 2 * t)
                cursor(start[0] + (end[0] - start[0]) * t, start[1] + (end[1] - start[1]) * t)
                shoot(STEP_MS)

        def click_and_animate() -> None:
            # Pause the page's own animations and step through them, so timing is exact.
            page.evaluate("document.getElementById('toggle').click();"
                          "document.getAnimations().forEach(a => a.pause())")
            for ms in range(0, 960, STEP_MS):
                page.evaluate("t => document.getAnimations().forEach(a => a.currentTime = t)", ms)
                shoot(STEP_MS)
            page.evaluate("document.getAnimations().forEach(a => a.finish())")

        box = page.locator("#toggle").bounding_box()
        button = (box["x"] + box["width"] * 0.8, box["y"] + box["height"] * 0.6)
        rest = (button[0] - 180, button[1] + 330)
        cursor(*rest)
        shoot(2600)
        move(rest, button)
        shoot(350)
        click_and_animate()
        shoot(3800)
        click_and_animate()
        move(button, rest)
        browser.close()

    # One shared palette stops colors flickering between frames.
    # Blocks of the accent colors make sure they are kept.
    accents = ["#c3281f", "#dc6428", "#e8a33a", "#8a5a08", "#46636f", "#17252c", "#ffffff"]
    sheet = Image.new("RGB", (SIZE["width"], SIZE["height"] * 3 + 60 * len(accents)))
    for i, color in enumerate(accents):
        sheet.paste(color, (0, SIZE["height"] * 3 + 60 * i, SIZE["width"], SIZE["height"] * 3 + 60 * (i + 1)))
    for i, n in enumerate((0, len(frames) // 3, len(frames) // 2)):
        sheet.paste(frames[n][0], (0, SIZE["height"] * i))
    palette = sheet.quantize(200)
    images = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f, _ in frames]
    out = ROOT / "docs" / "demo.gif"
    images[0].save(out, save_all=True, append_images=images[1:], duration=[ms for _, ms in frames],
                   loop=0, optimize=True)
    print(f"{out}: {len(frames)} frames, {sum(ms for _, ms in frames) / 1000:.1f} s, {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
