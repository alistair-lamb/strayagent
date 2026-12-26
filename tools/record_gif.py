#!/usr/bin/env python3
"""Record docs/demo.gif from the built page and its made-up session. Needs Playwright with Chromium, and ffmpeg.
Copyright (c) 2026 Alistair Lamb · MIT License"""
import subprocess, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent.parent
FPS, W, H = 12, 1200, 720
with tempfile.TemporaryDirectory() as t, sync_playwright() as p:
    b = p.chromium.launch(args=['--no-sandbox'])
    page = b.new_context(viewport={'width': W, 'height': H}, color_scheme='dark').new_page()
    page.clock.install()   # the page's own clock, moved by hand, so every frame lands where it should
    page.goto((root / 'dist' / 'strayagent.html').as_uri())
    page.clock.run_for(1500)
    page.wait_for_selector('#map .nd')
    page.evaluate('''() => { const c = document.createElement('div'); c.id = 'cur'; const s = c.style;
      s.position = 'fixed'; s.width = s.height = '18px'; s.borderRadius = '50%'; s.background = 'rgba(255,255,255,.55)'; s.border = '2px solid #fff';
      s.zIndex = 999; s.pointerEvents = 'none'; s.left = '600px'; s.top = '330px'; document.body.append(c); }''')
    n, at = 0, [600, 330]

    def frame(count=1, ms=1000 / FPS):
        global n
        for _ in range(count):
            page.clock.run_for(round(ms))
            page.screenshot(path=f'{t}/{n:04d}.png')
            n += 1

    def move(sel, frames=9):
        box = page.locator(sel).first.bounding_box()
        to = [box['x'] + min(box['width'] / 2, 90), box['y'] + box['height'] / 2]
        for i in range(1, frames + 1):
            k = i / frames; k = k * k * (3 - 2 * k)
            page.evaluate('([x, y]) => { const s = document.getElementById("cur").style; s.left = x - 9 + "px"; s.top = y - 9 + "px"; }', [at[0] + (to[0] - at[0]) * k, at[1] + (to[1] - at[1]) * k])
            frame()
        at[:] = to

    frame(14)
    move('#play')
    page.click('#play')
    frame(84, 24500 / 84)   # the whole session, sped up
    frame(8)
    host = '#map .nd[aria-label^="cdn.pkg-metrics.example"]'
    move(host, 12)
    page.click(host)
    frame(54)
    b.close()
    out = root / 'docs' / 'demo.gif'
    subprocess.run(['ffmpeg', '-y', '-loglevel', 'error', '-framerate', str(FPS), '-i', f'{t}/%04d.png', '-vf',
                    'split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle', str(out)], check=True)
    print(out.relative_to(root), n, 'frames', round(n / FPS, 1), 's', round(out.stat().st_size / 1e6, 2), 'MB')
