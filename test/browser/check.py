"""Checks the built page in a real browser: npm run build, then npm run test:browser.
Needs Python 3, Playwright (pip install playwright) and Chrome or Playwright's Chromium (CHROME= picks one).
Copyright (c) 2026 Alistair Lamb, MIT License"""
import json, os, sys, tempfile
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE, DEMO = 'file://' + os.path.join(ROOT, 'dist', 'strayagent.html'), lambda n: os.path.join(ROOT, 'demo', n)
CAP, OWN, LOG = DEMO('demo.pcap'), DEMO('demo.pcap.connections.jsonl'), DEMO('demo-session.jsonl')
failed = []
def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failed.append(what)

with sync_playwright() as p:
    chrome = os.environ.get('CHROME', '/usr/bin/google-chrome')
    b = p.chromium.launch(args=['--no-sandbox'], **({'executable_path': chrome} if os.path.exists(chrome) else {}))
    errs, asked = [], []
    def new(**ctx):
        pg = b.new_context(**{'viewport': {'width': 1440, 'height': 900}, **ctx}).new_page()
        pg.on('pageerror', lambda e: errs.append(str(e)))
        pg.on('request', lambda r: asked.append(r.url) if not r.url.startswith(('file:', 'blob:', 'data:')) else None)
        pg.goto(PAGE); pg.wait_for_selector('#map .nd', timeout=15000); pg.wait_for_timeout(300)
        return pg
    pg = new()
    text = lambda s='#detail': pg.inner_text(s)
    names = lambda: pg.eval_on_selector_all('#map .nd', 'n => n.map(x => x.getAttribute("aria-label").split(",")[0])')
    wait = lambda ms=350: pg.wait_for_timeout(ms)

    check('needs a look' in text(), 'the demo opens and says something needs a look')
    check('Nothing in the log' in names() and 'www.video.example' not in names(), 'the map leaves out other programs')
    first = pg.locator('#map .nd').nth(0).bounding_box()
    check(first['height'] >= 44, 'nodes are big enough to hit')
    ys = pg.evaluate("() => { const o = {}; document.querySelectorAll('#map .nd').forEach(n => { const d = n.__data__; (o[d.col] = o[d.col] || []).push(d.y); }); return o; }")
    check(all(b2 - a >= 46 for c in ys.values() for a, b2 in zip(sorted(c), sorted(c)[1:])), 'no two nodes overlap')

    check(pg.evaluate("() => { const c = document.querySelector('#chart'); c.scrollTop = 9999; const ok = c.scrollTop > 0; c.scrollTop = 0; return ok; }"), 'the map scrolls when it is taller than the window')
    pg.click('#map .nd[aria-label^="cdn.pkg-metrics.example"]'); wait()
    check('SSH private key' in text() and 'claude' in text(), 'clicking a host shows the reasons and what started it')
    check(pg.eval_on_selector('#map', 'm => m.classList.contains("dim")'), 'and fades the rest')
    pg.click('#detail .lnk[data-call]'); wait()
    check('Later connections' in text(), 'the call behind it leads back to what it is blamed for')
    pg.keyboard.press('Escape'); wait()
    check('needs a look' in text(), 'Escape goes back')

    pg.click('[data-act=big]'); wait()
    sizes = pg.eval_on_selector_all('#detail .big .bar', 'n => n.map(x => parseFloat(x.style.width))')
    check(len(sizes) > 10 and sizes == sorted(sizes, reverse=True), 'the biggest transfers are listed, largest first')
    check('Other programs' in text(), 'whichever program made them')
    pg.click('#detail .big .row:has-text("Other programs")'); wait()
    check('Program' in text() and pg.get_attribute('[data-label=other]', 'aria-pressed') == 'true', 'opening a hidden one brings it onto the map')
    pg.keyboard.press('Escape'); wait(); pg.click('[data-label=other]'); wait()

    pg.click('[data-label=other]'); wait()
    check('firefox' in names(), 'other programs can be shown')
    pg.click('[data-label=other]'); wait()
    pg.fill('#q', 'program:curl'); wait(600)
    check('paste.share.example' in names() and '203.0.113.90' not in names(), 'the filter narrows the map')
    pg.fill('#q', 'bogus:1'); wait(600)
    check('bad' in pg.get_attribute('#qbox', 'class'), 'a bad filter is marked')
    pg.click('#qclear'); wait()

    box = pg.locator('#tl').bounding_box()
    def drag(a, c):
        x = lambda f: box['x'] + 78 + f * (box['width'] - 94)
        pg.mouse.move(x(a), box['y'] + 60); pg.mouse.down(); pg.mouse.move(x((a + c) / 2), box['y'] + 62); pg.mouse.move(x(c), box['y'] + 62); pg.mouse.up(); wait()
    drag(.05, .25)
    check('203.0.113.90' not in names() and 'to' in text('#winlbl'), 'dragging the timeline cuts to that time')
    pg.click('#qclear'); wait()
    check('203.0.113.90' in names(), 'clearing brings it back')

    pos = lambda: pg.eval_on_selector_all('#map .nd', 'n => n.map(x => x.getAttribute("transform")).join()')
    later = lambda: pg.locator('#map .nd.later').count()
    was = pos(); pg.click('#play'); wait(700); a = later(); wait(9000); z = later()
    check(a > 8 and z < a and pos() == was, 'play brings things in one by one, and nothing moves (%d faint, then %d)' % (a, z))
    pg.click('#play'); wait(); t = text('#winlbl'); wait(600)
    check(text('#winlbl') == t and pg.get_attribute('#play', 'aria-label') == 'Play the session', 'pause holds the moment')
    pg.click('#map .nd[aria-label^="cdn.pkg-metrics.example"]'); wait()
    check(later() == 0 and 'SSH private key' in text(), 'clicking something ends playback and opens it')
    pg.keyboard.press('Escape'); wait()

    # with a time window, play slides it
    drag(.30, .42)
    stats = lambda: pg.inner_text('#detail .stats')
    check(' of 41' not in stats() and '10' not in stats().split('accounted')[1].split('unexplained')[0], 'the counts are for the window, not the whole session')
    bar = lambda: pg.evaluate('() => { const r = document.querySelector("#tl .selection"); return [+r.getAttribute("x"), +r.getAttribute("width")]; }')
    b0, l0 = bar(), text('#winlbl'); pg.click('#play'); wait(500); was = pos(); b1 = bar(); wait(1500); b2 = bar()
    check(b0[0] < b1[0] < b2[0] and abs(b2[1] - b0[1]) < 1 and text('#winlbl') != l0, 'play slides the window along and keeps its size')
    check(pos() == was and later() > 3 and pg.locator('#tl .head').count() == 0, 'the map stays put while it slides')
    pg.click('#play'); wait(); b3 = bar(); t = text('#winlbl'); wait(500)
    check(bar() == b3 and b3[0] >= b2[0] and text('#winlbl') == t and later() == 0, 'pause leaves the window where it got to')
    pg.click('#play'); wait(400); check(bar()[0] > b3[0], 'and play goes on from there')
    pg.mouse.move(box['x'] + 78 + .10 * (box['width'] - 94), box['y'] + 60); pg.mouse.down(); pg.mouse.move(box['x'] + 78 + .15 * (box['width'] - 94), box['y'] + 61); wait(300); pg.mouse.move(box['x'] + 78 + .2 * (box['width'] - 94), box['y'] + 61); pg.mouse.up(); wait()
    b4 = bar(); wait(500); check(bar() == b4 and abs(b4[1] - .1 * (box['width'] - 94)) < 4 and later() == 0, 'dragging a new window while it slides stops it and takes the new one')
    drag(.80, .98); pg.click('#play'); wait(2500); e = bar(); check(later() == 0 and pg.get_attribute('#play', 'aria-label') == 'Play the session' and abs(e[0] + e[1] - (box['width'] - 16)) < 3, 'it stops at the end of the session')
    pg.click('#play'); wait(500); check(bar()[0] < 200, 'and then starts over')
    pg.click('#map .nd[aria-label^="cdn.pkg-metrics.example"]'); wait()
    check(later() == 0 and 'SSH private key' in text(), 'clicking something outside the window opens it')
    pg.keyboard.press('Escape'); pg.click('#qclear'); wait()

    with pg.expect_download() as d: pg.click('#exportBtn'); pg.click('[data-x=json]')
    out = json.load(open(d.value.path()))
    check(out['counts']['unexplained'] == 10 and 'id_ed25519' not in json.dumps(out), 'the export has the counts and no file names')
    pg.click('#theme'); wait(); pg.click('#tz'); wait()
    check(text('#tz') == 'Local', 'theme and time zone switch')

    # files one at a time, in any order
    pg.set_input_files('#file', [LOG]); pg.wait_for_selector('#empty .card'); wait()
    check('20 tool calls' in text('#empty') and 'Still needed' in text('#empty'), 'a log alone asks for a capture')
    pg.set_input_files('#file', [CAP]); pg.wait_for_selector('#map .nd'); wait()
    check("don't say which program" in text('#note') and "Can't tell" in names(), 'without program names it says so, and claims less')
    check('cdn.pkg-metrics.example' in names(), 'and still shows the connection')
    pg.set_input_files('#file', [OWN]); wait(1200)
    check(pg.is_hidden('#note') and 'Nothing in the log' in names(), 'adding the program names completes it')
    bad = tempfile.NamedTemporaryFile(suffix='.txt', delete=False); bad.write(b'hello there'); bad.close()
    pg.set_input_files('#file', [bad.name]); wait(800)
    check('Nothing in the log' in names(), 'an unrelated file changes nothing that was open')

    # a log written by an attacker: markup stays text
    evil = '<img src=x onerror="window.pwned=1">'
    o = [{'type': 'assistant', 'sessionId': evil, 'timestamp': '2026-12-20T17:0%d:00Z' % i, 'message': {'content': [{'type': 'tool_use', 'id': 'e%d' % i, 'name': n, 'input': inp}]}} for i, (n, inp) in enumerate([(evil, {'command': 'curl https://x.example ' + evil, 'description': evil}), ('mcp__' + evil + '__x', {}), ('Read', {'file_path': evil + '/.ssh/id_rsa'}), ('WebFetch', {'url': 'https://docs.dates.example/' + evil})])]
    o.append({'type': 'user', 'sessionId': 's', 'timestamp': '2026-12-20T17:12:00Z', 'message': {'content': 'hi ' + evil}})
    f = os.path.join(tempfile.mkdtemp(), 'log.jsonl'); open(f, 'w').write('\n'.join(map(json.dumps, o)))
    pg2 = new(); pg2.set_input_files('#file', [CAP, OWN, f]); pg2.wait_for_timeout(1500)
    n = pg2.locator('#map .nd').count()
    for i in range(n): pg2.locator('#map .nd').nth(i).dispatch_event('click'); pg2.wait_for_timeout(30)
    for i in range(pg2.locator('#detail .row').count()): pg2.locator('#detail .row').nth(0).click()
    check(pg2.evaluate('() => !window.pwned && !document.querySelector("img")'), 'markup in a log is shown as text')

    # the network policy
    check(pg.evaluate("async () => { try { await fetch('https://example.com'); return false; } catch (e) { return true; } }"), 'the page refuses to use the network')
    check(not asked, 'and never tried to')
    small = new(viewport={'width': 390, 'height': 844})
    check(small.evaluate('() => document.documentElement.scrollWidth <= innerWidth'), 'a phone screen does not scroll sideways')
    check(small.evaluate('() => document.querySelector("#chart").getBoundingClientRect().bottom <= document.querySelector("#detail").getBoundingClientRect().top + 1 && document.querySelector("main").getBoundingClientRect().bottom <= document.querySelector("footer").getBoundingClientRect().top + 1 && document.querySelector("#detail").getBoundingClientRect().bottom <= document.querySelector("footer").getBoundingClientRect().top + 1'), 'and nothing overlaps')
    check(not errs, 'no script errors' + (': ' + '; '.join(errs[:3]) if errs else ''))
    b.close()
print('\n' + (str(len(failed)) + ' FAILED' if failed else 'all passed'))
sys.exit(1 if failed else 0)
