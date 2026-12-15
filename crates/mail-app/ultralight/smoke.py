"""Run with Python 3 from the workspace after building the Windows helper."""
import http.server
import os
import pathlib
import struct
import subprocess
import threading

binary = "maru-render.exe" if os.name == "nt" else "maru-render"
helper = pathlib.Path(os.environ.get("MARU_TEST_RENDERER", "target/release/ultralight/" + binary)).resolve()


def request(html, scale=1.0, width=444):
    page = html.encode("utf-8")
    return struct.pack("<3IfI", 2, round(width * scale), round(500 * scale), scale, len(page)) + page


def render(html, scale=1.0, width=444):
    return subprocess.run(
        [str(helper)], cwd=helper.parent,
        input=request(html, scale, width),
        capture_output=True, timeout=6,
    )


requests = []


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        requests.append(self.path)
        self.send_response(204)
        self.end_headers()


# Deliberately bypass the upstream sanitizer to test the helper's own CSP.
with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        test = render(f"""
            <style>@import url("{url}theme");body{{background:url({url}bg)}}</style>
            <img src="{url}asset">
            <div id="box" style="background:#00ff00;height:200px"></div>
            <script>document.getElementById("box").style.background="red";</script>
            <a href="#mail-link-0" data-maru-anchor="0">Link</a>
            <div style="height:900px">end</div>
        """)
    finally:
        server.shutdown()

test.check_returncode()
assert not requests, requests
version, width, height, regions = struct.unpack_from("<4I", test.stdout)
assert version == 2 and width == 444 and height >= 1100 and regions == 1
assert struct.unpack_from("<2I", test.stdout, 16) == (0, 0)
pixels = test.stdout[16 + 24 * regions:]
assert len(pixels) == width * height * 4
assert pixels.count(bytes((0, 255, 0, 255))) > 70000
assert render('<div style="height:90000px">end</div>').returncode == 6
print("Passed: offline requests, script blocking, link, full page and oversized fallback.")

# Keep the same CSS viewport and link coordinates across screen DPIs.
# Allow WebKit's one CSS pixel rounding at fractional device scales.
sample = """<style>body{margin:0}a{display:block;width:80px;height:40px;background:#00ff00}
@media(min-width:446px){a{background:red}}</style>
<div style="height:40px"></div><a data-maru-anchor="0"></a><div style="height:720px"></div>"""
for scale in (1, 1.25, 1.5, 1.75, 2):
    result = render(sample, scale)
    result.check_returncode()
    header = struct.unpack_from("<4I", result.stdout)
    rect = struct.unpack_from("<2I4f", result.stdout, 16)
    print(scale, header, rect)
    assert header == (2, int(444 * scale), int(800 * scale), 1)
    assert rect == (0, 0, 0, 40, 80, 40)
    assert result.stdout[40:].count(bytes((0,255,0,255))) == int(80*scale)*int(40*scale)
    blank = render("<div>test</div>",scale,443)
    assert struct.unpack_from("<4I",blank.stdout)[1] == round(443*scale)

# The whole document exceeds the former 6 Mi-pixel limit. Check each band,
# including the bottom of the last partial surface, at fractional DPI.
long_page = '<style>body{margin:0}div{height:800px}</style>' + ''.join(
    f'<div style="background:rgb({i*20},30,50)"></div>' for i in range(10))
page = render(long_page, 1.25, 600)
page.check_returncode()
assert struct.unpack_from("<4I",page.stdout) == (2,750,10000,0)
for i in range(10):
    pos = 16 + i * 1000 * 750 * 4
    band = page.stdout[pos:pos+1000*750*4]
    assert band == bytes((i*20,30,50,255)) * 750000, i
print("Passed: long page strips at 125%")

# A fractional last scroll offset used to leave one physical row unread.
for width in [581, 582]:
    tall = render('<div style="height:8260px;background:#773355"></div>',1.25,width)
    tall.check_returncode()
    _, w, h, n = struct.unpack_from("<4I", tall.stdout)
    assert h == 10345 and len(tall.stdout) == 16 + n*24 + w*h*4
    assert tall.stdout[16+(w*(h-20)+30)*4:20+(w*(h-20)+30)*4] == bytes((119,51,85,255))

# Reuse must produce the exact same pixels and hit regions as cold starts.
pages = [('<a data-maru-anchor="0" href="#">first</a>', 1.25),
         ('<body style="background:blue">second', 1.0)]
# Exercise variable fonts, TTC faces and fallback after enough distinct
# families to evict cached mappings on a standard Windows installation.
fonts = ["Noto Sans SC", "Microsoft YaHei", "Arial", "Segoe UI", "SimSun",
         "Noto Serif SC", "Consolas", "Calibri", "Times New Roman", "Verdana"]
def specimen(family):
    return f'<div style="font:20px {family}">' + "".join(
        f'<p style="font-weight:{weight}">消息 Abc <i>斜体</i> '
        '<a data-maru-anchor="1" href="#">Link</a></p>'
        for weight in (300, 400, 500, 700, 900)) + "</div>"


pages.extend((specimen(font), 1.25) for font in fonts)
pages.extend([pages[2], pages[0]])
batch = subprocess.run([str(helper), "--reuse"], cwd=helper.parent,
                       input=b"".join(request(*p) for p in pages),
                       capture_output=True, check=True, timeout=25)
offset = 0
for page in pages:
    cold = render(*page)
    cold.check_returncode()
    if page[1] == 1.25 and "font-weight" in page[0]:
        assert struct.unpack_from("<4I", cold.stdout)[3] == 5
    expected = cold.stdout + struct.pack("<I", 3)
    assert batch.stdout[offset:offset+len(expected)] == expected
    offset += len(expected)
assert offset == len(batch.stdout)
print("Reusable renderer matches isolated renders")
