"""Spike: gemma draws a Pokémon backdrop as a coloring book.

Throwaway test, not product code. Passes: idea (hot) -> line art (tools)
-> fill regions (tools) -> look at the render and fix (vision + tools).
Usage: python draw.py <agent-json> <out-dir>
"""
import base64, io, json, math, sys, time, urllib.request
from collections import deque
import numpy as np
from PIL import Image, ImageDraw

OLLAMA = "http://127.0.0.1:11434/api/chat"
MODEL = "gemma4:e2b"
W, H, GROUND = 120, 130, 73          # grid cells; shown at 2x on the 240x260 room
SPRITE = (4, 30, 56, GROUND + 6)     # x0,y0,x1,y1 kept plain so the Pokémon reads
BOARD = (54, 4, 119, 64)             # chalkboard sits here; detail behind it is wasted
LOG = []


def log(*a):
    line = " ".join(str(x) for x in a)
    LOG.append(line)
    print(time.strftime("%H:%M:%S"), line, flush=True)


def chat(messages, tools=None, temp=0.7, fmt=None, think=False):
    body = {"model": MODEL, "messages": messages, "stream": False, "think": think,
            "options": {"temperature": temp, "top_p": 0.98, "num_ctx": 16384}}
    if tools:
        body["tools"] = tools
    if fmt:
        body["format"] = fmt
    req = urllib.request.Request(OLLAMA, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        return json.loads(r.read())["message"]


def tool(fname, desc, **props):
    return {"type": "function", "function": {"name": fname, "description": desc,
            "parameters": {"type": "object", "properties": props, "required": list(props)}}}


I = {"type": "integer"}
S = {"type": "string"}

# ---------- stamps: small recipes of shapes in a 0..1 box ----------
STAMPS = {
    "tree": [("polygon", [(.5, 0), (1, .7), (0, .7)]), ("rect", (.4, .7, .2, .3))],
    "round_tree": [("ellipse", (.5, .35, .5, .35)), ("rect", (.42, .68, .16, .32))],
    "mountain": [("polygon", [(0, 1), (.5, 0), (1, 1)]), ("polygon", [(.38, .25), (.5, 0), (.62, .25), (.5, .32)])],
    "hill": [("ellipse", (.5, 1, .5, .6))],
    "cloud": [("ellipse", (.3, .6, .3, .3)), ("ellipse", (.6, .45, .35, .4)), ("ellipse", (.85, .65, .15, .25))],
    "moon": [("ellipse", (.5, .5, .5, .5))],
    "sun": [("ellipse", (.5, .5, .35, .35)), ("line", (.5, 0, .5, .1)), ("line", (.5, .9, .5, 1)), ("line", (0, .5, .1, .5)), ("line", (.9, .5, 1, .5))],
    "house": [("polygon", [(0, .45), (.5, 0), (1, .45)]), ("rect", (.1, .45, .8, .55)), ("rect", (.4, .7, .2, .3))],
    "window": [("rect", (0, 0, 1, 1)), ("line", (.5, 0, .5, 1)), ("line", (0, .5, 1, .5))],
    "arch_window": [("ellipse", (.5, .35, .5, .35)), ("rect", (0, .35, 1, .65))],
    "tombstone": [("ellipse", (.5, .3, .5, .3)), ("rect", (0, .3, 1, .7))],
    "rock": [("polygon", [(0, 1), (.15, .4), (.5, 0), (.85, .3), (1, 1)])],
    "bush": [("ellipse", (.3, .6, .3, .4)), ("ellipse", (.7, .6, .3, .4)), ("ellipse", (.5, .4, .3, .4))],
    "fence": [("rect", (0, .3, 1, .15)), ("rect", (0, .65, 1, .15)), ("rect", (.05, 0, .12, 1)), ("rect", (.83, 0, .12, 1))],
    "flower": [("ellipse", (.5, .3, .3, .3)), ("line", (.5, .6, .5, 1))],
    "pillar": [("rect", (0, 0, 1, .1)), ("rect", (.15, .1, .7, .8)), ("rect", (0, .9, 1, .1))],
    "torch": [("polygon", [(.5, 0), (.85, .4), (.5, .5), (.15, .4)]), ("rect", (.4, .5, .2, .5))],
    "water": [("rect", (0, 0, 1, 1)), ("line", (.1, .35, .4, .35)), ("line", (.55, .7, .9, .7))],
    "star": [("polygon", [(.5, 0), (.62, .38), (1, .38), (.69, .62), (.8, 1), (.5, .76), (.2, 1), (.31, .62), (0, .38), (.38, .38)])],
    "lamp": [("rect", (.35, 0, .3, .25)), ("rect", (.45, .25, .1, .75))],
    "crystal": [("polygon", [(.5, 0), (1, .4), (.7, 1), (.3, 1), (0, .4)])],
    "volcano": [("polygon", [(0, 1), (.38, .1), (.62, .1), (1, 1)]), ("ellipse", (.5, .1, .12, .05))],
    "tent": [("polygon", [(0, 1), (.5, 0), (1, 1)]), ("polygon", [(.4, 1), (.5, .55), (.6, 1)])],
}


class Book:
    def __init__(self):
        self.ink = Image.new("1", (W, H), 0)
        self.d = ImageDraw.Draw(self.ink)
        self.d.line([(0, GROUND), (W - 1, GROUND)], fill=1)
        self.steps = [["horizon", GROUND]]
        self.regions = None
        self.fill = {}

    # --- line art tools ---
    def rect(self, x, y, w, h):
        self.d.rectangle([x, y, x + max(1, w), y + max(1, h)], outline=1)

    def ellipse(self, cx, cy, rx, ry):
        self.d.ellipse([cx - rx, cy - ry, cx + rx, cy + ry], outline=1)

    def polygon(self, points):
        pts = [tuple(map(int, p)) for p in points]
        if len(pts) >= 3:
            self.d.polygon(pts, outline=1)

    def line(self, x1, y1, x2, y2):
        self.d.line([(x1, y1), (x2, y2)], fill=1)

    def stamp(self, name, x, y, w, h):
        for kind, a in STAMPS[name]:
            if kind == "polygon":
                self.polygon([(x + px * w, y + py * h) for px, py in a])
            elif kind == "rect":
                self.rect(x + a[0] * w, y + a[1] * h, a[2] * w, a[3] * h)
            elif kind == "ellipse":
                self.ellipse(x + a[0] * w, y + a[1] * h, a[2] * w, a[3] * h)
            elif kind == "line":
                self.line(x + a[0] * w, y + a[1] * h, x + a[2] * w, y + a[3] * h)

    # --- regions: 4-connected areas between lines ---
    def find_regions(self):
        ink = np.array(self.ink, dtype=bool)
        lab = np.zeros((H, W), dtype=int)
        info, n = [], 0
        for sy in range(H):
            for sx in range(W):
                if ink[sy, sx] or lab[sy, sx]:
                    continue
                n += 1
                q, cells = deque([(sy, sx)]), []
                lab[sy, sx] = n
                while q:
                    y, x = q.popleft()
                    cells.append((y, x))
                    for ny, nx in ((y + 1, x), (y - 1, x), (y, x + 1), (y, x - 1)):
                        if 0 <= ny < H and 0 <= nx < W and not ink[ny, nx] and not lab[ny, nx]:
                            lab[ny, nx] = n
                            q.append((ny, nx))
                ys, xs = zip(*cells)
                info.append({"id": n, "area": len(cells), "x": [min(xs), max(xs)], "y": [min(ys), max(ys)],
                             "center": [round(sum(xs) / len(xs)), round(sum(ys) / len(ys))]})
        self.lab, self.regions = lab, info
        return info

    def describe(self):
        out = []
        for r in self.regions:
            if r["area"] < 6:
                continue
            where = "sky/wall (above horizon)" if r["y"][1] < GROUND else "ground (below horizon)" if r["y"][0] > GROUND else "crosses horizon"
            out.append(f'region {r["id"]}: {r["area"]} cells, x {r["x"][0]}-{r["x"][1]}, y {r["y"][0]}-{r["y"][1]}, {where}')
        return "\n".join(out)

    def render(self, scale=2):
        img = np.zeros((H, W, 3), dtype=np.uint8)
        ink = np.array(self.ink, dtype=bool)
        default = (128, 128, 128)
        for r in self.regions:
            c = self.fill.get(r["id"])
            mask = self.lab == r["id"]
            if c is None:
                img[mask] = default
            elif c[0] == "solid":
                img[mask] = c[1]
            else:                                   # checkerboard dither
                yy, xx = np.nonzero(mask)
                alt = (yy + xx) % 2 == 0
                img[yy[alt], xx[alt]] = c[1]
                img[yy[~alt], xx[~alt]] = c[2]
        # lines take a darker shade of the region they border
        ys, xs = np.nonzero(ink)
        for y, x in zip(ys, xs):
            nb = [img[ny, nx] for ny, nx in ((y + 1, x), (y - 1, x), (y, x + 1), (y, x - 1))
                  if 0 <= ny < H and 0 <= nx < W and not ink[ny, nx]]
            base = np.mean(nb, axis=0) if nb else np.array([40, 30, 30])
            img[y, x] = (base * 0.55).astype(np.uint8)
        # small leftover regions take their most common neighbour colour
        im = Image.fromarray(img, "RGB")
        return im.resize((W * scale, H * scale), Image.NEAREST)


def hexrgb(h):
    h = h.strip().lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4)) if len(h) == 6 else (128, 128, 128)


def png_b64(img):
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


LINE_TOOLS = [
    tool("stamp", "Place a ready-made outline. Names: " + ", ".join(STAMPS), name=S, x=I, y=I, w=I, h=I),
    tool("rect", "Outline a rectangle.", x=I, y=I, w=I, h=I),
    tool("ellipse", "Outline an ellipse.", cx=I, cy=I, rx=I, ry=I),
    tool("polygon", "Outline a polygon from [[x,y],...] points.", points={"type": "array", "items": {"type": "array", "items": I}}),
    tool("line", "Draw a line.", x1=I, y1=I, x2=I, y2=I),
    tool("done_lines", "Line art is finished."),
]
COLOR_TOOLS = [
    tool("fill", "Colour one region with one palette colour.", region=I, color=S),
    tool("dither", "Colour one region with a checkerboard of two palette colours (texture, gradients).", region=I, color1=S, color2=S),
    tool("done", "Colouring is finished."),
]


def run_tools(book, messages, tools, stop, limit, temp=0.6):
    calls = 0
    while calls < limit:
        msg = chat(messages, tools=tools, temp=temp)
        messages.append(msg)
        tcs = msg.get("tool_calls") or []
        if not tcs:
            messages.append({"role": "user", "content": f"Keep going with tool calls. Call {stop} when finished."})
            calls += 1
            continue
        for tc in tcs:
            f = tc["function"]
            name, a = f["name"], f.get("arguments") or {}
            calls += 1
            if name == stop:
                log("  ", name)
                return
            try:
                if name == "fill":
                    book.fill[int(a["region"])] = ("solid", hexrgb(a["color"]))
                elif name == "dither":
                    book.fill[int(a["region"])] = ("dither", hexrgb(a["color1"]), hexrgb(a["color2"]))
                else:
                    getattr(book, name)(**a)
                book.steps.append([name, a])
                res = "ok"
            except Exception as e:                  # bad arguments: tell the model, keep going
                res = f"error: {e}"
            log("  ", name, json.dumps(a)[:90], res)
            messages.append({"role": "tool", "content": res})


def main(agent_path, out):
    agent = json.load(open(agent_path))
    t0 = time.time()
    frame = (f"Canvas is {W} wide x {H} tall pixel cells, (0,0) top-left. The horizon line is fixed at y={GROUND}. "
             f"The Pokémon stands in x {SPRITE[0]}-{SPRITE[2]}, y {SPRITE[1]}-{SPRITE[3]}: keep that area simple. "
             f"A chalkboard covers x {BOARD[0]}-{BOARD[2]}, y {BOARD[1]}-{BOARD[3]}: don't put important things there.")

    # 1. idea, as hot as it goes
    log("idea…")
    idea = chat([{"role": "user", "content":
        f"You design the home backdrop for a Pokémon in a pixel-art game. Be surprising and specific; avoid the obvious.\n"
        f"Pokémon: {agent['pokemon']} ({agent['type']} type), job: {agent['job']}.\n"
        f"Recent tasks: {'; '.join(agent['tasks'])}.\n"
        f"Past backdrops (do not repeat): {'; '.join(agent['past']) or 'none'}.\n"
        f"Describe one place: its name, mood, time of day, 6-10 things in it and where, and a palette of 8-16 hex colours."}],
        temp=1.6, think=True)["content"]
    log(idea[:600])
    spec = json.loads(chat([{"role": "user", "content": "Turn this into JSON.\n\n" + idea}], temp=0.2, fmt={
        "type": "object", "required": ["name", "mood", "palette", "elements"],
        "properties": {"name": S, "mood": S, "palette": {"type": "array", "items": S},
                       "elements": {"type": "array", "items": S}}})["content"])
    spec["palette"] = spec["palette"][:16]
    log("spec", json.dumps(spec))

    # 2. line art
    book = Book()
    log("line art…")
    msgs = [{"role": "user", "content":
        f"Draw the outlines (a coloring book page) for the backdrop '{spec['name']}' ({spec['mood']}). "
        f"Things to include: {'; '.join(spec['elements'])}.\n{frame}\n"
        f"Use stamps and shapes. Big shapes first (sky features, far land), then nearer things. Make 10-25 calls, then done_lines."}]
    run_tools(book, msgs, LINE_TOOLS, "done_lines", 40)
    book.find_regions()
    log(len(book.regions), "regions")

    # 3. colouring
    log("colouring…")
    msgs = [{"role": "user", "content":
        f"Colour this coloring book page of '{spec['name']}' ({spec['mood']}). Palette (use only these): {', '.join(spec['palette'])}.\n"
        f"Things in the picture: {'; '.join(spec['elements'])}.\n{frame}\nRegions:\n{book.describe()}\n"
        f"Call fill or dither once for every region listed, then done."}]
    run_tools(book, msgs, COLOR_TOOLS, "done", len(book.regions) + 20)

    # 4. look and fix, twice
    for rnd in (1, 2):
        log(f"review {rnd}…")
        img = book.render(4)
        msgs = [{"role": "user", "images": [png_b64(img)], "content":
            f"This is your backdrop '{spec['name']}' ({spec['mood']}), drawn so far. Grey means uncoloured. "
            f"Look at the whole image. Fix colours that look wrong, flat or clash, and colour any grey. "
            f"Palette: {', '.join(spec['palette'])}.\nRegions:\n{book.describe()}\nMake up to 15 calls, then done."}]
        run_tools(book, msgs, COLOR_TOOLS, "done", 20)

    book.render(2).save(f"{out}/{agent['pokemon'].lower()}.png")
    book.render(4).save(f"{out}/{agent['pokemon'].lower()}@4x.png")
    json.dump({"agent": agent, "idea": idea, "spec": spec, "steps": book.steps,
               "fill": {k: v for k, v in book.fill.items()}, "minutes": round((time.time() - t0) / 60, 1)},
              open(f"{out}/{agent['pokemon'].lower()}.json", "w"), indent=1, default=str)
    log("done in", round((time.time() - t0) / 60, 1), "min")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
