"""Render docs/demo.gif from a real `snoopwire demo` run.

    cargo build --release
    python scripts/make_demo.py

`snoopwire demo` uses a fake weather server and a throwaway folder; nothing on your
machine is read or changed. Needs Pillow (pip install pillow).
"""
import os
import re
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "target" / "release" / ("snoopwire.exe" if os.name == "nt" else "snoopwire")
OUT = ROOT / "docs" / "demo.gif"

W, H = 1180, 680
PAD, BAR = 20, 34
FONT_SIZE, LINE_H = 14, 20
MAX_COLS = 136
BG, BAR_BG, FG = (11, 6, 20), (24, 14, 40), (230, 220, 255)
SGR = {"1;31": (255, 77, 109), "1;35": (255, 45, 155), "35": (255, 45, 155), "36": (0, 229, 255),
       "2": (124, 107, 176), "1": (255, 255, 255), "1;32": (46, 232, 138), "33": (255, 196, 61)}


def font(name, size):
    for path in (f"C:/Windows/Fonts/{name}", f"/usr/share/fonts/truetype/dejavu/{name}"):
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


MONO, MONO_B = font("consola.ttf", FONT_SIZE), font("consolab.ttf", FONT_SIZE)
SYM = font("seguisym.ttf", FONT_SIZE + 2)
CW = MONO.getlength("M")
ROWS = (H - BAR - PAD * 2) // LINE_H
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain_len(s):
    return len(ANSI.sub("", s))


def clip(line):
    """Cut a colored line to MAX_COLS visible characters."""
    if plain_len(line) <= MAX_COLS:
        return line
    out, n = "", 0
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        if ANSI.fullmatch(part or "x") and part:
            out += part
            continue
        room = MAX_COLS - 1 - n
        if room <= 0:
            continue
        out += part[:room]
        n += len(part[:room])
    return out + "…\x1b[0m"


def spans(line):
    out, color, bold = [], FG, False
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        m = re.fullmatch(r"\x1b\[([0-9;]*)m", part)
        if m:
            code = m.group(1)
            color, bold = (FG, False) if code in ("0", "") else (SGR.get(code, FG), code.startswith("1"))
        elif part:
            out.append((part, color, bold))
    return out


def frame(lines, cursor=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, BAR], fill=BAR_BG)
    for i, col in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([16 + i * 22, 11, 28 + i * 22, 23], fill=col)
    d.text((W / 2, BAR / 2), "snoopwire  ·  demo with a fake weather tool", font=MONO, fill=(124, 107, 176), anchor="mm")
    visible = lines[-ROWS:]
    y = BAR + PAD
    for line in visible:
        x = PAD
        for text, color, bold in spans(line):
            for ch in text:
                if ch in "⚠✓↩":
                    d.text((x, y - 1), ch, font=SYM, fill=color)
                else:
                    d.text((x, y), ch, font=MONO_B if bold else MONO, fill=color)
                x += CW
        y += LINE_H
    if cursor and visible:
        x = PAD + CW * plain_len(visible[-1])
        d.rectangle([x, y - LINE_H + 3, x + CW - 2, y - 3], fill=(255, 45, 155))
    return img


def main():
    if not EXE.exists():
        sys.exit(f"build first: cargo build --release  (missing {EXE})")
    env = dict(os.environ)
    env.pop("NO_COLOR", None)
    run = subprocess.run([str(EXE), "demo"], capture_output=True, text=True, encoding="utf-8", env=env)
    lines = run.stdout.rstrip("\n").split("\n")
    # Keep the live feed; stop before the summary report (it repeats the alerts).
    cut = next((i for i, l in enumerate(lines) if "snoopwire report" in l), len(lines))
    feed = [clip(l) for l in lines[:cut]]
    while feed and not feed[-1].strip():
        feed.pop()

    frames, durations, screen = [], [], []

    def show(ms, cursor=False):
        frames.append(frame(screen, cursor))
        durations.append(ms)

    prompt = "\x1b[1;35m$\x1b[0m "
    screen.append(prompt)
    show(500, True)
    for ch in "snoopwire demo":
        screen[-1] += ch
        show(55, True)
    show(400, True)

    for line in feed:
        bare = ANSI.sub("", line)
        screen.append(line)
        if bare.startswith("Day"):
            show(2200)          # let people read the story beat
        elif "⚠" in bare:
            show(650)           # alerts land one at a time
        elif bare.strip():
            show(110)
        else:
            show(60)
    show(5500)                  # final hold on the pile of alerts

    OUT.parent.mkdir(exist_ok=True)
    palette = frames[-1].quantize(colors=64, method=Image.Quantize.MEDIANCUT)
    pframes = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    pframes[0].save(OUT, save_all=True, append_images=pframes[1:], duration=durations,
                    loop=0, optimize=True, disposal=1)
    print(f"wrote {OUT} ({len(frames)} frames, {sum(durations) / 1000:.1f}s, {OUT.stat().st_size / 1e6:.2f} MB)")


if __name__ == "__main__":
    main()
