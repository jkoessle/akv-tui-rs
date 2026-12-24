#!/usr/bin/env python3
"""Render the synthetic test backend without a live Azure session.

From the repository root, with Source Code Pro and ImageMagick 7 + RSVG:
    cargo test --locked recording::record_demo -- --ignored --exact
    python3 assets/demo.py
"""

import json
from pathlib import Path
import subprocess
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
FRAMES = ROOT / 'target/demo-frames'
ASSETS = ROOT / 'assets'
INK, PAPER = '#dce8f8', '#0d1626'
PALETTE = {
    'Black': '#121e33', 'DarkGray': '#8396b5', 'Gray': '#bdcce1', 'White': '#ffffff',
    'Red': '#ff8895', 'Green': '#69e7aa', 'Blue': '#74aaff', 'Yellow': '#ffcc75',
    'Cyan': '#5fe1e6', 'Magenta': '#c5a1ff', 'LightRed': '#ffadad',
    'LightGreen': '#afffd6', 'LightBlue': '#94c8ff', 'LightYellow': '#ffe09c',
    'LightCyan': '#a5faff', 'LightMagenta': '#e0bfff',
}


def color(name, default):
    if name == 'Reset':
        return default
    if name.startswith('#'):
        return name
    return PALETTE[name]


def render(runs):
    # 130 x 33 terminal, 12 x 26 px cells, 20 px Source Code Pro (0.6 em advance).
    svg = [f'''<svg xmlns="http://www.w3.org/2000/svg" width="1624" height="958"
        font-family="Source Code Pro, monospace" font-size="20" xml:space="preserve">
      <rect width="1624" height="958" fill="{PAPER}"/>
      <rect width="1624" height="52" fill="#18263c"/>
      <circle cx="34" cy="26" r="7" fill="#ff8895"/>
      <circle cx="58" cy="26" r="7" fill="#ffcc75"/>
      <circle cx="82" cy="26" r="7" fill="#69e7aa"/>
      <text x="812" y="33" text-anchor="middle" fill="#bdcce1">akv  ·  Azure Key Vault</text>
      <text x="1592" y="33" text-anchor="end" fill="#69e7aa">synthetic demo</text>''']
    for col, row, width, fg, bg, bold, reverse, text in runs:
        x, y = 32 + col * 12, 76 + row * 26
        fg, bg = color(fg, INK), color(bg, PAPER)
        if reverse:
            fg, bg = bg, fg
        if bg != PAPER:
            svg.append(f'<rect x="{x}" y="{y}" width="{width * 12}" height="26" fill="{bg}"/>')
        if not text.strip():
            continue
        weight = 'bold' if bold else 'normal'
        # Join the borders across cell leading rather than relying on font metrics.
        for i, char in enumerate(text):
            if char in '│─┌┐└┘':
                cx, cy = x + i * 12 + 6, y + 13
                dx = -6 if char in '─┐┘' else 0
                dy = -13 if char in '│└┘' else 0
                ex = 6 if char in '─┌└' else 0
                ey = 13 if char in '│┌┐' else 0
                stroke = '#536b8e' if fg == INK else fg
                svg.append(f'<path d="M{cx+dx} {cy} H{cx+ex} M{cx} {cy+dy} V{cy+ey}" stroke="{stroke}" stroke-width="2"/>')
        label = text.translate(str.maketrans('│─┌┐└┘', '      ')).rstrip()
        if label:
            svg.append(f'<text x="{x}" y="{y+20}" fill="{fg}" font-weight="{weight}">{escape(label)}</text>')
    return ''.join(svg) + '</svg>'


animation = ['magick']
with (FRAMES / 'frames.jsonl').open(encoding='utf-8') as frames:
    for index, line in enumerate(frames):
        delay, runs = json.loads(line)
        png = ASSETS / 'screenshot.png' if index == 0 else FRAMES / f'{index}.png'
        subprocess.run(['magick', 'RSVG:-', '-strip', png], input=render(runs).encode(), check=True)
        animation.extend(['-delay', str(delay), png])
subprocess.run([*animation, '-loop', '0', '-layers', 'Optimize', ASSETS / 'demo.gif'], check=True)
