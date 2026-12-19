"""Strict 60/30/10 palette audit on static/css/app.css."""

import pathlib
import re

CSS_PATH = pathlib.Path(__file__).resolve().parent.parent / "static" / "css" / "app.css"

ALLOWED_HEX = {
    # Forest green (60%) + derived
    "#0B3D2E", "#14532D", "#082B20", "#1B6B45",
    # Sand beige (30%) + derived
    "#E8DCC3", "#F5EFE0", "#D9CBAA",
    # Electric purple (10%) + derived
    "#7C3AED", "#A855F7", "#5B21B6",
    # Text
    "#FFFFFF", "#1A1A1A",
}


def test_css_palette_strict_compliance():
    css = CSS_PATH.read_text(encoding="utf-8")
    hexes = {h.upper() for h in re.findall(r"#[0-9A-Fa-f]{6}\b", css)}
    disallowed = hexes - ALLOWED_HEX
    assert not disallowed, f"Disallowed hex colors in app.css: {sorted(disallowed)}"
