"""Procedural product artwork: a soft gradient tile with a simple line drawing of the product type.

No photos or third-party assets are used; every image is generated from the product's ``image_variant`` (icon)
and ``image_hue`` columns.
"""
from __future__ import annotations

from functools import lru_cache

from ..db import seed

S = 'fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"'
F = 'fill="#fff" fill-opacity=".9"'

ICONS: dict[str, str] = {
    "headphones": f'<path {S} d="M28 62V52a22 22 0 0 1 44 0v10"/><rect {F} x="22" y="58" width="12" height="20" rx="5"/><rect {F} x="66" y="58" width="12" height="20" rx="5"/>',
    "earbuds": f'<circle {F} cx="38" cy="44" r="9"/><path {S} d="M38 53v20"/><circle {F} cx="62" cy="44" r="9"/><path {S} d="M62 53v20"/>',
    "speaker": f'<rect {S} x="34" y="22" width="32" height="56" rx="6"/><circle {S} cx="50" cy="58" r="10"/><circle {F} cx="50" cy="35" r="4"/>',
    "soundbar": f'<rect {S} x="16" y="44" width="68" height="14" rx="7"/><path {S} d="M26 51h4M36 51h4M46 51h4M56 51h4M66 51h4"/>',
    "turntable": f'<rect {S} x="20" y="28" width="60" height="46" rx="5"/><circle {S} cx="46" cy="51" r="16"/><circle {F} cx="46" cy="51" r="3"/><path {S} d="M70 34l-6 22"/>',
    "laptop": f'<rect {S} x="26" y="30" width="48" height="32" rx="3"/><path {S} d="M18 70h64l-6-8H24z"/>',
    "monitor": f'<rect {S} x="18" y="24" width="64" height="40" rx="4"/><path {S} d="M50 64v10M38 76h24"/>',
    "keyboard": f'<rect {S} x="16" y="36" width="68" height="28" rx="5"/><path {S} d="M24 46h4M32 46h4M40 46h4M48 46h4M56 46h4M64 46h4M72 46h4M30 55h40"/>',
    "mouse": f'<rect {S} x="36" y="24" width="28" height="48" rx="14"/><path {S} d="M50 24v14"/>',
    "dock": f'<rect {S} x="22" y="40" width="56" height="22" rx="4"/><path {S} d="M30 51h6M42 51h6M54 51h6M66 51h4"/>',
    "drive": f'<rect {S} x="30" y="22" width="40" height="56" rx="7"/><path {S} d="M40 66h20"/>',
    "thermostat": f'<circle {S} cx="50" cy="50" r="26"/><circle {S} cx="50" cy="50" r="17"/><path {S} d="M50 38v12l8 6"/>',
    "doorbell": f'<rect {S} x="36" y="20" width="28" height="60" rx="12"/><circle {S} cx="50" cy="38" r="6"/><circle {F} cx="50" cy="62" r="6"/>',
    "bulb": f'<path {S} d="M38 56a16 16 0 1 1 24 0c-3 4-4 7-4 10H42c0-3-1-6-4-10z"/><path {S} d="M43 72h14M45 78h10"/>',
    "camera": f'<rect {S} x="30" y="26" width="40" height="40" rx="12"/><circle {S} cx="50" cy="46" r="9"/><path {S} d="M42 66l-4 10h24l-4-10"/>',
    "plug": f'<rect {S} x="32" y="34" width="36" height="40" rx="8"/><path {S} d="M42 34V22M58 34V22"/><circle {F} cx="50" cy="56" r="4"/>',
    "vacuum": f'<circle {S} cx="50" cy="52" r="26"/><circle {S} cx="50" cy="52" r="8"/><path {S} d="M34 34l6 6"/>',
    "coffee": f'<rect {S} x="26" y="22" width="48" height="56" rx="5"/><path {S} d="M36 22v14h28V22M40 60h20v10H40z"/>',
    "pot": f'<path {S} d="M26 44h48v24a8 8 0 0 1-8 8H34a8 8 0 0 1-8-8z"/><path {S} d="M36 44v-8h28v8M18 50h8M74 50h8"/>',
    "knife": f'<path {S} d="M24 70l34-40c6 4 8 12 4 18L44 66z"/><path {S} d="M24 70l-6 6"/>',
    "blender": f'<path {S} d="M34 22h32l-4 38H38z"/><rect {S} x="34" y="60" width="32" height="16" rx="3"/>',
    "pan": f'<circle {S} cx="42" cy="52" r="20"/><path {S} d="M62 52h22"/>',
    "kettle": f'<path {S} d="M30 74h40l-4-36H34z"/><path {S} d="M66 46c8 0 10 14 2 18M30 46l-8-6M42 30h16"/>',
    "scale": f'<rect {S} x="22" y="26" width="56" height="50" rx="10"/><rect {S} x="38" y="34" width="24" height="10" rx="2"/>',
    "mat": f'<rect {S} x="18" y="40" width="54" height="28" rx="4"/><circle {S} cx="72" cy="54" r="14"/>',
    "dumbbell": f'<path {S} d="M34 50h32"/><rect {F} x="20" y="38" width="10" height="24" rx="3"/><rect {F} x="70" y="38" width="10" height="24" rx="3"/><rect {F} x="28" y="42" width="6" height="16" rx="2"/><rect {F} x="66" y="42" width="6" height="16" rx="2"/>',
    "massager": f'<path {S} d="M30 34h40v12H30z"/><path {S} d="M46 46v28h8V46M70 40h8"/>',
    "rope": f'<path {S} d="M30 30c-10 30 20 50 40 40"/><rect {F} x="24" y="22" width="10" height="16" rx="3"/><rect {F} x="66" y="64" width="16" height="10" rx="3"/>',
    "bottle": f'<path {S} d="M42 22h16v8l6 8v38a4 4 0 0 1-4 4H40a4 4 0 0 1-4-4V38l6-8z"/><path {S} d="M36 52h28"/>',
    "backpack": f'<rect {S} x="30" y="28" width="40" height="50" rx="12"/><path {S} d="M42 28v-6h16v6M38 58h24v14H38z"/>',
    "tent": f'<path {S} d="M16 74L50 26l34 48z"/><path {S} d="M50 26v48M40 74l10-16 10 16"/>',
    "lamp": f'<path {S} d="M36 74h28M50 74V48l14-14"/><path {S} d="M56 26l16 16-10 4-10-10z"/>',
    "jacket": f'<path {S} d="M36 24l-14 10v42h18V44M64 24l14 10v42H60V44M36 24h28l-14 12z"/><path {S} d="M50 36v40"/>',
    "stove": f'<rect {S} x="24" y="50" width="52" height="20" rx="4"/><path {S} d="M50 50c-8-8 6-12 0-22"/>',
    "chair": f'<path {S} d="M36 22h28v30H36zM32 56h36M50 56v14M38 78l12-8 12 8"/>',
    "desk": f'<path {S} d="M16 40h68M24 40v36M76 40v36M24 56h52"/>',
    "arm": f'<path {S} d="M30 76h16M38 76V50l20-12 14 6"/><rect {S} x="62" y="30" width="22" height="16" rx="2"/>',
    "notebook": f'<rect {S} x="30" y="20" width="40" height="60" rx="3"/><path {S} d="M38 20v60M46 36h16M46 46h16"/>',
    "pad": f'<rect {S} x="18" y="34" width="64" height="34" rx="6"/><circle {S} cx="64" cy="51" r="8"/>',
    "controller": f'<path {S} d="M26 40h48a10 10 0 0 1 10 12l-4 14a6 6 0 0 1-10 2l-6-8H36l-6 8a6 6 0 0 1-10-2l-4-14a10 10 0 0 1 10-12z"/><path {S} d="M34 50h10M39 45v10"/><circle {F} cx="62" cy="48" r="3"/><circle {F} cx="68" cy="54" r="3"/>',
    "mic": f'<rect {S} x="40" y="18" width="20" height="36" rx="10"/><path {S} d="M32 46a18 18 0 0 0 36 0M50 64v12M40 78h20"/>',
    "watch": f'<rect {S} x="34" y="34" width="32" height="34" rx="8"/><path {S} d="M40 34l2-14h16l2 14M40 68l2 14h16l2-14M50 44v8h6"/>',
    "band": f'<rect {S} x="28" y="40" width="44" height="20" rx="10"/><rect {F} x="42" y="45" width="16" height="10" rx="3"/>',
    "ring": f'<ellipse {S} cx="50" cy="54" rx="22" ry="18"/><ellipse {S} cx="50" cy="54" rx="14" ry="10"/>',
    "glasses": f'<circle {S} cx="34" cy="52" r="12"/><circle {S} cx="66" cy="52" r="12"/><path {S} d="M46 50h8M22 48l-6-8M78 48l6-8"/>',
    "blanket": f'<path {S} d="M22 28h56v38c-10 8-20-6-28 2s-18 6-28-2z"/><path {S} d="M22 40h56M22 52h56"/>',
    "vase": f'<path {S} d="M42 22h16v8c10 8 14 18 10 32-2 8-8 14-18 14s-16-6-18-14c-4-14 0-24 10-32z"/>',
    "candle": f'<rect {S} x="38" y="44" width="24" height="32" rx="3"/><path {S} d="M50 44v-6"/><path {F} d="M50 22c6 6 4 12 0 14-4-2-6-8 0-14z"/>',
    "purifier": f'<rect {S} x="32" y="20" width="36" height="58" rx="10"/><path {S} d="M40 34h20M40 42h20M40 50h20M40 58h20"/>',
    "bedding": f'<rect {S} x="18" y="40" width="64" height="30" rx="4"/><rect {S} x="24" y="30" width="22" height="12" rx="4"/><rect {S} x="54" y="30" width="22" height="12" rx="4"/>',
    "clock": f'<circle {S} cx="50" cy="50" r="28"/><path {S} d="M50 34v16l10 8"/>',
    "box": f'<path {S} d="M24 36l26-12 26 12v30L50 78 24 66z"/><path {S} d="M24 36l26 12 26-12M50 48v30"/>',
}

_NAMES: list[str] | None = None


def icon_for_variant(variant) -> str:
    global _NAMES
    if _NAMES is None:
        _NAMES = seed.icon_names()
    try:
        return _NAMES[int(variant)]
    except (TypeError, ValueError, IndexError):
        return "box"


@lru_cache(maxsize=1024)
def product_svg(variant: int, hue: int) -> str:
    name = icon_for_variant(variant)
    h = int(hue) % 360
    h2 = (h + 38) % 360
    body = ICONS.get(name, ICONS["box"])
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" role="img" aria-label="product image">'
        f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="hsl({h},62%,58%)"/>'
        f'<stop offset="1" stop-color="hsl({h2},58%,40%)"/></linearGradient></defs>'
        '<rect width="100" height="100" fill="url(#g)"/>'
        '<circle cx="78" cy="18" r="26" fill="#fff" fill-opacity=".08"/><circle cx="12" cy="92" r="30" fill="#000" fill-opacity=".06"/>'
        f'<g transform="translate(50 50) scale(.9) translate(-50 -50)">{body}</g></svg>'
    )


def category_svg(slug: str) -> str:
    mapping = {"audio": (0, 210), "computing": (5, 230), "smart-home": (11, 160), "kitchen": (17, 20), "fitness": (25, 140),
               "outdoor": (30, 95), "office": (34, 260), "gaming": (39, 285), "wearables": (41, 330), "home": (47, 35)}
    variant, hue = mapping.get(slug, (51, 200))
    return product_svg(variant, hue)
