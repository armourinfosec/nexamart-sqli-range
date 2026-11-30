"""Deterministic, fully fictional seed data for NexaMart.

Everything here is synthetic: names are combined from short lists, e-mail addresses use the reserved
``example.com/.net/.org`` domains (RFC 2606) and telephone numbers use the fictional ``555-01xx`` range.
The same seed always produces the same rows; only timestamps are anchored to the load date so the shop
looks current. Per-lab secrets (admin password, reset token, internal coupon code, ...) are *not* here —
the provisioner randomises them on every reset.
"""
from __future__ import annotations

import hashlib
import random
import secrets
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

SEED = 20241130

# Well-known accounts (ids are stable so labs can describe them)
ADMIN_ID = 1
ANALYST_ID = 2
SUPPORT_ID = 3
LEARNER_ID = 42
TARGET_CUSTOMER_ID = 117
INTERNAL_COUPON_ID = 9

LEARNER = {"username": "casey.morgan", "password": "NexaShop!24"}
ANALYST = {"username": "riley.chen", "password": "Insights!24"}

ROLES = [
    (1, "admin", "Full back-office access"),
    (2, "analyst", "Read-only access to sales reporting"),
    (3, "support", "Customer support agent"),
    (4, "customer", "Registered shopper"),
]

CATEGORIES = [
    ("audio", "Audio & Headphones", "Headphones, speakers and home audio from leading brands."),
    ("computing", "Laptops & Computing", "Laptops, monitors, keyboards and everything for your desk setup."),
    ("smart-home", "Smart Home", "Thermostats, cameras, lighting and connected home essentials."),
    ("kitchen", "Kitchen & Dining", "Coffee, cookware and countertop appliances."),
    ("fitness", "Fitness & Wellness", "Training gear, recovery tools and smart health devices."),
    ("outdoor", "Outdoor & Travel", "Packs, tents and gear for trails and travel."),
    ("office", "Office & Workspace", "Ergonomic furniture and productivity tools."),
    ("gaming", "Gaming", "Controllers, headsets and streaming gear."),
    ("wearables", "Wearables", "Smartwatches, trackers and connected accessories."),
    ("home", "Home & Living", "Décor, bedding and air-care for every room."),
]

# category -> (brands, [(product type, icon, low price, high price)])
CATALOG = {
    "audio": (["Aurevo", "Solenne", "Kestrel Audio"], [
        ("Wireless Noise-Cancelling Headphones", "headphones", 129, 379),
        ("True Wireless Earbuds", "earbuds", 59, 249),
        ("Portable Bluetooth Speaker", "speaker", 39, 199),
        ("Dolby Atmos Soundbar", "soundbar", 199, 899),
        ("Powered Bookshelf Speakers", "speaker", 179, 499),
        ("Belt-Drive Turntable", "turntable", 149, 449),
    ]),
    "computing": (["Vantor", "Quillon", "Brightfield"], [
        ("14\" Ultrabook Laptop", "laptop", 749, 1899),
        ("27\" 4K USB-C Monitor", "monitor", 279, 799),
        ("Low-Profile Mechanical Keyboard", "keyboard", 69, 219),
        ("Ergonomic Wireless Mouse", "mouse", 29, 119),
        ("Thunderbolt Docking Station", "dock", 129, 329),
        ("Portable NVMe SSD 1TB", "drive", 79, 189),
    ]),
    "smart-home": (["Halcyon", "Lumora", "Pinecrest"], [
        ("Learning Smart Thermostat", "thermostat", 129, 279),
        ("2K Video Doorbell", "doorbell", 79, 229),
        ("Colour Smart Bulb 4-Pack", "bulb", 39, 89),
        ("Indoor Security Camera", "camera", 35, 149),
        ("Smart Plug with Energy Monitoring", "plug", 15, 49),
        ("Robot Vacuum with Self-Empty Base", "vacuum", 249, 899),
    ]),
    "kitchen": (["Ostra", "Maribel Home", "Terrafin"], [
        ("Dual-Boiler Espresso Machine", "coffee", 299, 1299),
        ("5.8 qt Digital Air Fryer", "pot", 79, 199),
        ("8\" Damascus Chef's Knife", "knife", 59, 229),
        ("High-Speed Blender", "blender", 89, 449),
        ("Pre-Seasoned Cast Iron Skillet", "pan", 29, 89),
        ("Variable-Temperature Electric Kettle", "kettle", 39, 129),
    ]),
    "fitness": (["Ironleaf", "Kinetiq", "Solstice Fit"], [
        ("Wi-Fi Body Composition Scale", "scale", 39, 149),
        ("Non-Slip Yoga Mat 6mm", "mat", 25, 99),
        ("Adjustable Dumbbell Pair", "dumbbell", 149, 449),
        ("Percussion Massage Gun", "massager", 79, 299),
        ("Smart Jump Rope", "rope", 29, 79),
        ("Insulated Gym Bottle 32oz", "bottle", 19, 45),
    ]),
    "outdoor": (["Terrafin", "Northridge", "Cobalt Trail"], [
        ("30L Hiking Daypack", "backpack", 69, 189),
        ("Ultralight 2-Person Tent", "tent", 179, 549),
        ("Rechargeable Headlamp 600lm", "lamp", 25, 79),
        ("Packable Down Jacket", "jacket", 99, 289),
        ("Compact Camp Stove", "stove", 39, 129),
        ("Vacuum-Insulated Bottle 1L", "bottle", 25, 59),
    ]),
    "office": (["Brightfield", "Corvid Works", "Quillon"], [
        ("Mesh Ergonomic Office Chair", "chair", 249, 899),
        ("Electric Standing Desk", "desk", 349, 999),
        ("LED Architect Desk Lamp", "lamp", 45, 189),
        ("Dual Monitor Arm", "arm", 79, 229),
        ("Dotted Notebook Set (3)", "notebook", 15, 39),
        ("Wireless Charging Desk Pad", "pad", 35, 99),
    ]),
    "gaming": (["Vantor Play", "Kestrel Audio", "Nova Forge"], [
        ("Wireless Pro Controller", "controller", 49, 179),
        ("7.1 Surround Gaming Headset", "headphones", 59, 249),
        ("Ultralight Gaming Mouse", "mouse", 39, 159),
        ("4K Capture Card", "dock", 129, 299),
        ("USB Streaming Microphone", "mic", 59, 199),
        ("Ergonomic Gaming Chair", "chair", 199, 549),
    ]),
    "wearables": (["Lumora", "Kinetiq", "Halcyon"], [
        ("AMOLED Smartwatch", "watch", 149, 499),
        ("Slim Fitness Band", "band", 39, 129),
        ("Titanium Sleep Tracker Ring", "ring", 199, 349),
        ("Multisport GPS Watch", "watch", 199, 699),
        ("Open-Ear Sport Earphones", "earbuds", 79, 179),
        ("Smart Glasses Audio Frames", "glasses", 149, 329),
    ]),
    "home": (["Maribel Home", "Pinecrest", "Solenne"], [
        ("Chunky Knit Throw Blanket", "blanket", 49, 149),
        ("Handmade Ceramic Vase", "vase", 29, 119),
        ("Soy Wax Candle Trio", "candle", 25, 69),
        ("HEPA Air Purifier", "purifier", 99, 449),
        ("Stonewashed Linen Duvet Set", "bedding", 119, 329),
        ("Minimalist Wall Clock", "clock", 29, 89),
    ]),
}

MODELS = ["Air", "Pro", "Max", "Lite", "One", "S2", "X5", "Studio", "Go", "Edge", "Flex", "Core", "Prime",
          "Nova", "Pulse", "Arc", "Vista", "Halo", "Zen", "Sport"]

FIRST = ["Avery", "Jordan", "Taylor", "Morgan", "Riley", "Quinn", "Harper", "Rowan", "Elliot", "Sasha", "Noah",
         "Mia", "Liam", "Ava", "Ethan", "Zoe", "Lucas", "Isla", "Mateo", "Priya", "Arjun", "Mei", "Kenji", "Amara",
         "Tomasz", "Ingrid", "Diego", "Leila", "Omar", "Hana", "Felix", "Nadia", "Theo", "Clara", "Jonah", "Freya",
         "Malik", "Elena", "Rafael", "Yara", "Caleb", "Anika", "Dmitri", "Sofia", "Gabriel", "Imani", "Oscar",
         "Lucia", "Hugo", "Naomi", "Wes", "Talia", "Beau", "Keira", "Ravi", "Lena", "Marco", "Esme", "Kofi", "Nina"]
LAST = ["Alvarez", "Bennett", "Calloway", "Delgado", "Ellison", "Fairbanks", "Garrison", "Hollins", "Iverson",
        "Jansen", "Kowalski", "Lindqvist", "Marlowe", "Nakamura", "Okonkwo", "Pemberton", "Quintero", "Rasmussen",
        "Sorensen", "Thackeray", "Underwood", "Valdivia", "Whitlock", "Yamada", "Zielinski", "Ashworth", "Brennan",
        "Castellano", "Drummond", "Esposito", "Fitzgerald", "Gallagher", "Hargreaves", "Ibarra", "Jaramillo",
        "Kingsley", "Lockhart", "Montague", "Northcott", "Oyelaran", "Prescott", "Rourke", "Sinclair", "Townsend",
        "Vance", "Winslow", "Abernathy", "Blackwood", "Crowley", "Dunmore"]
DOMAINS = ["example.com", "example.net", "example.org", "mail.example.com", "inbox.example.net"]
CITIES = [
    ("Boston", "MA", "021"), ("Hartford", "CT", "061"), ("Albany", "NY", "122"), ("Chicago", "IL", "606"),
    ("Madison", "WI", "537"), ("Columbus", "OH", "432"), ("Austin", "TX", "787"), ("Atlanta", "GA", "303"),
    ("Raleigh", "NC", "276"), ("Denver", "CO", "802"), ("Phoenix", "AZ", "850"), ("San Diego", "CA", "921"),
    ("Portland", "OR", "972"), ("Seattle", "WA", "981"), ("Boise", "ID", "837"), ("Nashville", "TN", "372"),
]
AREA = ["202", "312", "415", "512", "617", "702", "720", "206", "404", "503", "608", "919"]
STREETS = ["Maple Avenue", "Harbor Street", "Cedar Lane", "Orchard Road", "Willow Court", "Summit Drive",
           "Juniper Way", "Riverside Boulevard", "Elmwood Place", "Granite Street", "Lakeview Terrace",
           "Foundry Row", "Meadowbrook Lane", "Beacon Hill Road", "Copperfield Drive"]

REGIONS = [(1, "Northeast", "NE"), (2, "Midwest", "MW"), (3, "South", "SO"), (4, "West", "WE"), (5, "Pacific Northwest", "PN")]
STORES = [
    # id, code, name, kind, city, region, address, is_public
    (1, "BOS-SEA", "NexaMart Boston Seaport", "retail", "Boston", 1, "88 Harbor Street, Boston, MA", 1),
    (2, "NYC-ALB", "NexaMart Albany Crossgates", "retail", "Albany", 1, "1 Crossgates Mall Rd, Albany, NY", 1),
    (3, "CHI-RIV", "NexaMart Chicago River North", "retail", "Chicago", 2, "410 N Foundry Row, Chicago, IL", 1),
    (4, "CMH-EAS", "NexaMart Columbus Easton", "retail", "Columbus", 2, "3940 Summit Drive, Columbus, OH", 1),
    (5, "AUS-DOM", "NexaMart Austin Domain", "retail", "Austin", 3, "11410 Century Oaks Terrace, Austin, TX", 1),
    (6, "ATL-MID", "NexaMart Atlanta Midtown", "retail", "Atlanta", 3, "1100 Peachtree Place, Atlanta, GA", 1),
    (7, "DEN-UNI", "NexaMart Denver Union Station", "retail", "Denver", 4, "1701 Wynkoop Street, Denver, CO", 1),
    (8, "SAN-UTC", "NexaMart San Diego UTC", "retail", "San Diego", 4, "4545 La Jolla Village Dr, San Diego, CA", 1),
    (9, "PDX-PRL", "NexaMart Portland Pearl", "retail", "Portland", 5, "1209 NW Juniper Way, Portland, OR", 1),
    (10, "SEA-SLU", "NexaMart Seattle South Lake Union", "retail", "Seattle", 5, "500 Westlake Ave, Seattle, WA", 1),
    (11, "DC-EDI", "Edison Distribution Center", "distribution", "Edison", 1, "Building 4, 200 Raritan Center Pkwy", 0),
    (12, "DC-REN", "Reno Fulfillment Center", "distribution", "Reno", 4, "9550 Logistics Way, Reno, NV", 0),
    (13, "RQ-COL", "Returns & Quarantine Hub", "internal", "Columbus", 2, "Dock 9, 2200 Granite Street, Columbus, OH", 0),
    (14, "HQ-STF", "Employee Store — HQ Campus", "internal", "Austin", 3, "Level 2, 600 Congress Ave, Austin, TX", 0),
]

COUPONS_PUBLIC = [
    (1, "WELCOME10", "10% off your first order", "percent", "10.00", "0.00", 1),
    (2, "FREESHIP", "Free standard shipping on any order", "fixed", "5.99", "0.00", 1),
    (3, "SPRING15", "15% off sitewide spring event", "percent", "15.00", "75.00", 1),
    (4, "AUDIO20", "20% off Audio & Headphones", "percent", "20.00", "100.00", 1),
    (5, "LOYALTY25", "Rewards members: $25 off $150", "fixed", "25.00", "150.00", 0),
    (6, "BULK100", "$100 off orders over $1,000", "fixed", "100.00", "1000.00", 1),
    (7, "NEWS5", "Newsletter subscribers: $5 off", "fixed", "5.00", "40.00", 1),
    (8, "HOLIDAY30", "Holiday 2024: 30% off (expired)", "percent", "30.00", "50.00", 0),
]
# (id, placeholder code (randomised per lab), description, type, value, min, active)
COUPONS_INTERNAL = [
    (INTERNAL_COUPON_ID, "NXSTAFF-PLACEHOLDER", "Employee appreciation — 100% off (staff use only)", "percent", "100.00", "0.00", 1),
    (10, "NXPARTNER-Q3", "Wholesale partner allowance (internal)", "percent", "40.00", "500.00", 0),
]

HELP_ARTICLES = [
    ("Orders & Shipping", "Track your order", "Follow your parcel from our warehouse to your door."),
    ("Orders & Shipping", "Shipping options and delivery times", "Standard, Express and in-store pickup explained."),
    ("Orders & Shipping", "Change or cancel an order", "How long you have to make changes after checkout."),
    ("Orders & Shipping", "Missing or damaged items", "What to do if something arrives broken or incomplete."),
    ("Orders & Shipping", "International shipping", "Where we ship and how duties are calculated."),
    ("Returns & Refunds", "Start a return", "Return most items within 30 days for a full refund."),
    ("Returns & Refunds", "Refund timelines", "When your refund reaches your original payment method."),
    ("Returns & Refunds", "Exchanges and replacements", "Swap a size, colour or faulty unit."),
    ("Returns & Refunds", "Non-returnable items", "Hygiene, software and personalised items."),
    ("Account & Security", "Reset your password", "Regain access to your NexaMart account."),
    ("Account & Security", "Update your profile and addresses", "Keep your details current for faster checkout."),
    ("Account & Security", "Recognise phishing e-mails", "How to tell a genuine NexaMart message from a scam."),
    ("Account & Security", "Close your account", "Permanently delete your account and data."),
    ("Payments", "Accepted payment methods", "Cards, NexaPay balance, invoice and pay-on-delivery."),
    ("Payments", "Using promo codes", "Where to enter a code and why it might not apply."),
    ("Payments", "Business invoicing", "Net-30 invoicing for verified business accounts."),
    ("Payments", "Price adjustments", "If the price drops within 14 days of purchase."),
    ("Products & Warranty", "Warranty coverage", "What the standard 1-year NexaMart warranty covers."),
    ("Products & Warranty", "Extended protection plans", "Accidental damage cover for electronics."),
    ("Products & Warranty", "Product recalls", "Current safety notices and how to get a remedy."),
    ("Products & Warranty", "Setting up smart home devices", "Pair thermostats, cameras and bulbs with the app."),
    ("NexaMart Rewards", "How Rewards points work", "Earn 2 points for every dollar you spend."),
    ("NexaMart Rewards", "Membership tiers", "Silver, Gold and Platinum benefits compared."),
    ("NexaMart Rewards", "Redeem points at checkout", "Turn points into instant savings."),
    ("Stores", "Store hours and services", "Opening hours, repairs and in-store pickup."),
    ("Stores", "Check stock in a store near you", "See live availability before you visit."),
    ("Stores", "Trade price list for businesses", "Download our current trade pricing."),
    ("Orders & Shipping", "Export your order history", "Get a CSV of past orders e-mailed to you."),
    ("Account & Security", "Saved searches and alerts", "Get notified when new products match your search."),
    ("Products & Warranty", "Back-in-stock notifications", "Sign up to hear when an item returns."),
]

TICKET_SUBJECTS = [
    ("Delivery", "Parcel marked delivered but not received"), ("Delivery", "Delivery delayed past estimated date"),
    ("Returns", "Return label not received"), ("Returns", "Refund not showing yet"),
    ("Product", "Headphones won't pair with my laptop"), ("Product", "Thermostat firmware update failed"),
    ("Billing", "Charged twice for one order"), ("Billing", "Promo code didn't apply"),
    ("Account", "Can't update my shipping address"), ("Account", "Rewards points missing"),
    ("Product", "Missing screws in standing desk box"), ("Delivery", "Wrong item delivered"),
]

REVIEW_TEXT = {
    5: [("Exceeded expectations", "Build quality is excellent and it arrived two days early. Would buy again."),
        ("Absolutely love it", "Setup took five minutes and it has worked flawlessly every day since."),
        ("Best purchase this year", "Premium feel, great performance, and the price was right during the sale.")],
    4: [("Very good, minor quibbles", "Does everything I need. The included cable is a little short."),
        ("Solid choice", "Great value overall. Instructions could be clearer but support was helpful."),
        ("Happy with it", "Performs well. Took off one star because the packaging was excessive.")],
    3: [("It's okay", "Works as described but nothing special for the price."),
        ("Mixed feelings", "Some features are great, others feel unfinished. Hoping for a firmware update.")],
    2: [("Not what I expected", "Feels cheaper than the photos suggest. Returning it."),
        ("Disappointing", "Stopped working properly after three weeks. Replacement was quick though.")],
    1: [("Would not recommend", "Arrived damaged and the replacement had the same issue.")],
}


def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def new_salt(rng: random.Random | None = None) -> str:
    if rng is None:
        return secrets.token_hex(8)
    return "%016x" % rng.getrandbits(64)


def _money(x: float) -> Decimal:
    return Decimal(f"{x:.2f}")


def _price(rng: random.Random, lo: int, hi: int) -> Decimal:
    raw = rng.uniform(lo, hi)
    return Decimal(f"{int(raw) + 0.99 if raw > 20 else raw:.2f}")


def generate(now: datetime | None = None) -> dict[str, list[dict]]:
    """Return {table: [row, ...]} with explicit ids."""
    rng = random.Random(SEED)
    now = (now or datetime.now(timezone.utc).replace(tzinfo=None)).replace(minute=0, second=0, microsecond=0)
    d: dict[str, list[dict]] = {}

    def ago(days: float, hours: float = 0) -> datetime:
        return now - timedelta(days=days, hours=hours)

    d["roles"] = [{"id": i, "name": n, "description": ds} for i, n, ds in ROLES]
    d["regions"] = [{"id": i, "name": n, "code": c} for i, n, c in REGIONS]
    d["stores"] = [
        {"id": i, "code": c, "name": n, "kind": k, "city": ci, "region_id": r, "address": a, "is_public": p,
         "opened_at": (now - timedelta(days=400 + i * 97)).date()}
        for i, c, n, k, ci, r, a, p in STORES
    ]
    d["categories"] = [
        {"id": i + 1, "slug": s, "name": n, "description": ds, "sort_order": i + 1, "is_public": 1}
        for i, (s, n, ds) in enumerate(CATEGORIES)
    ]
    cat_id = {s: i + 1 for i, (s, _, _) in enumerate(CATEGORIES)}

    # ------------------------------------------------------------------ products
    products = []
    pid = 0
    for slug, (brands, types) in CATALOG.items():
        for t_index, (ptype, icon, lo, hi) in enumerate(types):
            for b_index in range(2):
                pid += 1
                brand = brands[(t_index + b_index) % len(brands)]
                model = MODELS[(pid * 7 + b_index) % len(MODELS)]
                name = f"{brand} {model} {ptype}"
                price = _price(rng, lo, hi)
                on_sale = rng.random() < 0.28
                products.append(_product(rng, pid, slug, cat_id[slug], brand, name, ptype, icon, price, on_sale, now, 1))
    # unreleased products (embargoed launches) — hidden from every public listing
    upcoming = [
        ("audio", "Aurevo", "Aurevo Pulse X Studio Headphones (2026)", "Wireless Noise-Cancelling Headphones", "headphones", 449),
        ("computing", "Vantor", "Vantor Edge 16 Creator Laptop (Preview)", "Creator Laptop", "laptop", 2399),
        ("smart-home", "Halcyon", "Halcyon Sentinel 360 Floodlight Camera", "Floodlight Camera", "camera", 279),
        ("kitchen", "Ostra", "Ostra Barista Touch Pro Espresso System", "Espresso Machine", "coffee", 1599),
        ("wearables", "Lumora", "Lumora Halo Ring Gen 3", "Smart Ring", "ring", 399),
        ("gaming", "Nova Forge", "Nova Forge Titan Handheld Console", "Handheld Console", "controller", 699),
        ("outdoor", "Northridge", "Northridge Summit Pro 3-Season Tent", "3-Season Tent", "tent", 649),
        ("home", "Solenne", "Solenne Aura Smart Diffuser", "Smart Diffuser", "candle", 129),
    ]
    for slug, brand, name, ptype, icon, base in upcoming:
        pid += 1
        products.append(_product(rng, pid, slug, cat_id[slug], brand, name, ptype, icon, Decimal(f"{base}.99"), False, now, 0))
    d["products"] = products
    released = [p for p in products if p["is_released"]]

    # ------------------------------------------------------------------ users
    users = []
    salt = new_salt(rng)
    users.append(_user(ADMIN_ID, "administrator", "it-admin@nexamart.example.com", "Morgan", "Hale", "+1-617-555-0100",
                       1, salt, hash_password(secrets.token_urlsafe(18), salt), "staff", ago(1460)))
    salt = new_salt(rng)
    users.append(_user(ANALYST_ID, ANALYST["username"], "riley.chen@nexamart.example.com", "Riley", "Chen",
                       "+1-512-555-0101", 2, salt, hash_password(ANALYST["password"], salt), "staff", ago(820)))
    salt = new_salt(rng)
    users.append(_user(SUPPORT_ID, "sam.patel", "sam.patel@nexamart.example.com", "Sam", "Patel", "+1-512-555-0102",
                       3, salt, hash_password(secrets.token_urlsafe(18), salt), "staff", ago(640)))
    seen = {"administrator", ANALYST["username"], "sam.patel"}
    tiers = ["Silver"] * 6 + ["Gold"] * 3 + ["Platinum"]
    for uid in range(10, 262):
        if uid == LEARNER_ID:
            first, last, uname = "Casey", "Morgan", LEARNER["username"]
        elif uid == TARGET_CUSTOMER_ID:
            first, last, uname = "Dana", "Whitfield", "dana.whitfield"
        else:
            first, last = rng.choice(FIRST), rng.choice(LAST)
            uname = f"{first}.{last}".lower()
            while uname in seen:
                uname = f"{first}.{last}{rng.randint(2, 99)}".lower()
        seen.add(uname)
        email = f"{uname}@{rng.choice(DOMAINS)}"
        phone = f"+1-{rng.choice(AREA)}-555-01{rng.randint(0, 99):02d}"
        salt = new_salt(rng)
        pw = LEARNER["password"] if uid == LEARNER_ID else secrets.token_urlsafe(12)
        u = _user(uid, uname, email, first, last, phone, 4, salt, hash_password(pw, salt), rng.choice(tiers),
                  ago(rng.uniform(30, 1300)))
        u["marketing_opt_in"] = 1 if rng.random() < 0.55 else 0
        u["last_login_at"] = ago(rng.uniform(0, 60))
        users.append(u)
    d["users"] = users
    customers = [u for u in users if u["role_id"] == 4]

    # ------------------------------------------------------------------ addresses
    addresses = []
    aid = 0
    for u in users:
        if u["role_id"] != 4:
            continue
        for n in range(1 if rng.random() < 0.75 else 2):
            aid += 1
            city, region, zip3 = rng.choice(CITIES)
            addresses.append({
                "id": aid, "user_id": u["id"], "label": "Home" if n == 0 else "Work",
                "recipient": f"{u['first_name']} {u['last_name']}",
                "line1": f"{rng.randint(10, 9800)} {rng.choice(STREETS)}",
                "line2": f"Apt {rng.randint(1, 40)}{rng.choice('ABCD')}" if rng.random() < 0.3 else None,
                "city": city, "region": region, "postal_code": f"{zip3}{rng.randint(0, 99):02d}", "country": "US",
                "phone": u["phone"], "is_default": 1 if n == 0 else 0,
            })
    d["addresses"] = addresses
    addr_by_user: dict[int, dict] = {}
    for a in addresses:
        addr_by_user.setdefault(a["user_id"], a)

    # ------------------------------------------------------------------ reviews
    reviews = []
    rid = 0
    for p in released:
        for _ in range(rng.randint(1, 7)):
            rid += 1
            rating = rng.choices([5, 4, 3, 2, 1], [46, 30, 13, 7, 4])[0]
            title, body = rng.choice(REVIEW_TEXT[rating])
            author = rng.choice(customers)
            reviews.append({
                "id": rid, "product_id": p["id"], "user_id": author["id"],
                "author_name": f"{author['first_name']} {author['last_name'][0]}.", "rating": rating,
                "title": title, "body": body, "is_published": 1 if rng.random() < 0.95 else 0,
                "verified_purchase": 1 if rng.random() < 0.8 else 0, "created_at": ago(rng.uniform(1, 500)),
            })
    d["product_reviews"] = reviews
    for p in products:
        rs = [r["rating"] for r in reviews if r["product_id"] == p["id"] and r["is_published"]]
        p["rating_count"] = len(rs)
        p["rating_avg"] = Decimal(f"{(sum(rs) / len(rs)) if rs else 0:.2f}")

    # ------------------------------------------------------------------ inventory
    inventory = []
    iid = 0
    for p in products:
        for s in STORES:
            iid += 1
            internal = not s[7]
            qty = rng.randint(40, 400) if internal else (0 if rng.random() < 0.12 else rng.randint(1, 36))
            if not p["is_released"] and not internal:
                qty = 0
            inventory.append({"id": iid, "product_id": p["id"], "store_id": s[0], "quantity": qty,
                              "reserved": rng.randint(0, 4) if qty else 0, "reorder_point": 5 if not internal else 50,
                              "updated_at": ago(rng.uniform(0, 3))})
    d["inventory"] = inventory

    # ------------------------------------------------------------------ coupons
    coupons = []
    for cid, code, desc, typ, val, mn, active in COUPONS_PUBLIC:
        coupons.append({"id": cid, "code": code, "description": desc, "discount_type": typ,
                        "discount_value": Decimal(val), "min_order_total": Decimal(mn), "is_internal": 0,
                        "is_active": active, "starts_at": ago(200 + cid * 3),
                        "expires_at": ago(20) if code == "HOLIDAY30" else now + timedelta(days=180),
                        "max_redemptions": None, "times_redeemed": rng.randint(20, 900), "created_by": ADMIN_ID})
    for cid, code, desc, typ, val, mn, active in COUPONS_INTERNAL:
        coupons.append({"id": cid, "code": code, "description": desc, "discount_type": typ,
                        "discount_value": Decimal(val), "min_order_total": Decimal(mn), "is_internal": 1,
                        "is_active": active, "starts_at": ago(90), "expires_at": now + timedelta(days=365),
                        "max_redemptions": 50, "times_redeemed": rng.randint(0, 12), "created_by": ADMIN_ID})
    d["coupons"] = coupons

    # ------------------------------------------------------------------ orders
    orders, items = [], []
    oid, item_id = 0, 0
    number = 1048213
    statuses = ["delivered"] * 8 + ["shipped"] * 2 + ["processing", "cancelled", "refunded"]
    for n in range(900):
        oid += 1
        number += rng.randint(3, 41)
        guest = rng.random() < 0.14
        if n < 7:
            user = next(u for u in users if u["id"] == LEARNER_ID)
            guest = False
        else:
            user = rng.choice(customers)
        placed = ago(rng.uniform(0.5, 540)) if n >= 7 else ago(12 + n * 37)
        status = rng.choice(statuses)
        if placed > ago(3):
            status = rng.choice(["processing", "shipped"])
        lines = rng.sample(released, rng.choices([1, 2, 3, 4], [50, 30, 14, 6])[0])
        subtotal = Decimal("0")
        for p in lines:
            item_id += 1
            qty = rng.choices([1, 2, 3], [82, 14, 4])[0]
            lt = p["price"] * qty
            subtotal += lt
            items.append({"id": item_id, "order_id": oid, "product_id": p["id"], "sku": p["sku"],
                          "product_name": p["name"], "unit_price": p["price"], "quantity": qty, "line_total": lt})
        coupon = rng.choice([1, 3, 4, 7]) if rng.random() < 0.18 else None
        discount = _money(float(subtotal) * 0.10) if coupon in (1, 3, 4) else (Decimal("5.00") if coupon == 7 else Decimal("0"))
        shipping = Decimal("0.00") if subtotal >= 50 else Decimal("5.99")
        tax = _money(float(subtotal - discount) * 0.0725)
        if guest:
            city, region, zip3 = rng.choice(CITIES)
            gf, gl = rng.choice(FIRST), rng.choice(LAST)
            ship_name, email, uid = f"{gf} {gl}", f"{gf}.{gl}{rng.randint(1, 99)}@{rng.choice(DOMAINS)}".lower(), None
            line1, pc = f"{rng.randint(10, 9800)} {rng.choice(STREETS)}", f"{zip3}{rng.randint(0, 99):02d}"
        else:
            a = addr_by_user.get(user["id"]) or addresses[0]
            ship_name, email, uid = a["recipient"], user["email"], user["id"]
            city, region, line1, pc = a["city"], a["region"], a["line1"], a["postal_code"]
        orders.append({
            "id": oid, "order_number": f"NX-{number}", "user_id": uid, "contact_email": email, "status": status,
            "subtotal": subtotal, "discount_total": discount, "shipping_total": shipping, "tax_total": tax,
            "grand_total": subtotal - discount + shipping + tax, "coupon_id": coupon, "ship_name": ship_name,
            "ship_line1": line1, "ship_city": city, "ship_region": region, "ship_postal_code": pc, "ship_country": "US",
            "shipping_method": rng.choice(["Standard (3–5 days)"] * 4 + ["Express (1–2 days)", "Store pickup"]),
            "payment_method": rng.choice(["Card ending 4242", "NexaPay balance", "Card ending 1881", "Business invoice"]),
            "placed_at": placed, "updated_at": placed + timedelta(days=rng.randint(0, 5)),
        })
    d["orders"] = orders
    d["order_items"] = items

    # ------------------------------------------------------------------ support
    tickets, msgs = [], []
    mid = 0
    for t in range(1, 81):
        cat, subject = rng.choice(TICKET_SUBJECTS)
        user = next(u for u in users if u["id"] == LEARNER_ID) if t <= 2 else rng.choice(customers)
        user_orders = [o for o in orders if o["user_id"] == user["id"]]
        created = ago(rng.uniform(0.2, 200))
        status = rng.choice(["open", "awaiting customer", "resolved", "resolved", "closed"])
        tickets.append({"id": t, "ticket_number": f"SUP-{20480 + t * 7}", "user_id": user["id"], "subject": subject,
                        "category": cat, "order_reference": user_orders[0]["order_number"] if user_orders and rng.random() < 0.7 else None,
                        "status": status, "priority": rng.choice(["normal"] * 4 + ["high", "low"]),
                        "created_at": created, "updated_at": created + timedelta(hours=rng.randint(1, 72))})
        mid += 1
        msgs.append({"id": mid, "ticket_id": t, "author_user_id": user["id"],
                     "author_name": f"{user['first_name']} {user['last_name']}", "is_staff": 0,
                     "body": f"Hi, {subject.lower()}. Could you take a look? Thanks.", "created_at": created})
        if status != "open":
            mid += 1
            msgs.append({"id": mid, "ticket_id": t, "author_user_id": SUPPORT_ID, "author_name": "Sam (NexaMart Support)",
                         "is_staff": 1, "body": "Thanks for reaching out — I've looked into this and updated your case. "
                                                "Let us know if there is anything else we can help with.",
                         "created_at": created + timedelta(hours=rng.randint(1, 30))})
    d["support_tickets"] = tickets
    d["support_ticket_messages"] = msgs

    d["help_articles"] = [
        {"id": i + 1, "slug": _slug(title), "title": title, "category": cat, "summary": summary,
         "body": _article_body(title, summary), "is_published": 1, "views": rng.randint(150, 48000),
         "updated_at": ago(rng.uniform(5, 300))}
        for i, (cat, title, summary) in enumerate(HELP_ARTICLES)
    ]
    d["kb_integrations"] = [
        {"id": 1, "provider": "Zephyr Chat widget", "environment": "production", "api_key": "zc_pub_" + "%024x" % rng.getrandbits(96), "created_at": ago(300)},
        {"id": 2, "provider": "MailRelay transactional", "environment": "staging", "api_key": "mr_test_" + "%024x" % rng.getrandbits(96), "created_at": ago(210)},
        {"id": 3, "provider": "Helpdesk Sync", "environment": "production", "api_key": "HDSYNC-PLACEHOLDER", "created_at": ago(120)},
    ]

    # ------------------------------------------------------------------ marketing & personalisation
    d["marketing_campaigns"] = [
        {"id": i + 1, "code": c, "name": n, "channel": ch, "starts_at": ago(120 - i * 9), "ends_at": None if i % 3 else ago(10)}
        for i, (c, n, ch) in enumerate([
            ("spring-event", "Spring Event", "email"), ("audio-week", "Audio Week", "social"),
            ("back-to-school", "Back to School", "search"), ("smart-home-sale", "Smart Home Sale", "display"),
            ("rewards-double", "Double Rewards Weekend", "email"), ("newsletter-weekly", "Weekly Newsletter", "email"),
            ("creator-collab", "Creator Collab", "affiliate"), ("outdoor-launch", "Outdoor Launch", "social"),
            ("retarget-cart", "Cart Reminder", "display"), ("brand-search", "Brand Search", "search"),
            ("partner-portal", "Partner Portal", "referral"), ("holiday-preview", "Holiday Preview", "email"),
        ])
    ]
    d["visitor_profiles"] = [
        {"id": i, "visitor_id": "%032x" % rng.getrandbits(128), "first_seen": ago(rng.uniform(20, 400)),
         "last_seen": ago(rng.uniform(0, 19)), "visits": rng.randint(1, 80),
         "last_product_id": rng.choice(released)["id"]}
        for i in range(1, 61)
    ]
    d["marketing_touchpoints"] = [
        {"id": i, "visitor_id": rng.choice(d["visitor_profiles"])["visitor_id"], "campaign_id": rng.randint(1, 12),
         "utm_source": rng.choice(["newsletter", "instagram", "google", "partner", "youtube"]),
         "utm_medium": rng.choice(["email", "social", "cpc", "referral"]), "landing_path": rng.choice(["/", "/products", "/search"]),
         "created_at": ago(rng.uniform(0, 90))}
        for i in range(1, 301)
    ]
    d["stock_alerts"] = [
        {"id": i, "product_id": rng.choice(released)["id"], "email": rng.choice(customers)["email"],
         "created_at": ago(rng.uniform(0, 60)), "notified_at": None}
        for i in range(1, 31)
    ]
    d["saved_searches"] = []
    terms = ["noise cancelling", "standing desk", "espresso", "smartwatch", "tent", "air purifier", "4k monitor", "earbuds"]
    for i in range(1, 41):
        u = rng.choice(customers)
        t = rng.choice(terms)
        d["saved_searches"].append({"id": i, "user_id": u["id"], "name": t.title(), "query_text": t, "notify": 1,
                                    "created_at": ago(rng.uniform(5, 200)), "last_run_at": ago(rng.uniform(0, 5))})
    d["saved_searches"].append({"id": 41, "user_id": LEARNER_ID, "name": "Headphones", "query_text": "headphones",
                                "notify": 1, "created_at": ago(40), "last_run_at": ago(2)})
    d["export_jobs"] = [
        {"id": i, "user_id": rng.choice(customers)["id"], "kind": "order_history_csv",
         "parameters": f"from_date={(now - timedelta(days=365)).date()}", "status": "delivered",
         "delivered_to": rng.choice(customers)["email"], "created_at": ago(rng.uniform(2, 90)), "completed_at": ago(1)}
        for i in range(1, 11)
    ]
    d["password_resets"] = [
        {"id": i, "user_id": rng.choice(customers)["id"], "token": "%040x" % rng.getrandbits(160),
         "requested_ip": f"198.51.100.{rng.randint(2, 250)}", "created_at": ago(30 + i), "expires_at": ago(29 + i),
         "used_at": ago(29.5 + i) if i % 2 else None}
        for i in range(1, 7)
    ]
    actions = [("product.update", "product"), ("coupon.create", "coupon"), ("order.refund", "order"),
               ("user.role_change", "user"), ("inventory.adjust", "inventory"), ("login.success", "session"),
               ("report.export", "report"), ("ticket.close", "ticket")]
    d["audit_logs"] = []
    staff = [(ADMIN_ID, "administrator"), (ANALYST_ID, ANALYST["username"]), (SUPPORT_ID, "sam.patel")]
    for i in range(1, 401):
        actor = rng.choice(staff)
        action, entity = rng.choice(actions)
        d["audit_logs"].append({"id": i, "actor_user_id": actor[0], "actor_name": actor[1], "action": action,
                                "entity": entity, "entity_id": str(rng.randint(1, 900)),
                                "ip_address": f"10.20.{rng.randint(0, 9)}.{rng.randint(2, 250)}",
                                "details": f"{action.replace('.', ' ')} via back office", "created_at": ago(rng.uniform(0, 365))})
    return d


def _product(rng, pid, slug, category_id, brand, name, ptype, icon, price, on_sale, now, released):
    compare = _money(float(price) * rng.uniform(1.12, 1.35)) if on_sale else None
    features = {
        "headphones": "adaptive noise cancelling, 40-hour battery and multipoint Bluetooth 5.3",
        "laptop": "a 2.8K display, all-day battery and a precision glass trackpad",
        "coffee": "PID temperature control, a commercial steam wand and pre-infusion",
        "watch": "an always-on display, dual-band GPS and 10-day battery life",
    }.get(icon, "premium materials, thoughtful design and a two-year warranty")
    return {
        "id": pid, "sku": f"{slug[:3].upper()}-{10000 + pid * 13}", "slug": _slug(name), "name": name, "brand": brand,
        "category_id": category_id,
        "short_description": f"{ptype} with {features.split(',')[0]}.",
        "description": (f"The {name} brings {features}. Designed and tested by {brand} for everyday reliability, "
                        f"it ships with everything you need to get started and is backed by NexaMart's 30-day returns."),
        "price": price, "compare_at_price": compare, "trade_price": _money(float(price) * 0.72),
        "rating_avg": Decimal("0"), "rating_count": 0, "is_released": released,
        "release_date": (now + timedelta(days=rng.randint(20, 120))).date() if not released else (now - timedelta(days=rng.randint(30, 700))).date(),
        "image_hue": rng.randint(0, 359), "image_variant": _ICON_INDEX.setdefault(icon, len(_ICON_INDEX)),
        "created_at": now - timedelta(days=rng.randint(10, 700)), "updated_at": now - timedelta(days=rng.randint(0, 9)),
    }


_ICON_INDEX: dict[str, int] = {}


def icon_names() -> list[str]:
    generate()  # populates _ICON_INDEX deterministically
    return sorted(_ICON_INDEX, key=_ICON_INDEX.get)


def _user(uid, username, email, first, last, phone, role, salt, pw_hash, tier, created):
    return {"id": uid, "username": username, "email": email, "password_hash": pw_hash, "password_salt": salt,
            "first_name": first, "last_name": last, "phone": phone, "role_id": role, "status": "active",
            "loyalty_tier": tier, "marketing_opt_in": 0, "created_at": created, "last_login_at": None,
            "updated_at": None}


def _slug(s: str) -> str:
    out = "".join(ch.lower() if ch.isalnum() else "-" for ch in s)
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")


def _article_body(title: str, summary: str) -> str:
    return (f"{summary}\n\n"
            f"This guide explains {title.lower()} step by step. Most requests can be completed from your account "
            "dashboard in a few minutes.\n\n"
            "1. Sign in to your NexaMart account.\n2. Open the relevant section from the account menu.\n"
            "3. Follow the on-screen prompts and confirm.\n\n"
            "Still need help? Open a support ticket and our team will reply within one business day.")
