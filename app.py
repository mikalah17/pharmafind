"""
PharmaFind

security foundation:
- SECRET_KEY, DB login and CARTO key are read from the .env file
- CSRF tokens on every POST form (Flask-WTF)
- rate limits on login, signup, report and review submission (Flask-Limiter)
- "next" redirects only ever go to local paths
- lat/lng inputs are validated before use

privacy and account control:
- privacy policy page (/privacy) and a required consent checkbox at customer,
staff and pharmacy signup. the time of consent is stored in privacy_consent_at.
- customers can delete their own review and their whole account
- changing or resetting a password logs out every other device
(session_version column on customers, pharmacy_users and admins)
- business permit uploads are checked as real images (save_permit_photo)

notifications.py for email side, wired in at 
/pharmacy/<id>/medicine/<id>/update, gated by staff_login_required
and a pharmacy-ownership check.

business permit photos are saved in uploads/permits/
and can only be viewed by a logged-in admin.

staff sign-up also asks for the pharmacist's full name as shown on their PRC ID, their
PRC license number and a photo of it (same private folder, admin-only). An admin checks
these against the PRC's online verification and marks the license verified on the dashboard.
Staff (not owners) cannot log in or use any staff page until that is done, on top of the
pharmacy owner approving them.

owner / staff emails: the pharmacy owner is emailed when someone asks to join their pharmacy
(notify_owners_of_staff_request), and a staff member is emailed if the owner declines their
request or removes them later (notify_staff_access_ended).

report emails: the customer who files a report gets a "we received it" email, and
another one when an admin dismisses it or removes the pharmacy/review
(see notifications.py). Every report has a reference number (PF-2026-000007) that is
shown to the reporter in those emails and to admins on the dashboard and activity log.

staff approval email: once a staff member's email is confirmed, the pharmacy owner has
approved them AND an admin has verified their PRC license, they get one email saying
their account is fully set up (notify_staff_fully_verified). It is triggered from all
three steps, so it goes out whichever one happens last, and only ever once.

run: py app.py
then open given link
"""

from PIL import Image, ImageOps, UnidentifiedImageError
import io
import math 
import re
import hashlib 
import threading
import secrets
from datetime import datetime, timedelta, timezone
import os
import uuid
from functools import wraps
from urllib.parse import urlparse


from dotenv import load_dotenv

load_dotenv()  # must run before db / notifications are imported

from flask import (Flask, render_template, request, redirect, url_for, session,
                flash, send_from_directory, abort, jsonify, g)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash
import mysql.connector

from db import get_connection
from notifications import send_issue_report
from notifications import (notify_stock_change, notify_admins_of_report,
                           notify_reporter_of_report_received, notify_reporters_of_outcome,
                           notify_staff_fully_verified, notify_owners_of_staff_request,
                           notify_staff_access_ended, report_reference,
                           read_unsubscribe_token, _send_email as send_email)
app = Flask(__name__)

# secret keys, will come from .env file
SECRET_KEY = os.environ.get("SECRET_KEY", "")
if len(SECRET_KEY) < 16 or SECRET_KEY.startswith("CHANGE_THIS"):
    raise RuntimeError(
        "SECRET_KEY is missing or too short. Add a line like SECRET_KEY=<long random text> "
        "to your .env file. Generate one with: "
        'py -c "import secrets; print(secrets.token_hex(32))"'
    )

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    WTF_CSRF_TIME_LIMIT=None,        
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,  # 5mb / request
    RATELIMIT_ENABLED=os.environ.get("RATELIMIT_ENABLED", "1") != "0",
)

csrf = CSRFProtect(app)

limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")

# rate limits
LIMIT_LOGIN = "10 per minute;60 per hour"
LIMIT_ADMIN_LOGIN = "5 per minute;20 per hour"
LIMIT_SIGNUP = "10 per hour"
LIMIT_PHARMACY_SIGNUP = "5 per hour"
LIMIT_REPORT = "10 per hour"
LIMIT_REVIEW = "20 per hour"
LIMIT_FAVORITE = "60 per minute"
LIMIT_RESET = "5 per hour"
LIMIT_ACCOUNT = "10 per hour"
LIMIT_CONFIRM = "30 per hour"
LIMIT_VERIFY = "10 per hour"
VERIFY_HOURS = 24
VERIFY_COOLDOWN_SECONDS = 60
VERIFY_ACCOUNTS = ("customer", "staff")
CODE_MINUTES = 15                       # how long an emailed staff confirmation code works
LIMIT_CODE = "5 per 15 minutes"         # tries at entering the code (per IP)
LIMIT_CODE_RESEND = "5 per hour"
LIMIT_SUGGEST = "120 per minute"   

MIN_PASSWORD_LENGTH = 8
PH_TZ = timezone(timedelta(hours=8))
MAX_STOCK = 100000

CONFIRM_WINDOW_DAYS = 7      
FLAG_WINDOW_DAYS = 30        
FLAG_MIN_ANSWERS = 5         
FLAG_MISMATCH_RATE = 0.4     
DISPUTE_MIN_MISMATCHES = 2   

PRIVACY_CONSENT_MESSAGE = "Please read and accept the Privacy Policy to continue."
PRC_NOT_VERIFIED_MESSAGE = ("Your PRC license hasn't been verified yet. A PharmaFind administrator "
                            "will check it, and we'll email you as soon as you're verified.")
OWNER_NOT_VERIFIED_MESSAGE = ("Your pharmacy is still waiting for an administrator to verify your business permit "
                              "and FDA license. You can log in once it has been verified. "
                              "Use Check status to follow its progress.")
PRC_NAME_MAX = 150
PASSWORD_UPDATED_MESSAGE = "Password updated. Any other devices you were logged in on have been logged out."

# business permit photo uploads
PERMIT_UPLOAD_FOLDER = os.path.join(app.root_path, "uploads", "permits")
os.makedirs(PERMIT_UPLOAD_FOLDER, exist_ok=True)
ALLOWED_PHOTO_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}
# PRC license numbers are digits only (usually 7); spaces and dashes are stripped before checking
PRC_NUMBER_PATTERN = re.compile(r"\d{5,10}")
PERMIT_FORMAT_EXTENSIONS = {"JPEG": "jpg", "PNG": "png", "WEBP": "webp"}


def allowed_photo(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_PHOTO_EXTENSIONS

PUBLIC_PHOTO_FOLDER = os.path.join(app.root_path, "static", "pharmacy_photos")
os.makedirs(PUBLIC_PHOTO_FOLDER, exist_ok=True)
MAX_GALLERY_PHOTOS = 6
Image.MAX_IMAGE_PIXELS = 50_000_000
PAYMENT_LABELS = {"cash": "Cash", "gcash": "GCash", "maya": "Maya", "card": "Credit/debit card"}


def save_public_image(file, max_side):
    """Checks the upload is a real image, strips metadata by re-encoding it as WEBP,
    and returns the saved filename. Raises ValueError with a friendly message."""
    if not file or not file.filename:
        return None
    if not allowed_photo(file.filename):
        raise ValueError("Photos must be JPG, PNG, or WEBP.")
    try:
        img = Image.open(file.stream)
        if img.format not in ("JPEG", "PNG", "WEBP"):
            raise ValueError("Photos must be JPG, PNG, or WEBP.")
        img.load()  
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        raise ValueError("That file isn't a valid image.")

    img = ImageOps.exif_transpose(img)
    img = img.convert("RGBA" if img.mode in ("RGBA", "LA", "P") else "RGB")
    img.thumbnail((max_side, max_side))
    filename = f"{uuid.uuid4().hex}.webp"
    img.save(os.path.join(PUBLIC_PHOTO_FOLDER, filename), "WEBP", quality=85)
    return filename

def delete_public_image(filename):
    if filename:
        try:
            os.remove(os.path.join(PUBLIC_PHOTO_FOLDER, os.path.basename(filename)))
        except OSError:
            pass

def save_permit_photo(file, label="permit photo"):
    """Checks a permit upload is a real image and saves it privately. Raises ValueError.
    The file extension comes from what the image really is, not from the uploaded name."""
    if not file or not file.filename or not allowed_photo(file.filename):
        raise ValueError(f"The {label} must be a JPG, PNG, or WEBP image.")
    try:
        img = Image.open(file.stream)
        detected = img.format
        img.verify()
    except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError):
        raise ValueError("That file isn't a valid image.")
    if detected not in PERMIT_FORMAT_EXTENSIONS:
        raise ValueError(f"The {label} must be a JPG, PNG, or WEBP image.")
    file.stream.seek(0)
    filename = f"{uuid.uuid4().hex}.{PERMIT_FORMAT_EXTENSIONS[detected]}"
    file.save(os.path.join(PERMIT_UPLOAD_FOLDER, filename))
    return filename

def delete_permit_photo(filename):
    if filename:
        try:
            os.remove(os.path.join(PERMIT_UPLOAD_FOLDER, os.path.basename(filename)))
        except OSError:
            pass

def parse_clock(value):
    """'09:30' -> '09:30:00' for MySQL, or None if empty or invalid."""
    try:
        return datetime.strptime((value or "").strip(), "%H:%M").strftime("%H:%M:%S")
    except ValueError:
        return None


def _to_time(value):
    if value is None:
        return None
    if isinstance(value, timedelta):  
        return (datetime.min + value).time()
    return value


@app.template_filter("hhmm")
def hhmm(value):
    t = _to_time(value)
    return t.strftime("%H:%M") if t else ""


@app.template_filter("clock")
def clock(value):
    t = _to_time(value)
    return t.strftime("%I:%M %p").lstrip("0") if t else ""

DAY_CODES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
DAY_NAMES = dict(zip(DAY_CODES, ["Monday", "Tuesday", "Wednesday", "Thursday",
                                 "Friday", "Saturday", "Sunday"]))


def parse_days(values):
    """['Sat', 'Mon'] -> 'Mon,Sat' (week order, junk ignored). '' if nothing valid was ticked."""
    return ",".join(d for d in DAY_CODES if d in values)


def days_set(days_open):
    """'Mon,Tue' -> {'Mon', 'Tue'}. Empty or missing means every day, so old rows keep working."""
    return {d for d in (days_open or "").split(",") if d in DAY_CODES} or set(DAY_CODES)


@app.template_filter("days_label")
def days_label(days_open):
    """'Mon,Tue,Wed,Thu,Fri,Sat' -> 'Mon–Sat'; 'Mon,Wed,Fri' -> 'Mon, Wed, Fri'."""
    days = days_set(days_open)
    if len(days) == 7:
        return "Every day"
    runs, start, prev = [], None, None
    for i in (i for i, d in enumerate(DAY_CODES) if d in days):
        if start is None:
            start = prev = i
        elif i == prev + 1:
            prev = i
        else:
            runs.append((start, prev))
            start = prev = i
    runs.append((start, prev))
    parts = []
    for a, b in runs:
        if a == b:
            parts.append(DAY_CODES[a])
        elif b == a + 1:
            parts.append(f"{DAY_CODES[a]}, {DAY_CODES[b]}")
        else:
            parts.append(f"{DAY_CODES[a]}–{DAY_CODES[b]}")
    return ", ".join(parts)


def is_open_now(opening, closing, days_open=None):
    """True/False for a pharmacy right now (Philippine time), or None if no hours are set.
    Equal opening and closing times mean open 24 hours. days_open is optional so old
    callers keep working; without it every day counts as open."""
    o, c = _to_time(opening), _to_time(closing)
    if o is None or c is None:
        return None
    now_dt = datetime.now(PH_TZ)
    now = now_dt.time()
    days = days_set(days_open)
    today = DAY_CODES[now_dt.weekday()]
    yesterday = DAY_CODES[(now_dt.weekday() - 1) % 7]
    if o == c:
        return today in days
    if o < c:
        return today in days and o <= now <= c
    # overnight: the early-morning part belongs to the previous day's opening
    return (now >= o and today in days) or (now <= c and yesterday in days)


app.jinja_env.globals["is_open_now"] = is_open_now

# small helpers

def safe_next(target, fallback):
    """Only allow redirects to local paths like /pharmacy/3 (never other sites)."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return fallback


def redirect_back(fallback_endpoint="index"):
    """Redirect to the page the request came from, but only if it is on this site."""
    fallback = url_for(fallback_endpoint)
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if parsed.netloc == request.host:
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
            return redirect(safe_next(target, fallback))
    return redirect(fallback)


def to_float(value):
    """Returns a finite float, or None if the value is empty or not a number."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def password_error(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    return None

def valid_email(email):
    """Basic format check. Ownership of the address is proven by the confirmation email."""
    return (0 < len(email) <= 150 and " " not in email
            and "@" in email and "." in email.rsplit("@", 1)[-1])
def clean_name(value):
    """Trims and collapses repeated spaces: '  Bio   gesic ' -> 'Bio gesic'."""
    return " ".join((value or "").split())


# dosage form -> unit name
DOSAGE_FORMS = {"Tablet": "tablet", "Capsule": "capsule", "Syrup": "bottle",
                "Oral Drops": "bottle", "Cream": "tube"}


def clean_strength(value):
    """Bare numbers get 'mg' added: '5' -> '5 mg', '2.5' -> '2.5 mg'. Anything with a unit is kept as typed."""
    s = clean_name(value)
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return s + " mg"
    return s


def med_label(name, strength):
    return f"{name} {strength}".strip()


def validate_medicine_form(form, allow_unset_form=False):
    """Returns (values, errors). errors maps a field name to the message shown under it."""
    v = {
        "medicine_name": clean_name(form.get("medicine_name", "")),
        "generic_name": clean_name(form.get("generic_name", "")),
        "strength": clean_strength(form.get("strength", "")),
        "dosage_form": form.get("dosage_form", ""),
        "category": "rx" if form.get("category") == "rx" else "otc",
        "stock_qty": (form.get("stock_qty") or "").strip(),
    }
    errors = {}
    if not v["medicine_name"]:
        errors["medicine_name"] = "Enter the brand or medicine name."
    elif len(v["medicine_name"]) > 150:
        errors["medicine_name"] = "Keep the name to 150 characters or fewer."
    if len(v["generic_name"]) > 150:
        errors["generic_name"] = "Keep the generic name to 150 characters or fewer."
    if len(v["strength"]) > 40:
        errors["strength"] = "Keep the strength to 40 characters or fewer."
    if v["dosage_form"] not in DOSAGE_FORMS and not (allow_unset_form and v["dosage_form"] == ""):
        errors["dosage_form"] = "Choose a dosage form."

    try:
        stock = int(v["stock_qty"])
    except ValueError:
        stock = None
    if stock is None or stock < 0:
        errors["stock_qty"] = "Enter a whole number of 0 or more."
    elif stock > MAX_STOCK:
        errors["stock_qty"] = f"Stock can't be more than {MAX_STOCK:,}."

    v["_stock"] = stock
    return v, errors


def inventory_form_error(mode, values, errors, medicine_id=None, title_name="", locked=False):
    """Remember the form + errors, then send the user back so the dialog reopens with them."""
    session["inv_form"] = {
        "mode": mode, "medicine_id": medicine_id, "title_name": title_name, "locked": locked,
        "values": {k: val for k, val in values.items() if not k.startswith("_")},
        "errors": errors,
    }
    return redirect_back("staff_inventory")

def pharmacy_exists(cur, pharmacy_id):
    cur.execute("SELECT 1 FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE AND is_verified = TRUE", (pharmacy_id,))
    return cur.fetchone() is not None

# activity log

LOG_PER_PAGE = 50
INVENTORY_LOG_DAYS = 90
ADMIN_LOG_CATEGORIES = ["account", "pharmacy", "review", "report", "team", "moderation"]
OWNER_LOG_CATEGORIES = ["inventory", "login", "pharmacy", "review", "team", "moderation"]


def log_event(cur, category, action, actor, pharmacy_id=None, target_type=None, target_id=None, detail=None):
    """Writes one activity row using the caller's cursor, so it commits together with the action."""
    actor_type, actor_id, actor_name = actor
    cur.execute(
        """INSERT INTO activity_log
            (category, action, actor_type, actor_id, actor_name, pharmacy_id, target_type, target_id, detail)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (category, action, actor_type, actor_id, actor_name, pharmacy_id,
            target_type, target_id, (detail or None) and detail[:500])
    )


def admin_actor():
    return ("admin", session.get("admin_id"), session.get("admin_username"))


def staff_actor():
    return ("staff", session.get("staff_id"), session.get("staff_username"))


def customer_actor():
    return ("customer", session.get("customer_id"), session.get("customer_name"))


def actor_for(kind, user_id):
    name_key = {"customer": "customer_name", "staff": "staff_username", "admin": "admin_username"}[kind]
    return (kind, user_id, session.get(name_key))


def valid_date(value):
    try:
        return datetime.strptime(value or "", "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        return ""


def page_url(page):
    args = request.args.to_dict()
    args["page"] = page
    return url_for(request.endpoint, **args)


def page_links(page, pages):
    """[(1, url), (2, url), (None, None), (30, url)]: numbered pager with '…' gaps."""
    keep = sorted(n for n in {1, 2, 3, page - 1, page, page + 1, pages} if 1 <= n <= pages)
    out, last = [], 0
    for n in keep:
        if n - last > 1:
            out.append((None, None))
        out.append((n, page_url(n)))
        last = n
    return out


def strip_price(text):
    """Old activity rows were written with prices (₱4.50 → ₱5.00, stock 1 → 2). Prices are no
    longer shown anywhere, so drop them when old rows are displayed."""
    text = re.sub(r"₱[\d.,]+ → ₱[\d.,]+,\s*", "", text or "")
    return re.sub(r"₱[\d.,]+,\s*", "", text)


def log_sentence(r):
    """One activity row -> the sentence shown in the owner's log."""
    action, detail = r["action"], (r["detail"] or "")
    name, _, rest = detail.partition(": ")
    if action == "listing_added":
        return f"Added {name} medicine listing."
    if action == "listing_updated":
        m = re.search(r"stock (\d+) → (\d+)", rest)
        if m and m.group(1) != m.group(2):
            return f"Updated {name} stock: {m.group(1)} → {m.group(2)}."
        return f"Updated {name}."
    if action == "dispute_updated":
        return f"Updated {name} inventory and cleared its dispute."
    if action == "login":
        return "Logged in."
    fixed = {
        "listing_removed": f"Removed {detail} from inventory.",
        "dispute_resolved": f"Checked {detail} and cleared its dispute.",
        "reply_posted": "Replied to a customer review.",
        "reply_removed": "Removed a review reply.",
        "profile_updated": "Saved the pharmacy profile.",
        "photos_added": f"Added gallery photos ({detail}).",
        "photo_deleted": "Deleted a gallery photo.",
        "staff_request": "Requested staff access.",
        "staff_approved": "Approved a staff access request.",
        "staff_removed": "Removed a staff member's access.",
        "resubmitted": "Resubmitted the pharmacy for review.",
        "pharmacy_registered": "Registered the pharmacy.",
    }
    if action in fixed:
        return fixed[action]
    text = action.replace("_", " ").capitalize()
    return f"{text}: {detail}" if detail else text


def query_log(allowed, pharmacy_id=None):
    """Search, tag filter, date range and pagination shared by the admin and owner log pages."""
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "")
    if category not in allowed:
        category = ""
    date_from = valid_date(request.args.get("from"))
    date_to = valid_date(request.args.get("to"))
    actor = request.args.get("actor", "")
    actor_id = None
    if re.fullmatch(r"u[0-9]{1,9}", actor):
        actor_id = int(actor[1:])          # one specific team member
    elif actor not in ("owner", "staff"):
        actor = ""
    page = max(request.args.get("page", 1, type=int), 1)

    where = ["l.category IN (" + ",".join(["%s"] * len(allowed)) + ")"]
    params = list(allowed)
    if pharmacy_id:
        where.append("l.pharmacy_id = %s")
        params.append(pharmacy_id)
    if category:
        where.append("l.category = %s")
        params.append(category)
    if q:
        like = f"%{q}%"
        actor_match = "l.actor_name LIKE %s" if not pharmacy_id else "(l.actor_type = 'staff' AND l.actor_name LIKE %s)"
        where.append(f"(l.detail LIKE %s OR {actor_match} OR l.action LIKE %s OR p.name LIKE %s OR l.category LIKE %s)")
        params += [like, like, f"%{q.replace(' ', '_')}%", like, like]
    if date_from:
        where.append("l.created_at >= %s")
        params.append(date_from)
    if date_to:
        where.append("l.created_at < DATE_ADD(%s, INTERVAL 1 DAY)")
        params.append(date_to)

    if actor_id is not None:
        where.append("(l.actor_type = 'staff' AND l.actor_id = %s)")
        params.append(actor_id)
    elif actor:
        where.append("u.role = %s")
        params.append(actor)

    base = """
        FROM activity_log l
        LEFT JOIN pharmacies p
        ON p.pharmacy_id = COALESCE(l.pharmacy_id, CASE WHEN l.target_type = 'pharmacy' THEN l.target_id END)
        LEFT JOIN pharmacy_users u ON l.actor_type = 'staff' AND u.user_id = l.actor_id
        WHERE """ + " AND ".join(where)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)

# old inventory change logs are removed here to prevent pileup
    cur.execute(
        "DELETE FROM activity_log WHERE category IN ('inventory', 'login') AND created_at < NOW() - INTERVAL %s DAY",
        (INVENTORY_LOG_DAYS,)
    )
    conn.commit()

    cur.execute("SELECT COUNT(*) AS n " + base, params)
    total = cur.fetchone()["n"]
    pages = max(1, math.ceil(total / LOG_PER_PAGE))
    page = min(page, pages)

    cur.execute(
        "SELECT l.*, p.name AS pharmacy_name, u.role AS actor_role " + base +
        " ORDER BY l.created_at DESC, l.log_id DESC LIMIT %s OFFSET %s",
        params + [LOG_PER_PAGE, (page - 1) * LOG_PER_PAGE]
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()

    for r in rows:
        r["detail"] = strip_price(r.get("detail"))
        r["text"] = log_sentence(r)

    return {
        "rows": rows,
        "page_links": page_links(page, pages),
        "total": total,
        "page": page,
        "pages": pages,
        "f": {"q": q, "category": category, "actor": actor, "date_from": date_from, "date_to": date_to},
        "prev_url": page_url(page - 1) if page > 1 else None,
        "next_url": page_url(page + 1) if page < pages else None,
    }

ACCOUNT_TABLES = {
    "customer": ("customers", "customer_id"),
    "staff": ("pharmacy_users", "user_id"),
    "admin": ("admins", "admin_id"),
}
LOGIN_ENDPOINTS = {"customer": "login", "staff": "staff_login", "admin": "admin_login"}

SESSION_VERSION_KEYS = {"customer": "customer_sv", "staff": "staff_sv", "admin": "admin_sv"}


def change_password(kind, user_id, current, new, confirm):
    """Changes a password after checking the current one. Returns an error message or None.
    Bumping session_version logs out every other device; this one stays logged in."""
    table, id_col = ACCOUNT_TABLES[kind]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(f"SELECT password_hash FROM {table} WHERE {id_col} = %s", (user_id,))
    row = cur.fetchone()

    error = None
    if not row or not check_password_hash(row["password_hash"], current):
        error = "Your current password is incorrect."
    elif password_error(new):
        error = password_error(new)
    elif new != confirm:
        error = "The two new passwords don't match."
    else:
        cur.execute(
            f"UPDATE {table} SET password_hash = %s, session_version = session_version + 1 WHERE {id_col} = %s",
            (generate_password_hash(new), user_id)
        )
        log_event(cur, "account", "password_changed", actor_for(kind, user_id))
        conn.commit()
        cur.execute(f"SELECT session_version FROM {table} WHERE {id_col} = %s", (user_id,))
        session[SESSION_VERSION_KEYS[kind]] = cur.fetchone()["session_version"]

    cur.close()
    conn.close()
    return error


def change_email(kind, user_id, new_email, password):
    """Admins change email immediately. Customers and staff get a confirmation link at the
    new address, and the login email only changes when it's clicked. Returns an error or None."""
    table, id_col = ACCOUNT_TABLES[kind]
    new_email = (new_email or "").strip().lower()
    if not valid_email(new_email):
        return "Please enter a valid email address."

    needs_confirm = kind in VERIFY_ACCOUNTS
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(f"SELECT password_hash, email FROM {table} WHERE {id_col} = %s", (user_id,))
    row = cur.fetchone()

    error = None
    if not row or not check_password_hash(row["password_hash"], password):
        error = "Your password is incorrect."
    elif needs_confirm and new_email == (row["email"] or "").lower():
        error = "That is already your email address."
    elif needs_confirm:
        cur.execute(f"SELECT 1 FROM {table} WHERE email = %s", (new_email,))
        if cur.fetchone():
            error = "That email is already used by another account."
    else:
        try:
            cur.execute(f"UPDATE {table} SET email = %s WHERE {id_col} = %s", (new_email, user_id))
            log_event(cur, "account", "email_changed", actor_for(kind, user_id))
            conn.commit()
        except mysql.connector.IntegrityError:
            conn.rollback()
            error = "That email is already used by another account."

    if needs_confirm and not error:
        log_event(cur, "account", "email_change_requested", actor_for(kind, user_id), detail=new_email)
        conn.commit()
    old_email = row["email"] if row else None
    cur.close()
    conn.close()

    if needs_confirm and not error:
        send_verification_email(kind, user_id, new_email, "email_change", new_email=new_email)
        if old_email:
            threading.Thread(
                target=_send_email_safely,
                args=(old_email, "A change to your PharmaFind email was requested",
                      "Someone asked to change the email on your PharmaFind account.\n\n"
                      "Nothing changes until the link sent to the new address is clicked. "
                      "If this wasn't you, change your password right away."),
                daemon=True
            ).start()
    return error
MAX_FOLLOWS = 50


def get_subscription_keys(customer_id):
    """Returns {(pharmacy_id, medicine_id), ...} the customer follows (empty set for guests)."""
    if not customer_id:
        return set()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT pharmacy_id, medicine_id FROM notification_subscriptions WHERE customer_id = %s",
        (customer_id,)
    )
    keys = {(row[0], row[1]) for row in cur.fetchall()}
    cur.close()
    conn.close()
    return keys


def _notify_safely(*args):
    """Runs in a background thread, so a slow or failing email never affects the staff member."""
    try:
        notify_stock_change(*args)
    except Exception as exc:
        app.logger.warning("Notification failed: %s", exc)

def _notify_admins_safely(*args):
    """Background thread, so a slow SMTP send never delays the customer's report."""
    try:
        notify_admins_of_report(*args)
    except Exception as exc:
        app.logger.warning("Admin report alert failed: %s", exc)

def _notify_reporter_received_safely(report_id):
    """Background thread: 'we got your report' email to the customer who filed it."""
    try:
        notify_reporter_of_report_received(report_id)
    except Exception as exc:
        app.logger.warning("Report received email failed: %s", exc)

def _notify_staff_verified_safely(user_id):
    """Background thread: 'your account is fully set up' email to a staff member."""
    try:
        notify_staff_fully_verified(user_id)
    except Exception as exc:
        app.logger.warning("Staff verified email failed: %s", exc)

def email_staff_if_fully_verified(user_id):
    """Call this AFTER a change is committed that could complete a staff member's setup
    (email confirmed, owner approved, or PRC verified). It checks all three, so calling it
    when something is still missing just does nothing."""
    threading.Thread(target=_notify_staff_verified_safely, args=(user_id,), daemon=True).start()

def _notify_owners_staff_request_safely(user_id):
    """Background thread: tells the pharmacy owner someone asked to join."""
    try:
        notify_owners_of_staff_request(user_id)
    except Exception as exc:
        app.logger.warning("Owner staff-request email failed: %s", exc)

def email_owners_of_staff_request(user_id):
    threading.Thread(target=_notify_owners_staff_request_safely, args=(user_id,), daemon=True).start()

def _notify_staff_access_ended_safely(user_id, previous_status):
    try:
        notify_staff_access_ended(user_id, previous_status)
    except Exception as exc:
        app.logger.warning("Staff access-ended email failed: %s", exc)

def email_staff_access_ended(user_id, previous_status):
    """Call AFTER the owner's change is committed. previous_status is 'pending' (request
    declined) or 'approved' (removed from the team)."""
    threading.Thread(target=_notify_staff_access_ended_safely,
                     args=(user_id, previous_status), daemon=True).start()

def _notify_reporters_outcome_safely(report_ids, outcome):
    """Background thread: tells reporters what the admin decided."""
    try:
        notify_reporters_of_outcome(report_ids, outcome)
    except Exception as exc:
        app.logger.warning("Report outcome email failed: %s", exc)

def email_reporters_of_outcome(report_ids, outcome):
    """Call this AFTER the admin's change is committed. Does nothing for an empty list."""
    if report_ids:
        threading.Thread(
            target=_notify_reporters_outcome_safely,
            args=(list(report_ids), outcome),
            daemon=True
        ).start()

def close_pending_reports(cur, target_type, target_id, new_status="resolved"):
    """Marks every pending report on one pharmacy/review and returns their ids,
    so the reporters can be emailed once the change is committed."""
    cur.execute(
        "SELECT report_id FROM reports WHERE target_type = %s AND target_id = %s AND status IN ('pending','in_review')",
        (target_type, target_id)
    )
    report_ids = [row[0] for row in cur.fetchall()]
    if report_ids:
        cur.execute(
            "UPDATE reports SET status = %s WHERE target_type = %s AND target_id = %s AND status IN ('pending','in_review')",
            (new_status, target_type, target_id)
        )
    return report_ids


def _send_email_safely(*args):
    try:
        send_email(*args)
    except Exception as exc:
        app.logger.warning("Verification email failed: %s", exc)


def absolute_url(endpoint, **values):
    base = os.environ.get("APP_BASE_URL", "").rstrip("/") or request.host_url.rstrip("/")
    return base + url_for(endpoint, **values)


def send_verification_email(account_type, account_id, to_email, purpose="signup",
                            new_email=None, cooldown=False):
    """Creates a fresh token (older ones for the same purpose stop working) and emails the link.
    Returns False if skipped because one was sent very recently."""
    conn = get_connection()
    cur = conn.cursor()
    if cooldown:
        cur.execute(
            """SELECT 1 FROM email_verifications
                WHERE account_type = %s AND account_id = %s AND purpose = %s
                    AND created_at > NOW() - INTERVAL %s SECOND LIMIT 1""",
            (account_type, account_id, purpose, VERIFY_COOLDOWN_SECONDS)
        )
        if cur.fetchone():
            cur.close()
            conn.close()
            return False

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    cur.execute(
        """UPDATE email_verifications SET used_at = NOW()
            WHERE account_type = %s AND account_id = %s AND purpose = %s AND used_at IS NULL""",
        (account_type, account_id, purpose)
    )
    cur.execute(
        """INSERT INTO email_verifications
            (account_type, account_id, purpose, new_email, token_hash, expires_at)
        VALUES (%s, %s, %s, %s, %s, NOW() + INTERVAL %s HOUR)""",
        (account_type, account_id, purpose, new_email, token_hash, VERIFY_HOURS)
    )
    conn.commit()
    cur.close()
    conn.close()

    link = absolute_url("verify_email", token=token)
    if purpose == "signup":
        subject = "Verify your PharmaFind email"
        body = ("Welcome to PharmaFind! Confirm your email address to finish setting up your account:\n\n"
                f"{link}\n\nThis link expires in {VERIFY_HOURS} hours. "
                "If you didn't sign up, you can ignore this email.")
    else:
        subject = "Confirm your new PharmaFind email"
        body = ("Someone asked to change the email on a PharmaFind account to this address.\n\n"
                f"Confirm the change here:\n{link}\n\nThis link expires in {VERIFY_HOURS} hours. "
                "If this wasn't you, ignore this email and nothing will change.")
    threading.Thread(target=_send_email_safely, args=(to_email, subject, body), daemon=True).start()
    return True


def resend_verification(kind, account_id):
    """Re-sends the signup confirmation link. Returns the message to flash."""
    if kind not in VERIFY_ACCOUNTS:
        return "Nothing to confirm."
    table, id_col = ACCOUNT_TABLES[kind]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(f"SELECT email, email_verified_at FROM {table} WHERE {id_col} = %s", (account_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row["email"]:
        return "No email address on this account."
    if row["email_verified_at"]:
        return "Your email is already confirmed."

    sent = send_verification_email(kind, account_id, row["email"], "signup",
                                   new_email=row["email"], cooldown=True)
    if not sent:
        return f"A link was just sent. Please wait {VERIFY_COOLDOWN_SECONDS} seconds before asking for another."
    return "Confirmation link sent. Check your inbox (and spam folder)."


def send_staff_code(user_id, to_email, cooldown=False):
    """Emails a staff member a fresh 6-digit confirmation code (older codes stop working).
    Only a hash of the code is stored. Returns False if skipped because one was sent very recently."""
    conn = get_connection()
    cur = conn.cursor()
    if cooldown:
        cur.execute(
            """SELECT 1 FROM email_verifications
                WHERE account_type = 'staff' AND account_id = %s AND purpose = 'signup_code'
                    AND created_at > NOW() - INTERVAL %s SECOND LIMIT 1""",
            (user_id, VERIFY_COOLDOWN_SECONDS)
        )
        if cur.fetchone():
            cur.close()
            conn.close()
            return False

    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256(f"{user_id}:{code}".encode()).hexdigest()
    cur.execute(
        "DELETE FROM email_verifications WHERE account_type = 'staff' AND account_id = %s AND purpose = 'signup_code'",
        (user_id,)
    )
    cur.execute(
        """INSERT INTO email_verifications
            (account_type, account_id, purpose, new_email, token_hash, expires_at)
        VALUES ('staff', %s, 'signup_code', %s, %s, NOW() + INTERVAL %s MINUTE)""",
        (user_id, to_email, code_hash, CODE_MINUTES)
    )
    conn.commit()
    cur.close()
    conn.close()

    subject = "Your PharmaFind confirmation code"
    body = (f"Your PharmaFind confirmation code is:\n\n{code}\n\n"
            f"Enter it on the confirmation page. It expires in {CODE_MINUTES} minutes. "
            "If you didn't sign up for PharmaFind, you can ignore this email.")
    threading.Thread(target=_send_email_safely, args=(to_email, subject, body), daemon=True).start()
    return True


def mask_email(address):
    local, _, domain = (address or "").partition("@")
    return (local[:2] + "***@" + domain) if domain else address


def get_pending_email(kind, user_id):
    """The new address still waiting to be confirmed, or None."""
    if kind not in VERIFY_ACCOUNTS:
        return None
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """SELECT new_email FROM email_verifications
        WHERE account_type = %s AND account_id = %s AND purpose = 'email_change'
            AND used_at IS NULL AND expires_at > NOW()
        ORDER BY created_at DESC LIMIT 1""",
        (kind, user_id)
    )
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row[0] if row else None

@app.template_filter("ago")
def ago(minutes):
    """Turns a number of minutes into '5 min ago', '3 hr ago', '2 days ago'."""
    if minutes is None:
        return "unknown"
    minutes = max(int(minutes), 0)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} hr ago"
    days = hours // 24
    if days < 30:
        return f"{days} day{'s' if days != 1 else ''} ago"
    return "over a month ago"

@app.context_processor
def inject_config():
    # is_guest is True only for a visitor who is not logged in as anything. Staff and admins
    # are logged in too, so they shouldn't be shown "log in to answer" / "notify me" prompts
    # that are meant for customers.
    is_guest = not (session.get("customer_id") or session.get("staff_id") or session.get("admin_id"))
    return {"carto_api_key": os.environ.get("CARTO_API_KEY", ""), "is_guest": is_guest,
            "customer_email_verified": customer_email_verified}


@app.after_request
def set_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


@app.errorhandler(413)
def file_too_large(error):
    flash("That upload is too large. Please use smaller photos.")
    return redirect_back()


@app.errorhandler(429)
def too_many_requests(error):
    flash("Too many attempts. Please wait a little while and try again.")
    return redirect_back()


@app.errorhandler(CSRFError)
def csrf_failed(error):
    flash("Your form expired or could not be verified. Please try again.")
    return redirect_back()


# sessions

def clear_customer_session():
    for key in ("customer_id", "customer_name", "customer_sv"):
        session.pop(key, None)


def clear_staff_session():
    for key in ("staff_id", "staff_username", "staff_pharmacy_id", "staff_role", "staff_sv", "staff_confirm_id"):
        session.pop(key, None)


def clear_admin_session():
    for key in ("admin_id", "admin_username", "admin_sv"):
        session.pop(key, None)


# (id key in session, version key in session, table, id column, function that logs that kind out)
SESSION_CHECKS = [
    ("customer_id", "customer_sv", "customers", "customer_id", clear_customer_session),
    ("staff_id", "staff_sv", "pharmacy_users", "user_id", clear_staff_session),
    ("admin_id", "admin_sv", "admins", "admin_id", clear_admin_session),
]


@app.before_request
def drop_stale_sessions():
    """Logs a browser out if its account was deleted or its password was changed elsewhere.
    A session from before this feature has no saved version, so it counts as version 0
    and stays valid until the next password change."""
    if request.endpoint == "static":
        return
    active = [check for check in SESSION_CHECKS if check[0] in session]
    if not active:
        return

    conn = get_connection()
    cur = conn.cursor()
    signed_out = False
    for id_key, version_key, table, id_col, clear in active:
        cur.execute(f"SELECT session_version FROM {table} WHERE {id_col} = %s", (session[id_key],))
        row = cur.fetchone()
        if not row or row[0] != session.get(version_key, 0):
            clear()
            signed_out = signed_out or bool(row)
    cur.close()
    conn.close()

    if signed_out:
        flash("You were logged out because the password for this account was changed.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "customer_id" not in session:
            flash("Please log in to do that.")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

def customer_email_verified():
    """True if the logged-in customer has confirmed their email address.
    Checked against the database every time, so confirming the email takes effect
    straight away without logging in again."""
    customer_id = session.get("customer_id")
    if not customer_id:
        return False
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT email_verified_at FROM customers WHERE customer_id = %s", (customer_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return bool(row and row[0])


def verified_required(view):
    """Like login_required, but the customer must also have confirmed their email.
    Used for reviewing, favoriting, reporting and confirming stock."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "customer_id" not in session:
            flash("Please log in to do that.")
            return redirect(url_for("login", next=request.path))
        if not customer_email_verified():
            flash("Please confirm your email first to do that. "
                  "Open Account to resend the confirmation link.")
            return redirect_back()
        return view(*args, **kwargs)
    return wrapped

def owner_awaiting_verification(pharmacy_id):
    """True when this pharmacy is registered but an administrator has not verified it yet.
    Rejected pharmacies are not 'awaiting': their owner may log in to resubmit."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT is_verified, is_deleted FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return bool(row) and not row["is_deleted"] and not row["is_verified"]


def staff_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "staff_id" not in session:
            flash("Please log in as pharmacy staff to do that.")
            return redirect(url_for("staff_login", next=request.path))

        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """SELECT u.status, u.role, u.pharmacy_id, u.prc_verified_at, u.email_verified_at,
                      p.is_verified, p.is_deleted
               FROM pharmacy_users u LEFT JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
               WHERE u.user_id = %s""",
            (session["staff_id"],)
        )
        row = cur.fetchone()
        cur.close()
        conn.close()

        if not row or row["status"] != "approved":
            clear_staff_session()
            flash("Your staff access is no longer active.")
            return redirect(url_for("staff_login"))

        # Owners can only be in while an administrator has verified their pharmacy.
        # (A rejected pharmacy is soft-deleted, so its owner still gets in to resubmit.)
        if row["role"] == "owner" and row["is_verified"] is not None \
                and not row["is_deleted"] and not row["is_verified"]:
            clear_staff_session()
            flash(OWNER_NOT_VERIFIED_MESSAGE)
            return redirect(url_for("staff_login"))

        # Staff (not owners) must confirm their email with the emailed code first.
        if row["role"] == "staff" and row["email_verified_at"] is None:
            staff_id_now = session["staff_id"]
            clear_staff_session()
            session["staff_confirm_id"] = staff_id_now
            flash("Please confirm your email to continue.")
            return redirect(url_for("staff_confirm_email"))

        # Staff (not owners) also need an administrator to have verified their PRC license.
        if row["role"] == "staff" and row["prc_verified_at"] is None:
            clear_staff_session()
            flash(PRC_NOT_VERIFIED_MESSAGE)
            return redirect(url_for("staff_login"))

        session["staff_role"] = row["role"]
        session["staff_pharmacy_id"] = row["pharmacy_id"]
        return view(*args, **kwargs)
    return wrapped


def owner_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("staff_role") != "owner":
            flash("Only the pharmacy owner can do that.")
            return redirect(url_for("staff_dashboard"))
        return view(*args, **kwargs)
    return staff_login_required(wrapped)


def get_favorite_ids(customer_id):
    """Returns the set of pharmacy_ids the given customer has favorited (empty set for guests)."""
    if not customer_id:
        return set()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT pharmacy_id FROM favorites WHERE customer_id = %s", (customer_id,))
    ids = {row[0] for row in cur.fetchall()}
    cur.close()
    conn.close()
    return ids


def get_ratings_for_pharmacies(pharmacy_ids):
    """Returns {pharmacy_id: (avg_rating, review_count)} for the given ids."""
    if not pharmacy_ids:
        return {}
    conn = get_connection()
    cur = conn.cursor()
    placeholders = ",".join(["%s"] * len(pharmacy_ids))
    cur.execute(f"""
        SELECT pharmacy_id, AVG(rating), COUNT(*)
        FROM reviews
        WHERE pharmacy_id IN ({placeholders}) AND is_deleted = FALSE
        GROUP BY pharmacy_id
    """, tuple(pharmacy_ids))
    ratings = {row[0]: (float(row[1]), row[2]) for row in cur.fetchall()}
    cur.close()
    conn.close()
    return ratings



@app.route("/join")
def join():
    return render_template("join.html")


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")

@app.route("/help")
def help_page():
    return render_template("help.html")

HOME_FOLLOW_LIMIT = 10
HOME_OPEN_LIMIT = 30


def get_following_for_home(customer_id):
    """Medicines this customer follows, for the 'Good news' carousel. In-stock items come first."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT s.pharmacy_id, m.name AS medicine_name, p.name AS pharmacy_name,
               p.is_verified, p.opening_time, p.closing_time, pm.stock_qty,
               TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago
        FROM notification_subscriptions s
        JOIN pharmacies p ON p.pharmacy_id = s.pharmacy_id
        JOIN medicines m ON m.medicine_id = s.medicine_id
        LEFT JOIN pharmacy_medicines pm
               ON pm.pharmacy_id = s.pharmacy_id AND pm.medicine_id = s.medicine_id
        WHERE s.customer_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE
        ORDER BY (pm.stock_qty > 0) DESC, pm.last_updated DESC
        LIMIT %s
    """, (customer_id, HOME_FOLLOW_LIMIT))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    for r in rows:
        in_stock = r["stock_qty"] is not None and r["stock_qty"] > 0
        r["status_key"] = "in" if in_stock else "out"
        r["status_label"] = ("In stock" if in_stock
                             else "Out of stock" if r["stock_qty"] is not None
                             else "No longer listed")
    return rows


def get_open_pharmacies():
    """Verified pharmacies open right now (Philippine time). Needs coordinates for the map."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT pharmacy_id, name, address, latitude, longitude, contact_number,
               opening_time, closing_time, days_open
        FROM pharmacies
        WHERE is_deleted = FALSE AND is_verified = TRUE
          AND opening_time IS NOT NULL AND closing_time IS NOT NULL
          AND latitude IS NOT NULL AND longitude IS NOT NULL
        ORDER BY name
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()
    open_now = [r for r in rows
                if is_open_now(r["opening_time"], r["closing_time"], r["days_open"])]
    return open_now[:HOME_OPEN_LIMIT]


@app.route("/")
def index():
    customer_id = session.get("customer_id")
    is_guest = not (customer_id or session.get("staff_id") or session.get("admin_id"))

    first_name, following, open_pharmacies, pins = "", [], [], []
    if not is_guest:
        open_pharmacies = get_open_pharmacies()
        # the home map reads its markers from `pins`, so without this it stays blank
        pins = [{"id": p["pharmacy_id"], "name": p["name"], "address": p["address"],
                 "lat": float(p["latitude"]), "lng": float(p["longitude"])}
                for p in open_pharmacies]
    if customer_id:
        following = get_following_for_home(customer_id)
        name = (session.get("customer_name") or "").strip()
        first_name = "" if "@" in name else name.split(" ")[0]   # name falls back to email
        first_name = first_name or "there"

    return render_template(
        "index.html",
        results=None, groups=[], multi=False, terms=[], alternatives=[],
        pins=pins, total=0, page=1, pages=1, prev_url=None, next_url=None,
        query="", area="", in_stock_only=False, open_now=False,
        lat="", lng="", sort_by="relevance",
        first_name=first_name, following=following, open_pharmacies=open_pharmacies,
        favorite_ids=get_favorite_ids(customer_id),
        subscribed=get_subscription_keys(customer_id),
    )

# report an issue (public form -> emailed to the PharmaFind inbox)

LIMIT_ISSUE = "5 per hour"
ISSUE_CATEGORIES = [
    "Wrong pharmacy information",
    "Medicine not found, or wrong stock status",
    "Website problem or error",
    "Account or login problem",
    "Suggestion",
    "Other",
]
ISSUE_MAX_MESSAGE = 3000
ISSUE_MAX_SCREENSHOT = 4 * 1024 * 1024   # the whole request is capped at 5 MB
ISSUE_IMAGE_TYPES = {"JPEG": ("jpg", "image/jpeg"), "PNG": ("png", "image/png"),
                     "WEBP": ("webp", "image/webp")}


def issue_signed_in_user():
    """(label, name, email) for whoever is logged in, so the form can be pre-filled.
    Returns (None, "", "") for a visitor."""
    queries = (
        ("customer_id", "customer", "SELECT full_name, email FROM customers WHERE customer_id = %s"),
        ("staff_id", "staff", "SELECT username, email FROM pharmacy_users WHERE user_id = %s"),
        ("admin_id", "admin", "SELECT username, email FROM admins WHERE admin_id = %s"),
    )
    for key, kind, sql in queries:
        if session.get(key):
            conn = get_connection()
            cur = conn.cursor()
            try:
                cur.execute(sql, (session[key],))
                row = cur.fetchone()
            except mysql.connector.Error:
                row = None
            finally:
                cur.close()
                conn.close()
            name, email = (row or ("", ""))
            return f"{kind} #{session[key]}", name or "", email or ""
    return None, "", ""


def read_issue_screenshot(file):
    """Checks the optional screenshot is a real JPG/PNG/WEBP image under the size limit.
    Returns (filename, mimetype, bytes) or None when nothing was uploaded. Raises ValueError."""
    if not file or not file.filename:
        return None
    data = file.read(ISSUE_MAX_SCREENSHOT + 1)
    if len(data) > ISSUE_MAX_SCREENSHOT:
        raise ValueError("The screenshot is too large. Please use one under 4 MB.")
    try:
        img = Image.open(io.BytesIO(data))
        detected = img.format
        img.verify()
    except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError):
        raise ValueError("That screenshot isn't a valid image.")
    if detected not in ISSUE_IMAGE_TYPES:
        raise ValueError("The screenshot must be a JPG, PNG, or WEBP image.")
    ext, mimetype = ISSUE_IMAGE_TYPES[detected]
    return f"screenshot.{ext}", mimetype, data


@app.route("/report-issue", methods=["GET", "POST"])
@limiter.limit(LIMIT_ISSUE, methods=["POST"])
def report_issue():
    label, known_name, known_email = issue_signed_in_user()

    if request.method == "GET":
        page = request.args.get("page", "").strip()
        if not page.startswith("/") or page.startswith("//"):
            page = ""
        form = {"name": known_name, "email": known_email, "category": "",
                "page": page[:200], "message": ""}
        return render_template("report_issue.html", form=form, categories=ISSUE_CATEGORIES,
                               max_message=ISSUE_MAX_MESSAGE)

    form = {
        "name": clean_name(request.form.get("name"))[:100],
        "email": request.form.get("email", "").strip()[:150],
        "category": request.form.get("category", "").strip(),
        "page": clean_name(request.form.get("page"))[:200],
        "message": request.form.get("message", "").strip(),
    }

    # hidden "website" box: people never see it, bots fill it in. Pretend it worked.
    if request.form.get("website"):
        flash("Thanks! Your report was sent to our team.")
        return redirect(url_for("report_issue"))

    error = None
    if not form["name"]:
        error = "Please enter your name."
    elif not valid_email(form["email"]):
        error = "Please enter a valid email address so we can reply to you."
    elif form["category"] not in ISSUE_CATEGORIES:
        error = "Please choose what your report is about."
    elif len(form["message"]) < 10:
        error = "Please describe the issue in a little more detail."
    elif len(form["message"]) > ISSUE_MAX_MESSAGE:
        error = f"Please keep your message under {ISSUE_MAX_MESSAGE} characters."

    screenshot = None
    if not error:
        try:
            screenshot = read_issue_screenshot(request.files.get("screenshot"))
        except ValueError as exc:
            error = str(exc)

    if not error:
        reference = f"PF-ISS-{datetime.now(PH_TZ):%Y%m%d}-{secrets.token_hex(2).upper()}"
        try:
            sent = send_issue_report(reference, form["name"], form["email"], form["category"],
                                     form["page"], form["message"],
                                     account_label=label, screenshot=screenshot)
        except Exception as exc:
            app.logger.warning("Issue report email failed: %s", exc)
            sent = False
        if sent:
            flash(f"Thanks! Your report was sent to our team. Reference number: {reference}. "
                  "We'll reply to the email address you gave us.")
            return redirect(url_for("report_issue"))
        error = ("Sorry, we couldn't send your report right now. Please try again in a few "
                 "minutes, or email us directly at pharmafind.ph@gmail.com.")
    flash(error)
    return render_template("report_issue.html", form=form, categories=ISSUE_CATEGORIES,
                           max_message=ISSUE_MAX_MESSAGE)
# search helpers

MAX_TERMS = 5
RESULTS_PER_PAGE = 10


def parse_terms(query):
    """'paracetamol, cetirizine' -> ['paracetamol', 'cetirizine'].
    Commas separate medicines. Duplicates and one-letter junk are dropped."""
    terms, seen = [], set()
    for part in query.split(","):
        part = clean_name(part)[:60]
        if part.casefold() in seen or not any(len(w) > 1 for w in part.split()):
            continue
        seen.add(part.casefold())
        terms.append(part)
    return terms[:MAX_TERMS]


def term_words(term):
    return [w for w in term.split() if len(w) > 1]


def like_pattern(word):
    """Escapes % and _ so they match literally, then wraps for LIKE."""
    safe = word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{safe}%"


def term_matches(term, medicine_name, generic_name):
    text = f"{medicine_name or ''} {generic_name or ''}".casefold()
    return all(w.casefold() in text for w in term_words(term))


# generic alternative helpers 

def medicines_for_term(cur, term):
    words = term_words(term)
    if not words:
        return []
    sql = ("SELECT medicine_id, name, generic_name FROM medicines WHERE "
           + " AND ".join(["(name LIKE %s OR generic_name LIKE %s)"] * len(words))
        + " LIMIT 50")
    params = []
    for w in words:
        params += [like_pattern(w)] * 2
    cur.execute(sql, params)
    return cur.fetchall()


def find_alternatives(cur, matched):
    """In-stock medicines that share a generic name with the ones searched for."""
    generics = sorted({m["generic_name"].strip().lower() for m in matched
                    if m["generic_name"] and m["generic_name"].strip()})
    if not generics:
        return []
    exclude = [m["medicine_id"] for m in matched]
    g_ph = ",".join(["%s"] * len(generics))
    e_ph = ",".join(["%s"] * len(exclude))
    cur.execute(f"""
        SELECT m.medicine_id, m.name, m.generic_name, m.is_prescription,
            COUNT(DISTINCT p.pharmacy_id) AS pharmacy_count
        FROM medicines m
        JOIN pharmacy_medicines pm ON pm.medicine_id = m.medicine_id AND pm.stock_qty > 0
        JOIN pharmacies p ON p.pharmacy_id = pm.pharmacy_id AND p.is_deleted = FALSE AND p.is_verified = TRUE
        WHERE LOWER(TRIM(m.generic_name)) IN ({g_ph})
        AND m.medicine_id NOT IN ({e_ph})
        GROUP BY m.medicine_id, m.name, m.generic_name, m.is_prescription
        ORDER BY pharmacy_count DESC, m.name ASC
        LIMIT 6
    """, generics + exclude)
    return cur.fetchall()

@app.route("/search")
def search():
    query = request.args.get("q", "").strip()[:200]
    area = request.args.get("area", "").strip()[:100]  
    in_stock_only = request.args.get("in_stock_only") == "on"
    open_now = request.args.get("open_now") == "on"
    sort_by = request.args.get("sort_by", "relevance")
    page = max(request.args.get("page", 1, type=int), 1)

    lat_val = to_float(request.args.get("lat", "").strip())
    lng_val = to_float(request.args.get("lng", "").strip())
    has_location = (lat_val is not None and lng_val is not None
                    and -90 <= lat_val <= 90 and -180 <= lng_val <= 180)
    lat = str(lat_val) if has_location else ""
    lng = str(lng_val) if has_location else ""

    terms = parse_terms(query)
    multi = len(terms) > 1
    results, groups, alternatives, pins = [], [], [], []
    total, pages = 0, 1

    if terms:
        conn = get_connection()
        cur = conn.cursor(dictionary=True)

        distance_select = ""
        params = []
        if has_location:
            distance_select = """,
                (6371 * ACOS(LEAST(1, GREATEST(-1,
                    COS(RADIANS(%s)) * COS(RADIANS(p.latitude)) *
                    COS(RADIANS(p.longitude) - RADIANS(%s)) +
                    SIN(RADIANS(%s)) * SIN(RADIANS(p.latitude))
                )))) AS distance_km
            """
            params += [lat_val, lng_val, lat_val]

        sql = f"""
            SELECT p.pharmacy_id AS pharmacy_id,
                    m.medicine_id AS medicine_id,
                    m.name AS medicine_name,
                    m.generic_name AS generic_name,
                    m.is_prescription,
                    p.name AS pharmacy_name,
                    p.address,
                    p.latitude AS pharmacy_lat,
                    p.longitude AS pharmacy_lng,
                    p.opening_time,
                    p.closing_time,
                    p.days_open,
                    pm.stock_qty,
                    p.is_verified,
                    TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago
                    {distance_select}
            FROM pharmacy_medicines pm
            JOIN medicines m ON pm.medicine_id = m.medicine_id
            JOIN pharmacies p ON pm.pharmacy_id = p.pharmacy_id
            WHERE p.is_deleted = FALSE AND p.is_verified = TRUE
        """

        if multi:
            clauses = []
            for term in terms:
                words = term_words(term)
                clauses.append("(" + " AND ".join(
                    ["(m.name LIKE %s OR m.generic_name LIKE %s)"] * len(words)) + ")")
                for w in words:
                    params += [like_pattern(w)] * 2
            sql += " AND (" + " OR ".join(clauses) + ")"
        else:
            for w in term_words(terms[0]):
                sql += " AND (m.name LIKE %s OR m.generic_name LIKE %s OR p.name LIKE %s OR p.address LIKE %s)"
                params += [like_pattern(w)] * 4
        if area:
            for w in term_words(area):
                sql += " AND (p.address LIKE %s OR p.name LIKE %s)"
                params += [like_pattern(w)] * 2
        if in_stock_only:
            sql += " AND pm.stock_qty > 0"
        if open_now:
            now_dt = datetime.now(PH_TZ)
            now_time = now_dt.strftime("%H:%M:%S")
            today = DAY_CODES[now_dt.weekday()]
            yesterday = DAY_CODES[(now_dt.weekday() - 1) % 7]
            sql += """ AND p.opening_time IS NOT NULL AND p.closing_time IS NOT NULL AND (
                (p.opening_time = p.closing_time AND FIND_IN_SET(%s, p.days_open))
                OR (p.opening_time < p.closing_time AND %s BETWEEN p.opening_time AND p.closing_time
                    AND FIND_IN_SET(%s, p.days_open))
                OR (p.opening_time > p.closing_time AND (
                    (%s >= p.opening_time AND FIND_IN_SET(%s, p.days_open))
                    OR (%s <= p.closing_time AND FIND_IN_SET(%s, p.days_open))))
            )"""
            params += [today, now_time, today, now_time, today, now_time, yesterday]

        if not multi:  
            if sort_by == "stock":
                sql += " ORDER BY pm.stock_qty DESC"
            elif sort_by == "distance" and has_location:
                sql += " ORDER BY distance_km ASC"
            else:
                tiebreak = "distance_km ASC" if has_location else "p.name ASC"
                sql += f" ORDER BY (pm.stock_qty > 0) DESC, p.is_verified DESC, {tiebreak}"

        cur.execute(sql, params)
        rows = cur.fetchall()
        for row in rows:
            row["status"] = "In Stock" if row["stock_qty"] > 0 else "Out of Stock"

        for term in terms:
            matched = medicines_for_term(cur, term)
            if not matched:
                continue
            ids = {m["medicine_id"] for m in matched}
            if any(r["stock_qty"] > 0 and r["medicine_id"] in ids for r in rows):
                continue
            options = find_alternatives(cur, matched)
            if options:
                alternatives.append({"term": term, "options": options})

        cur.close()
        conn.close()

        if multi:
            by_pharmacy = {}
            for row in rows:
                for term in terms:
                    if not term_matches(term, row["medicine_name"], row["generic_name"]):
                        continue
                    g = by_pharmacy.setdefault(row["pharmacy_id"], {
                        "pharmacy_id": row["pharmacy_id"],
                        "pharmacy_name": row["pharmacy_name"],
                        "address": row["address"],
                        "pharmacy_lat": row["pharmacy_lat"],
                        "pharmacy_lng": row["pharmacy_lng"],
                        "opening_time": row["opening_time"],
                        "closing_time": row["closing_time"],
                        "days_open": row["days_open"],
                        "is_verified": row["is_verified"],
                        "distance_km": row.get("distance_km"),
                        "best": {},
                    })
                    best = g["best"].get(term)
                    if best is None or (row["stock_qty"] > 0 and best["stock_qty"] <= 0):
                        g["best"][term] = row

            for g in by_pharmacy.values():
                listings, missing = [], []
                for term in terms:
                    row = g["best"].get(term)
                    if row is not None:
                        listings.append(row)
                    if row is None or row["stock_qty"] <= 0:
                        missing.append(term)
                g["listings"] = listings
                g["missing"] = missing
                g["available"] = len(terms) - len(missing)
                groups.append(g)

            def sort_key(g):
                dist = g["distance_km"] if g["distance_km"] is not None else float("inf")
                if sort_by == "distance" and has_location:
                    return (-g["available"], dist)
                return (-g["available"], -int(bool(g["is_verified"])), dist, g["pharmacy_name"])
            groups.sort(key=sort_key)
            total = len(groups)
        else:
            total = len(rows)

        pages = max(1, math.ceil(total / RESULTS_PER_PAGE))
        page = min(page, pages)
        start = (page - 1) * RESULTS_PER_PAGE
        if multi:
            groups = groups[start:start + RESULTS_PER_PAGE]
        else:
            results = rows[start:start + RESULTS_PER_PAGE]

        shown = groups if multi else results
        ratings = get_ratings_for_pharmacies({r["pharmacy_id"] for r in shown})
        for r in shown:
            avg, count = ratings.get(r["pharmacy_id"], (None, 0))
            r["avg_rating"] = round(avg, 1) if avg is not None else None
            r["review_count"] = count

        # map pins for the current page
        for r in shown:
                if r["pharmacy_lat"] is None or r["pharmacy_lng"] is None:
                    continue
                if multi:
                    in_stock_names = [l["medicine_name"] for l in r["listings"] if l["stock_qty"] > 0]
                    pins.append({"id": r["pharmacy_id"],
                                "name": r["pharmacy_name"],
                                "medicine": ", ".join(in_stock_names) or "Nothing in stock",
                                "address": r["address"],
                                "status": f"{r['available']} of {len(terms)} in stock",
                                "lat": float(r["pharmacy_lat"]), "lng": float(r["pharmacy_lng"])})
                else:
                    pins.append({"id": r["pharmacy_id"],
                                "name": r["pharmacy_name"], "medicine": r["medicine_name"],
                                "address": r["address"], "status": r["status"],
                                "lat": float(r["pharmacy_lat"]), "lng": float(r["pharmacy_lng"])})
    return render_template(
        "index.html",
        results=results,
        groups=groups,
        multi=multi,
        terms=terms,
        alternatives=alternatives,
        pins=pins,
        total=total,
        page=page,
        pages=pages,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page < pages else None,
        query=query,
        area=area,
        in_stock_only=in_stock_only,
        open_now=open_now,
        lat=lat,
        lng=lng,
        sort_by=sort_by,
        favorite_ids=get_favorite_ids(session.get("customer_id")),
        subscribed=get_subscription_keys(session.get("customer_id"))
    )

@app.route("/api/suggest")
@limiter.limit(LIMIT_SUGGEST)
def api_suggest():
    q = request.args.get("q", "").strip()[:50]
    if len(q) < 2:
        return jsonify([])

    safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT m.name, m.generic_name
        FROM medicines m
        JOIN pharmacy_medicines pm ON pm.medicine_id = m.medicine_id
        JOIN pharmacies p ON p.pharmacy_id = pm.pharmacy_id
        WHERE p.is_deleted = FALSE AND p.is_verified = TRUE
        AND (m.name LIKE %s OR m.generic_name LIKE %s)
        GROUP BY m.medicine_id, m.name, m.generic_name
        ORDER BY (m.name LIKE %s) DESC, m.name
        LIMIT 8
    """, (f"%{safe}%", f"%{safe}%", f"{safe}%"))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return jsonify(rows)

@app.route("/register", methods=["GET", "POST"])
@limiter.limit(LIMIT_SIGNUP, methods=["POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        full_name = request.form.get("full_name", "").strip()
        phone_number = request.form.get("phone_number", "").strip()[:30]
        email_opt_in = request.form.get("email_opt_in") == "on"
        # sms for future addition
        sms_opt_in = False

        if not email or not password:
            flash("Email and password are required.")
            return render_template("register.html")

        if not valid_email(email):
            flash("Please enter a valid email address.")
            return render_template("register.html")

        error = password_error(password)
        if error:
            flash(error)
            return render_template("register.html")

        if not request.form.get("privacy_consent"):
            flash(PRIVACY_CONSENT_MESSAGE)
            return render_template("register.html")

        conn = get_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """INSERT INTO customers
                   (email, password_hash, full_name, phone_number, email_opt_in, sms_opt_in,
                    privacy_consent_at)
                   VALUES (%s, %s, %s, %s, %s, %s, NOW())""",
                (email, generate_password_hash(password), full_name, phone_number,
                 email_opt_in, sms_opt_in)
            )
            customer_id = cur.lastrowid
            log_event(cur, "account", "customer_signup", ("customer", customer_id, full_name or email), detail=email)
            conn.commit()
        except mysql.connector.IntegrityError:
            flash("An account with that email already exists.")
            cur.close()
            conn.close()
            return render_template("register.html")

        cur.close()
        conn.close()

        send_verification_email("customer", customer_id, email, "signup", new_email=email)

        session["customer_id"] = customer_id
        session["customer_name"] = full_name or email
        session["customer_sv"] = 0
        flash("Welcome to PharmaFind! We sent a confirmation link to your email. "
              "Confirm it to start getting stock alerts.")
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit(LIMIT_LOGIN, methods=["POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM customers WHERE email = %s", (email,))
        customer = cur.fetchone()
        cur.close()
        conn.close()

        if customer and check_password_hash(customer["password_hash"], password):
            session["customer_id"] = customer["customer_id"]
            session["customer_name"] = customer["full_name"] or customer["email"]
            session["customer_sv"] = customer["session_version"]
            return redirect(safe_next(request.args.get("next"), url_for("index")))

        flash("Incorrect email or password.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/pharmacy/<int:pharmacy_id>")
def pharmacy_detail(pharmacy_id):
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    # An unverified pharmacy is not public yet. Admins and that pharmacy's own team can still preview it.
    can_preview = bool(session.get("admin_id")) or (
        "staff_id" in session and session.get("staff_pharmacy_id") == pharmacy_id)
    if not pharmacy or (not pharmacy["is_verified"] and not can_preview):
        cur.close()
        conn.close()
        return "Pharmacy not found", 404


    cur.execute("""
        SELECT r.review_id, r.customer_id, r.rating, r.comment, r.created_at, r.reply_text, r.replied_at,
            c.full_name
        FROM reviews r
        JOIN customers c ON r.customer_id = c.customer_id
        WHERE r.pharmacy_id = %s AND r.is_deleted = FALSE
        ORDER BY r.created_at DESC
    """, (pharmacy_id,))
    reviews = cur.fetchall()

    my_review = None
    if session.get("customer_id"):
        cur.execute(
            "SELECT rating, comment FROM reviews WHERE pharmacy_id = %s AND customer_id = %s AND is_deleted = FALSE",
            (pharmacy_id, session["customer_id"])
        )
        my_review = cur.fetchone()

    cur.execute("""
            SELECT m.medicine_id, m.name, m.generic_name, m.is_prescription, pm.stock_qty,
            TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago
        FROM pharmacy_medicines pm
        JOIN medicines m ON pm.medicine_id = m.medicine_id
        WHERE pm.pharmacy_id = %s
        ORDER BY m.name
    """, (pharmacy_id,))
    listings = cur.fetchall()

    cur.execute("SELECT photo_id, filename FROM pharmacy_photos WHERE pharmacy_id = %s ORDER BY photo_id",
                (pharmacy_id,))
    photos = cur.fetchall()

    cur.execute("""
        SELECT medicine_id, COUNT(*) AS n
        FROM stock_confirmations
        WHERE pharmacy_id = %s AND was_in_stock = listed_in_stock
        AND created_at >= NOW() - INTERVAL %s DAY
        GROUP BY medicine_id
    """, (pharmacy_id, CONFIRM_WINDOW_DAYS))
    confirmed_counts = {r["medicine_id"]: r["n"] for r in cur.fetchall()}

    cur.execute("""
        SELECT COUNT(*) AS total, COALESCE(SUM(was_in_stock <> listed_in_stock), 0) AS wrong
        FROM stock_confirmations
        WHERE pharmacy_id = %s AND created_at >= NOW() - INTERVAL %s DAY
    """, (pharmacy_id, FLAG_WINDOW_DAYS))
    acc = cur.fetchone()
    often_wrong = (acc["total"] >= FLAG_MIN_ANSWERS
            and int(acc["wrong"]) / acc["total"] >= FLAG_MISMATCH_RATE)

    answered_today = set()
    if session.get("customer_id"):
        cur.execute(
            """SELECT medicine_id FROM stock_confirmations
            WHERE customer_id = %s AND pharmacy_id = %s AND confirmed_on = %s""",
            (session["customer_id"], pharmacy_id, datetime.now(PH_TZ).date())
        )
        answered_today = {r["medicine_id"] for r in cur.fetchall()}

    cur.close()
    conn.close()

    avg_rating = round(sum(r["rating"] for r in reviews) / len(reviews), 1) if reviews else None
    is_favorited = pharmacy_id in get_favorite_ids(session.get("customer_id"))
    inventory_minutes = min((l["minutes_ago"] for l in listings if l["minutes_ago"] is not None), default=None)
    can_reply = "staff_id" in session and session.get("staff_pharmacy_id") == pharmacy_id

    return render_template(
        "pharmacy.html",
        pharmacy=pharmacy,
        reviews=reviews,
        my_review=my_review,
        avg_rating=avg_rating,
        is_favorited=is_favorited,
        listings=listings,
        photos=photos,
        subscribed=get_subscription_keys(session.get("customer_id")),
        inventory_minutes=inventory_minutes,
        payment_labels=PAYMENT_LABELS,
        can_reply=can_reply,
        confirmed_counts=confirmed_counts,
        answered_today=answered_today,
        often_wrong=often_wrong
    )


@app.route("/favorite/<int:pharmacy_id>", methods=["POST"])
@limiter.limit(LIMIT_FAVORITE)
@verified_required
def toggle_favorite(pharmacy_id):
    customer_id = session["customer_id"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT 1 FROM favorites WHERE customer_id = %s AND pharmacy_id = %s",
        (customer_id, pharmacy_id)
    )
    if cur.fetchone():
        cur.execute(
            "DELETE FROM favorites WHERE customer_id = %s AND pharmacy_id = %s",
            (customer_id, pharmacy_id)
        )
    elif not pharmacy_exists(cur, pharmacy_id):
        cur.close()
        conn.close()
        abort(404)
    else:
        cur.execute(
            "INSERT INTO favorites (customer_id, pharmacy_id) VALUES (%s, %s)",
            (customer_id, pharmacy_id)
        )
    conn.commit()
    cur.close()
    conn.close()

    return redirect_back()


@app.route("/favorites")
@login_required
def favorites():
    tab = "pharmacies" if request.args.get("tab") == "pharmacies" else "medicines"
    customer_id = session["customer_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT p.*
        FROM favorites f
        JOIN pharmacies p ON f.pharmacy_id = p.pharmacy_id
        WHERE f.customer_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE
        ORDER BY f.created_at DESC
    """, (customer_id,))
    favorited = cur.fetchall()

    cur.execute("""
        SELECT s.pharmacy_id, s.medicine_id,
               m.name AS medicine_name, m.generic_name, m.is_prescription,
               p.name AS pharmacy_name, p.address, p.opening_time, p.closing_time, p.days_open, p.is_verified,
               pm.stock_qty,
               TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago
        FROM notification_subscriptions s
        JOIN pharmacies p ON p.pharmacy_id = s.pharmacy_id
        JOIN medicines m ON m.medicine_id = s.medicine_id
        LEFT JOIN pharmacy_medicines pm
               ON pm.pharmacy_id = s.pharmacy_id AND pm.medicine_id = s.medicine_id
        WHERE s.customer_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE
        ORDER BY m.name, p.name
    """, (customer_id,))
    followed = cur.fetchall()
    cur.close()
    conn.close()

    ratings = get_ratings_for_pharmacies({r["pharmacy_id"] for r in favorited + followed})
    for r in favorited + followed:
        avg, count = ratings.get(r["pharmacy_id"], (None, 0))
        r["avg_rating"] = round(avg, 1) if avg is not None else None
        r["review_count"] = count

    return render_template("favorites.html", pharmacies=favorited, medicines=followed, tab=tab)

@app.route("/follow/<int:pharmacy_id>/<int:medicine_id>", methods=["POST"])
@limiter.limit(LIMIT_FAVORITE)
@login_required
def toggle_follow(pharmacy_id, medicine_id):
    customer_id = session["customer_id"]
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """SELECT 1 FROM notification_subscriptions
           WHERE customer_id = %s AND pharmacy_id = %s AND medicine_id = %s""",
        (customer_id, pharmacy_id, medicine_id)
    )
    if cur.fetchone():
        cur.execute(
            """DELETE FROM notification_subscriptions
               WHERE customer_id = %s AND pharmacy_id = %s AND medicine_id = %s""",
            (customer_id, pharmacy_id, medicine_id)
        )
        conn.commit()
        flash("You'll no longer get alerts for that medicine at that pharmacy.")
    else:
        cur.execute(
            """SELECT 1 FROM pharmacy_medicines pm
               JOIN pharmacies p ON pm.pharmacy_id = p.pharmacy_id
               WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE""",
            (pharmacy_id, medicine_id)
        )
        listed = cur.fetchone()
        cur.execute(
            "SELECT COUNT(*) FROM notification_subscriptions WHERE customer_id = %s",
            (customer_id,)
        )
        count = cur.fetchone()[0]

        if not listed:
            flash("That medicine isn't listed at that pharmacy.")
        elif count >= MAX_FOLLOWS:
            flash(f"You can follow up to {MAX_FOLLOWS} medicines. Stop following one in Account first.")
        else:
            cur.execute(
                """INSERT INTO notification_subscriptions (customer_id, pharmacy_id, medicine_id)
                VALUES (%s, %s, %s)""",
                (customer_id, pharmacy_id, medicine_id)
            )
            cur.execute("UPDATE customers SET email_opt_in = 1 WHERE customer_id = %s", (customer_id,))
            conn.commit()
            cur.execute("SELECT email_verified_at FROM customers WHERE customer_id = %s", (customer_id,))
            verified_row = cur.fetchone()
            if verified_row and verified_row[0]:
                flash("Done! We'll email you when this changes at that pharmacy.")
            else:
                flash("Saved! Alerts only start once you confirm your email. "
                      "Open Account to resend the confirmation link.")

    cur.close()
    conn.close()
    return redirect_back()


@app.route("/unsubscribe/<token>")
def unsubscribe(token):
    """One-click link from alert emails. The token is signed, so it can't be guessed."""
    parsed = read_unsubscribe_token(token)
    if not parsed:
        flash("That unsubscribe link isn't valid.")
        return redirect(url_for("index"))

    customer_id, pharmacy_id, medicine_id = parsed
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """DELETE FROM notification_subscriptions
            WHERE customer_id = %s AND pharmacy_id = %s AND medicine_id = %s""",
        (customer_id, pharmacy_id, medicine_id)
    )
    conn.commit()
    cur.close()
    conn.close()

    flash("You've been unsubscribed from those alerts.")
    return redirect(url_for("index"))

@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM customers WHERE customer_id = %s", (session["customer_id"],))
    customer = cur.fetchone()

    if not customer:
        cur.close()
        conn.close()
        clear_customer_session()
        return redirect(url_for("login"))

    if request.method == "POST":
        full_name = clean_name(request.form.get("full_name", ""))[:150]
        phone_number = request.form.get("phone_number", "").strip()[:30]
        email_opt_in = request.form.get("email_opt_in") == "on"
        cur.execute(
            """UPDATE customers SET full_name = %s, phone_number = %s, email_opt_in = %s
                WHERE customer_id = %s""",
            (full_name, phone_number, email_opt_in, session["customer_id"])
        )
        conn.commit()
        session["customer_name"] = full_name or customer["email"]
        cur.close()
        conn.close()
        flash("Profile saved.")
        return redirect(url_for("account"))

    cur.execute("""
        SELECT s.pharmacy_id, s.medicine_id, p.name AS pharmacy_name, m.name AS medicine_name
        FROM notification_subscriptions s
        JOIN pharmacies p ON s.pharmacy_id = p.pharmacy_id
        JOIN medicines m ON s.medicine_id = m.medicine_id
        WHERE s.customer_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE
        ORDER BY m.name, p.name
    """, (session["customer_id"],))
    subscriptions = cur.fetchall()

    cur.close()
    conn.close()
    return render_template(
        "account.html",
        customer=customer,
        subscriptions=subscriptions,
        email_action=url_for("account_email"),
        password_action=url_for("account_password"),
        current_email=customer["email"],
        pending_email=get_pending_email("customer", session["customer_id"])   # <- added
    )


@app.route("/account/password", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@login_required
def account_password():
    error = change_password(
        "customer", session["customer_id"],
        request.form.get("current", ""), request.form.get("new", ""), request.form.get("confirm", "")
    )
    flash(error or PASSWORD_UPDATED_MESSAGE)
    return redirect(url_for("account"))


@app.route("/account/email", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@login_required
def account_email():
    error = change_email(
        "customer", session["customer_id"],
        request.form.get("email", ""), request.form.get("password", "")
    )
    flash(error or "Check your new inbox for a confirmation link. Your email won't change until you click it.")   # <- changed
    return redirect(url_for("account"))


@app.route("/account/resend-verification", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@login_required
def account_resend_verification():
    flash(resend_verification("customer", session["customer_id"]))
    return redirect(url_for("account"))


@app.route("/account/delete", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@login_required
def account_delete():
    """Permanently deletes the logged-in customer and everything tied to them."""
    customer_id = session["customer_id"]
    password = request.form.get("password", "")

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT password_hash FROM customers WHERE customer_id = %s", (customer_id,))
    row = cur.fetchone()

    if not row or not check_password_hash(row["password_hash"], password):
        cur.close()
        conn.close()
        flash("Your password is incorrect, so your account was not deleted.")
        return redirect(url_for("account"))

    try:
        cur.execute("DELETE FROM notification_log WHERE customer_id = %s", (customer_id,))
        cur.execute(
            "DELETE FROM password_resets WHERE account_type = 'customer' AND account_id = %s",
            (customer_id,)
        )

        cur.execute(
            "DELETE FROM email_verifications WHERE account_type = 'customer' AND account_id = %s",
            (customer_id,)
        )


        cur.execute(
            """UPDATE activity_log SET actor_id = NULL, actor_name = 'Deleted account', detail = NULL
                WHERE actor_type = 'customer' AND actor_id = %s""",
            (customer_id,)
        )
        
        cur.execute(
            """UPDATE reports SET status = 'resolved'
                WHERE target_type = 'review' AND status IN ('pending','in_review')
                AND target_id IN (SELECT review_id FROM reviews WHERE customer_id = %s)""",
            (customer_id,)
        )
        cur.execute("DELETE FROM customers WHERE customer_id = %s", (customer_id,))
        log_event(cur, "account", "customer_deleted", ("customer", None, "Deleted account"))
        conn.commit()
    except mysql.connector.Error as exc:
        conn.rollback()
        app.logger.warning("Account deletion failed: %s", exc)
        cur.close()
        conn.close()
        flash("Something went wrong and your account was not deleted. Please try again.")
        return redirect(url_for("account"))

    cur.close()
    conn.close()

    clear_customer_session()
    flash("Your account and personal data have been deleted.")
    return redirect(url_for("index"))

@app.route("/review/<int:pharmacy_id>", methods=["POST"])
@limiter.limit(LIMIT_REVIEW)
@verified_required
def submit_review(pharmacy_id):
    rating = request.form.get("rating", "")
    comment = request.form.get("comment", "").strip()[:1000]

    if rating not in ("1", "2", "3", "4", "5"):
        flash("Please choose a rating from 1 to 5.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT 1 AS ok FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE AND is_verified = TRUE", (pharmacy_id,))
    if not cur.fetchone():
        cur.close()
        conn.close()
        abort(404)

    cur.execute(
        "SELECT review_id, is_deleted FROM reviews WHERE customer_id = %s AND pharmacy_id = %s",
        (session["customer_id"], pharmacy_id)
    )
    existing = cur.fetchone()

    if existing and existing["is_deleted"]:
        flash("Your earlier review of this pharmacy was removed by a moderator, so it can't be reposted.")
    elif existing:
        cur.execute(
            "UPDATE reviews SET rating = %s, comment = %s WHERE review_id = %s",
                (int(rating), comment, existing["review_id"])
        )
        log_event(cur, "review", "review_updated", customer_actor(), pharmacy_id=pharmacy_id,
                target_type="review", target_id=existing["review_id"], detail=f"{rating} stars")
        conn.commit()
    else:
        cur.execute(
            "INSERT INTO reviews (customer_id, pharmacy_id, rating, comment) VALUES (%s, %s, %s, %s)",
            (session["customer_id"], pharmacy_id, int(rating), comment)
        )
        log_event(cur, "review", "review_posted", customer_actor(), pharmacy_id=pharmacy_id,
                target_type="review", target_id=cur.lastrowid, detail=f"{rating} stars")
        conn.commit()

    cur.close()
    conn.close()
    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))


@app.route("/review/<int:pharmacy_id>/delete", methods=["POST"])
@limiter.limit(LIMIT_REVIEW)
@login_required
def delete_my_review(pharmacy_id):
    """Lets a customer permanently delete their own review (and so post a new one later).
    Reviews a moderator removed are left alone, so deleting can't be used to undo that."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT review_id FROM reviews
           WHERE customer_id = %s AND pharmacy_id = %s AND is_deleted = FALSE""",
        (session["customer_id"], pharmacy_id)
    )
    row = cur.fetchone()

    if not row:
        flash("You don't have a review here to delete.")
    else:
        review_id = row["review_id"]
        cur.execute("DELETE FROM reviews WHERE review_id = %s", (review_id,))
        cur.execute(
            """UPDATE reports SET status = 'resolved'
               WHERE target_type = 'review' AND target_id = %s AND status IN ('pending','in_review')""",
            (review_id,)
        )
        log_event(cur, "review", "review_deleted", customer_actor(), pharmacy_id=pharmacy_id,
                target_type="review", target_id=review_id)
        conn.commit()
        flash("Your review was deleted.")

    cur.close()
    conn.close()
    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))


@app.route("/pharmacy/<int:pharmacy_id>/report", methods=["POST"])
@limiter.limit(LIMIT_REPORT)
@verified_required
def report_pharmacy(pharmacy_id):
    reason = request.form.get("reason", "").strip()
    comment = request.form.get("comment", "").strip()

    if not reason:
        flash("Please choose a reason for the report.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor()

    if not pharmacy_exists(cur, pharmacy_id):
        cur.close()
        conn.close()
        abort(404)

    try:
        cur.execute(
            """INSERT INTO reports (customer_id, target_type, target_id, reason, comment)
                VALUES (%s, 'pharmacy', %s, %s, %s)""",
            (session["customer_id"], pharmacy_id, reason, comment or None)
        )
        report_id = cur.lastrowid
        log_event(cur, "report", "pharmacy_reported", customer_actor(),
                target_type="pharmacy", target_id=pharmacy_id,
                detail=f"{report_reference(report_id)}: {reason}")
        conn.commit()
        threading.Thread(
            target=_notify_admins_safely,
            args=(report_id, "pharmacy", pharmacy_id, reason, comment or None),
            daemon=True
        ).start()
        threading.Thread(target=_notify_reporter_received_safely, args=(report_id,), daemon=True).start()
        flash("Thanks — this pharmacy has been reported to our team.")
    except mysql.connector.IntegrityError:
    
        conn.rollback()
        flash("You've already reported this pharmacy. Our team will review it.")
    cur.close()
    conn.close()

    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))


@app.route("/pharmacy/<int:pharmacy_id>/review/<int:review_id>/report", methods=["POST"])
@limiter.limit(LIMIT_REPORT)
@verified_required
def report_review(pharmacy_id, review_id):
    reason = request.form.get("reason", "").strip()
    comment = request.form.get("comment", "").strip()

    if not reason:
        flash("Please choose a reason for the report.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
            "SELECT customer_id FROM reviews WHERE review_id = %s AND pharmacy_id = %s AND is_deleted = FALSE",
        (review_id, pharmacy_id)
    )
    review_row = cur.fetchone()
    if not review_row:
        cur.close()
        conn.close()
        abort(404)
    if review_row[0] == session["customer_id"]:
        cur.close()
        conn.close()
        flash("You can't report your own review.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    try:
        cur.execute(
            """INSERT INTO reports (customer_id, target_type, target_id, reason, comment)
                VALUES (%s, 'review', %s, %s, %s)""",
                (session["customer_id"], review_id, reason, comment or None)
        )
        report_id = cur.lastrowid
        log_event(cur, "report", "review_reported", customer_actor(),
                target_type="review", target_id=review_id,
                detail=f"{report_reference(report_id)}: {reason}")
        conn.commit()
        threading.Thread(
            target=_notify_admins_safely,
            args=(report_id, "review", review_id, reason, comment or None),
            daemon=True
        ).start()
        threading.Thread(target=_notify_reporter_received_safely, args=(report_id,), daemon=True).start()
        flash("Thanks — this review has been reported to our team.")
    except mysql.connector.IntegrityError:
        conn.rollback()
        flash("You've already reported this review. Our team will review it.")
    cur.close()
    conn.close()

    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

@app.route("/pharmacy/<int:pharmacy_id>/medicine/<int:medicine_id>/confirm", methods=["POST"])
@limiter.limit(LIMIT_CONFIRM)
@verified_required
def confirm_stock(pharmacy_id, medicine_id):
    answer = request.form.get("answer")
    if answer not in ("yes", "no"):
        flash("Please answer yes or no.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT pm.stock_qty FROM pharmacy_medicines pm
            JOIN pharmacies p ON pm.pharmacy_id = p.pharmacy_id
            WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s AND p.is_deleted = FALSE AND p.is_verified = TRUE""",
        (pharmacy_id, medicine_id)
    )
    listing = cur.fetchone()

    if not listing:
        notify("error", "That medicine isn't listed at this pharmacy.")
    else:
        try:
            cur.execute(
                """INSERT INTO stock_confirmations
                    (customer_id, pharmacy_id, medicine_id, was_in_stock, listed_in_stock, confirmed_on)
                    VALUES (%s, %s, %s, %s, %s, %s)""",
                (session["customer_id"], pharmacy_id, medicine_id,
                    answer == "yes", listing["stock_qty"] > 0, datetime.now(PH_TZ).date())
            )
            conn.commit()
            flash("Thanks, that helps other customers.")
        except mysql.connector.IntegrityError:
            conn.rollback()
            flash("You've already answered for this medicine today.")

    cur.close()
    conn.close()
    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

# pharmacy staff

@app.route("/staff/register", methods=["GET", "POST"])
@limiter.limit(LIMIT_SIGNUP, methods=["POST"])
def staff_register():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT pharmacy_id, name FROM pharmacies WHERE is_deleted = FALSE AND is_verified = TRUE ORDER BY name")
    pharmacies = cur.fetchall()

    if request.method == "POST":
        pharmacy_id = request.form.get("pharmacy_id", "")
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        prc_number = re.sub(r"[\s-]", "", request.form.get("prc_license_number", ""))
        prc_full_name = " ".join(request.form.get("prc_full_name", "").split())
        prc_photo = request.files.get("prc_photo")

        try:
            pharmacy_id_int = int(pharmacy_id)
        except ValueError:
            pharmacy_id_int = None

        error = None
        if (not pharmacy_id or not username or not email or not password or not prc_full_name
                or not prc_number or not prc_photo or not prc_photo.filename):
            error = ("All fields are required, including your full name as shown on your PRC ID, "
                     "your PRC license number and a photo of it.")
        elif len(prc_full_name) < 2 or len(prc_full_name) > PRC_NAME_MAX or re.search(r"\d", prc_full_name):
            error = "Please enter your full name exactly as it appears on your PRC ID."
        elif not valid_email(email):
            error = "Please enter a valid email address."
        elif pharmacy_id_int not in {p["pharmacy_id"] for p in pharmacies}:
            error = "Please choose a valid pharmacy."
        elif not PRC_NUMBER_PATTERN.fullmatch(prc_number):
            error = "Please enter your PRC license number using digits only."
        elif password_error(password):
            error = password_error(password)
        elif not request.form.get("privacy_consent"):
            error = PRIVACY_CONSENT_MESSAGE

        if error:
            flash(error)
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)

        # An email that already has an account can only sign up again if the owner REJECTED that request,
        # and only by proving it is theirs with the existing password (we never overwrite someone's password).
        cur.execute("""SELECT user_id, password_hash, role, status, revoked_at, email_verified_at, prc_license_photo
                       FROM pharmacy_users WHERE email = %s""", (email,))
        existing = cur.fetchone()
        reapply = False
        if existing:
            if not (existing["role"] == "staff" and existing["status"] == "rejected" and not existing["revoked_at"]):
                flash("An account with that email already exists.")
            elif not check_password_hash(existing["password_hash"], password):
                flash("This email has a rejected request. To apply again, enter the same password you "
                      "used when you first signed up.")
            else:
                reapply = True
            if not reapply:
                cur.close()
                conn.close()
                return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)

        try:
            prc_photo_filename = save_permit_photo(prc_photo, "PRC license photo")
        except ValueError as exc:
            flash(str(exc))
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)
        except OSError:
            flash("Could not save the uploaded photo. Please try again.")
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)

        try:
            if reapply:
                cur.execute(
                    """UPDATE pharmacy_users
                       SET pharmacy_id = %s, username = %s, status = 'pending', privacy_consent_at = NOW(),
                           prc_full_name = %s, prc_license_number = %s, prc_license_photo = %s,
                           prc_verified_at = NULL, requested_at = NOW(), decided_at = NULL,
                           revoked_at = NULL, decision_reason = NULL
                       WHERE user_id = %s AND status = 'rejected'""",
                    (pharmacy_id_int, username, prc_full_name, prc_number, prc_photo_filename,
                     existing["user_id"])
                )
                new_staff_id = existing["user_id"]
            else:
                cur.execute(
                    """INSERT INTO pharmacy_users
                       (pharmacy_id, username, email, password_hash, role, status, privacy_consent_at,
                        prc_full_name, prc_license_number, prc_license_photo)
                       VALUES (%s, %s, %s, %s, 'staff', 'pending', NOW(), %s, %s, %s)""",
                    (pharmacy_id_int, username, email, generate_password_hash(password),
                     prc_full_name, prc_number, prc_photo_filename)
                )
                new_staff_id = cur.lastrowid
            log_event(cur, "team", "staff_request", ("staff", new_staff_id, username),
                    pharmacy_id=pharmacy_id_int, detail=email)
            conn.commit()
        except mysql.connector.IntegrityError:
            conn.rollback()
            delete_permit_photo(prc_photo_filename)
            flash("An account with that email already exists.")
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)
        except Exception:
            conn.rollback()
            delete_permit_photo(prc_photo_filename)
            cur.close()
            conn.close()
            raise

        cur.close()
        conn.close()

        needs_code = True
        if reapply:
            if existing["prc_license_photo"]:
                delete_permit_photo(existing["prc_license_photo"])   # the old, rejected photo
            needs_code = not existing["email_verified_at"]
        if needs_code:
            send_staff_code(new_staff_id, email)
        email_owners_of_staff_request(new_staff_id)

        if needs_code:
            session["staff_confirm_id"] = new_staff_id
            flash("Request sent! We emailed a 6-digit code to confirm your email. "
                  "After that, you can log in once the pharmacy owner has approved you AND a PharmaFind "
                  "administrator has verified your PRC license. We'll email you when that's done.")
            return redirect(url_for("staff_confirm_email"))
        flash("Request sent! You can log in once the pharmacy owner has approved you AND a PharmaFind "
              "administrator has verified your PRC license. We'll email you when that's done.")
        return redirect(url_for("staff_login"))

    cur.close()
    conn.close()
    return render_template("staff_register.html", pharmacies=pharmacies, form=request.form)

def render_pharmacy_register():
    """Shows the register form again with what the owner already typed."""
    return render_template("pharmacy_register.html", form=request.form,
                           day_codes=DAY_CODES, day_names=DAY_NAMES)


@app.route("/pharmacy/register", methods=["GET", "POST"])
@limiter.limit(LIMIT_PHARMACY_SIGNUP, methods=["POST"])
def pharmacy_register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        latitude = request.form.get("latitude", "").strip()
        longitude = request.form.get("longitude", "").strip()
        is_24h = request.form.get("is_24h") == "on"
        opening_time = parse_clock(request.form.get("opening_time", ""))
        closing_time = parse_clock(request.form.get("closing_time", ""))
        if is_24h:
            opening_time = closing_time = "00:00:00"
        days_open = parse_days(request.form.getlist("days_open"))
        contact_number = request.form.get("contact_number", "").strip()[:30]
        pharmacy_email = request.form.get("pharmacy_email", "").strip().lower()
        fda_license_number = request.form.get("fda_license_number", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        permit_photo = request.files.get("permit_photo")

        if (not name or not address or not fda_license_number
                or not contact_number or not pharmacy_email
                or not username or not email or not password
                or not permit_photo or not permit_photo.filename):
            flash("Pharmacy name, address, contact number, business email, business permit photo, "
                  "FDA license number, your name, login email, and password are required.")
            return render_pharmacy_register()

        if not valid_email(email):
            flash("Please enter a valid login email address.")
            return render_pharmacy_register()

        if pharmacy_email and not valid_email(pharmacy_email):
            flash("Please enter a valid email address for the pharmacy.")
            return render_pharmacy_register()

        if not days_open:
            flash("Choose at least one day your pharmacy is open.")
            return render_pharmacy_register()

        if opening_time is None or closing_time is None:
            flash("Enter your opening and closing times, or tick Open 24 hours.")
            return render_pharmacy_register()

        error = password_error(password)
        if error:
            flash(error)
            return render_pharmacy_register()

        if not request.form.get("privacy_consent"):
            flash(PRIVACY_CONSENT_MESSAGE)
            return render_pharmacy_register()

        lat_val = to_float(latitude)
        lng_val = to_float(longitude)
        if (lat_val is None or lng_val is None
                or not (-90 <= lat_val <= 90 and -180 <= lng_val <= 180)):
            flash("Please place a pin on the map for your pharmacy's location.")
            return render_pharmacy_register()

        try:
            photo_filename = save_permit_photo(permit_photo)
        except ValueError as exc:
            flash(str(exc))
            return render_pharmacy_register()
        except OSError:
            flash("Could not save the uploaded photo. Please try again.")
            return render_pharmacy_register()

        conn = get_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """INSERT INTO pharmacies
                    (name, address, latitude, longitude, opening_time, closing_time, is_24h,
                     days_open, contact_number, email, permit_photo, fda_license_number)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (name, address, lat_val, lng_val, opening_time, closing_time, is_24h,
                 days_open, contact_number or None, pharmacy_email or None,
                 photo_filename, fda_license_number)
            )
            pharmacy_id = cur.lastrowid

            cur.execute(
                """INSERT INTO pharmacy_users
                    (pharmacy_id, username, email, password_hash, role, status, privacy_consent_at)
                    VALUES (%s, %s, %s, %s, 'owner', 'approved', NOW())""",
                (pharmacy_id, username, email, generate_password_hash(password))
            )
            staff_id = cur.lastrowid
            log_event(cur, "pharmacy", "pharmacy_registered", ("staff", staff_id, username),
                    pharmacy_id=pharmacy_id, target_type="pharmacy", target_id=pharmacy_id, detail=name)
            conn.commit()
        except mysql.connector.IntegrityError:
            conn.rollback()
            delete_permit_photo(photo_filename)
            flash("An account with that email already exists.")
            cur.close()
            conn.close()
            return render_pharmacy_register()
        except Exception:
            conn.rollback()
            delete_permit_photo(photo_filename)
            cur.close()
            conn.close()
            raise

        cur.close()
        conn.close()

        send_verification_email("staff", staff_id, email, "signup", new_email=email)

        flash(f"{name} is now registered on PharmaFind. You can log in once an administrator has verified "
              "your business permit and FDA license. We also sent a confirmation link to your email. "
              "Use Check status to follow your application.")
        return redirect(url_for("staff_login"))

    return render_pharmacy_register()

@app.route("/staff/login", methods=["GET", "POST"])
@limiter.limit(LIMIT_LOGIN, methods=["POST"])
def staff_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM pharmacy_users WHERE email = %s", (email,))
        staff = cur.fetchone()
        cur.close()
        conn.close()

        if staff and check_password_hash(staff["password_hash"], password):
            if (staff["role"] == "staff" and staff["status"] != "rejected"
                    and not staff["email_verified_at"]):
                session["staff_confirm_id"] = staff["user_id"]
                send_staff_code(staff["user_id"], staff["email"], cooldown=True)
                flash("Please confirm your email first. We sent a 6-digit code to "
                      f"{mask_email(staff['email'])}.")
                return redirect(url_for("staff_confirm_email"))
            if staff["status"] == "pending":
                flash("Your account is waiting for approval from the pharmacy owner.")
                return render_template("staff_login.html")
            if staff["status"] == "rejected":
                if staff["revoked_at"]:
                    flash("The pharmacy owner has removed your access to this pharmacy.")
                else:
                    reason = (staff.get("decision_reason") or "").strip().rstrip(".")
                    flash("The pharmacy owner did not approve your request."
                          + (f" Reason: {reason}." if reason else "")
                          + " To apply again, use Staff sign up with this same email and your current password.")
                return render_template("staff_login.html")
            if staff["role"] == "owner" and owner_awaiting_verification(staff["pharmacy_id"]):
                flash(OWNER_NOT_VERIFIED_MESSAGE)
                return render_template("staff_login.html")
            if staff["role"] == "staff" and staff["prc_verified_at"] is None:
                flash(PRC_NOT_VERIFIED_MESSAGE)
                return render_template("staff_login.html")

            session["staff_id"] = staff["user_id"]
            session["staff_username"] = staff["username"]
            session["staff_pharmacy_id"] = staff["pharmacy_id"]
            session["staff_role"] = staff["role"]
            session["staff_sv"] = staff["session_version"]
            try:   # a logging problem must never block a valid login
                conn = get_connection()
                cur = conn.cursor()
                log_event(cur, "login", "login", ("staff", staff["user_id"], staff["username"]),
                          pharmacy_id=staff["pharmacy_id"])
                conn.commit()
                cur.close()
                conn.close()
            except Exception as exc:
                app.logger.warning("Could not log staff login: %s", exc)
            return redirect(safe_next(request.args.get("next"), url_for("staff_dashboard")))

        flash("Incorrect email or password.")

    return render_template("staff_login.html")


@app.route("/staff/logout")
def staff_logout():
    clear_staff_session()
    return redirect(url_for("staff_login"))


@app.route("/staff/profile", methods=["GET", "POST"])
@staff_login_required
def staff_profile():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT user_id, username, email, phone_number, role, email_verified_at
           FROM pharmacy_users WHERE user_id = %s""",
        (session["staff_id"],)
    )
    me = cur.fetchone()

    if request.method == "POST":
        username = clean_name(request.form.get("username", ""))[:50]
        phone_number = request.form.get("phone_number", "").strip()[:30]
        if not username:
            flash("Please enter your name.")
        else:
            cur.execute(
                "UPDATE pharmacy_users SET username = %s, phone_number = %s WHERE user_id = %s",
                (username, phone_number or None, session["staff_id"])
            )
            conn.commit()
            session["staff_username"] = username
            flash("Profile saved.")
        cur.close()
        conn.close()
        return redirect(url_for("staff_profile"))

    cur.close()
    conn.close()
    return render_template(
        "staff_profile.html",
        me=me,
        email_action=url_for("staff_profile_email"),
        password_action=url_for("staff_profile_password"),
        current_email=me["email"],
        pending_email=get_pending_email("staff", session["staff_id"])
    )

@app.route("/staff/profile/password", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@staff_login_required
def staff_profile_password():
    error = change_password(
        "staff", session["staff_id"],
        request.form.get("current", ""), request.form.get("new", ""), request.form.get("confirm", "")
    )
    flash(error or PASSWORD_UPDATED_MESSAGE)
    return redirect(url_for("staff_profile"))


@app.route("/staff/profile/email", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@staff_login_required
def staff_profile_email():
    error = change_email(
        "staff", session["staff_id"],
        request.form.get("email", ""), request.form.get("password", "")
    )
    flash(error or "Check your new inbox for a confirmation link. Your email won't change until you click it.")   # <- changed
    return redirect(url_for("staff_profile"))

@app.route("/staff/profile/resend-verification", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@staff_login_required
def staff_resend_verification():
    flash(resend_verification("staff", session["staff_id"]))
    return redirect(url_for("staff_profile"))

# Replace BOTH existing routes in app.py (staff_team and staff_team_action, the block that starts
# with @app.route("/staff/team") and ends just before @app.route("/staff/activity")) with everything below.

TEAM_TABS = ("approved", "rejected", "revoked")


def team_initials(name):
    parts = (name or "").split()
    if not parts:
        return "?"
    return (parts[0][0] + (parts[-1][0] if len(parts) > 1 else "")).upper()


def team_date(dt):
    """June 10, 2026"""
    return f"{dt:%B} {dt.day}, {dt.year}" if dt else "—"


def team_datetime(dt):
    """24 Oct 2026, 10:15 AM"""
    if not dt:
        return ""
    return f"{dt.day} {dt:%b %Y}, " + dt.strftime("%I:%M %p").lstrip("0")


def load_team(cur, pharmacy_id):
    """Every member of one pharmacy with display fields added. cur must be a dict cursor.
    state is pending / approved / rejected / revoked (revoked = was approved, owner removed them)."""
    cur.execute(
        """SELECT user_id, username, email, role, status, prc_full_name, prc_license_number,
                  prc_verified_at, requested_at, decided_at, revoked_at, decision_reason
           FROM pharmacy_users
           WHERE pharmacy_id = %s
           ORDER BY role = 'owner' DESC, username""",
        (pharmacy_id,)
    )
    members = cur.fetchall()
    for m in members:
        m["initials"] = team_initials(m["username"])
        m["since"] = team_date(m["decided_at"] or m["requested_at"])
        m["requested_label"] = team_datetime(m["requested_at"])
        if m["status"] == "rejected":
            m["state"] = "revoked" if m["revoked_at"] else "rejected"
        else:
            m["state"] = m["status"]
    return members


@app.route("/staff/team")
@owner_required
def staff_team():
    pharmacy_id = session["staff_pharmacy_id"]
    tab = request.args.get("tab", "approved")
    if tab not in TEAM_TABS:
        tab = "approved"

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    members = load_team(cur, pharmacy_id)
    cur.close()
    conn.close()

    pending = sorted((m for m in members if m["state"] == "pending"), key=lambda m: m["requested_at"])
    groups = {t: [m for m in members if m["state"] == t] for t in TEAM_TABS}
    return render_template("staff_team.html", pharmacy=pharmacy, pending=pending,
                           groups=groups, tab=tab, rows=groups[tab])


@app.route("/staff/team/<int:user_id>")
@owner_required
def staff_team_request(user_id):
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    members = load_team(cur, pharmacy_id)
    cur.close()
    conn.close()

    member = next((m for m in members if m["user_id"] == user_id and m["role"] != "owner"), None)
    if not member:
        abort(404)
    return render_template("staff_team_request.html", pharmacy=pharmacy, m=member)


@app.route("/staff/team/<int:user_id>/<action>", methods=["POST"])
@owner_required
def staff_team_action(user_id, action):
    """approve: pending or rejected/revoked -> approved.
    reject: pending -> rejected (reason required).
    revoke: approved -> rejected, marked revoked (reason optional)."""
    if action not in ("approve", "reject", "revoke"):
        abort(404)

    pharmacy_id = session["staff_pharmacy_id"]
    reason = clean_name(request.form.get("reason", ""))[:500]
    allowed_from = {"approve": ("pending", "rejected"), "reject": ("pending",), "revoke": ("approved",)}

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT status FROM pharmacy_users WHERE user_id = %s AND pharmacy_id = %s AND role <> 'owner'",
        (user_id, pharmacy_id)
    )
    row = cur.fetchone()
    previous_status = row[0] if row else None

    error = None
    if previous_status is None:
        error = "Couldn't find that person."
    elif previous_status not in allowed_from[action]:
        error = "That request was already handled."
    elif action == "reject" and not reason:
        error = "Please write a reason so they know why the request was declined."
    if error:
        cur.close()
        conn.close()
        flash(error)
        return redirect_back("staff_team")

    where = "WHERE user_id = %s AND pharmacy_id = %s AND role <> 'owner' AND status = %s"
    where_params = (user_id, pharmacy_id, previous_status)
    if action == "approve":
        cur.execute(
            "UPDATE pharmacy_users SET status = 'approved', decided_at = NOW(), revoked_at = NULL, "
            "decision_reason = NULL " + where, where_params
        )
    elif action == "reject":
        cur.execute(
            "UPDATE pharmacy_users SET status = 'rejected', decided_at = NOW(), revoked_at = NULL, "
            "decision_reason = %s " + where, (reason,) + where_params
        )
    else:
        cur.execute(
            "UPDATE pharmacy_users SET status = 'rejected', decided_at = NOW(), revoked_at = NOW(), "
            "decision_reason = %s " + where, (reason or None,) + where_params
        )
    changed = cur.rowcount
    if changed:
        log_event(cur, "team", "staff_approved" if action == "approve" else "staff_removed", staff_actor(),
                  pharmacy_id=pharmacy_id, target_type="staff", target_id=user_id, detail=reason or None)
    conn.commit()
    cur.close()
    conn.close()

    if not changed:
        flash("Couldn't update that person.")
        return redirect(url_for("staff_team"))

    if action == "approve":
        flash("Staff member approved.")
        email_staff_if_fully_verified(user_id)
        return redirect(url_for("staff_team"))

    email_staff_access_ended(user_id, previous_status)
    if action == "reject":
        flash("Request rejected.")
        return redirect(url_for("staff_team", tab="rejected"))
    flash("Staff access revoked.")
    return redirect(url_for("staff_team", tab="revoked"))

@app.route("/staff/activity")
@owner_required
def staff_activity():
    data = query_log(OWNER_LOG_CATEGORIES, session["staff_pharmacy_id"])
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""SELECT user_id, username, revoked_at FROM pharmacy_users
                   WHERE pharmacy_id = %s AND role = 'staff' AND (status = 'approved' OR revoked_at IS NOT NULL)
                   ORDER BY username""", (session["staff_pharmacy_id"],))
    members = cur.fetchall()
    cur.close()
    conn.close()
    member_label = next((m["username"] for m in members if f"u{m['user_id']}" == data["f"]["actor"]), None)
    return render_template("staff_activity.html", categories=OWNER_LOG_CATEGORIES,
                           members=members, member_label=member_label, **data)


@app.route("/staff/pharmacy/photos", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@owner_required
def staff_photo_add():
    pharmacy_id = session["staff_pharmacy_id"]
    files = [f for f in request.files.getlist("photos") if f and f.filename]

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM pharmacy_photos WHERE pharmacy_id = %s", (pharmacy_id,))
    room = MAX_GALLERY_PHOTOS - cur.fetchone()[0]

    if not files:
        flash("Choose at least one photo.")
    elif room <= 0:
        flash(f"Your gallery is full ({MAX_GALLERY_PHOTOS} photos). Delete one first.")
    else:
        saved = []
        try:
            for f in files[:room]:
                name = save_public_image(f, 1200)
                saved.append(name)
                cur.execute("INSERT INTO pharmacy_photos (pharmacy_id, filename) VALUES (%s, %s)",
                            (pharmacy_id, name))
            log_event(cur, "pharmacy", "photos_added", staff_actor(), pharmacy_id=pharmacy_id,
                    target_type="pharmacy", target_id=pharmacy_id, detail=f"{len(saved)} photo(s)")
            conn.commit()
            flash(f"Added {len(saved)} photo{'s' if len(saved) != 1 else ''}.")
        except ValueError as exc:
            conn.rollback()
            for name in saved:
                delete_public_image(name)
            flash(str(exc))

    cur.close()
    conn.close()
    return redirect(url_for("staff_pharmacy_edit"))


@app.route("/staff/pharmacy/photos/<int:photo_id>/delete", methods=["POST"])
@owner_required
def staff_photo_delete(photo_id):
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT filename FROM pharmacy_photos WHERE photo_id = %s AND pharmacy_id = %s",
                (photo_id, pharmacy_id))
    row = cur.fetchone()
    if row:
        cur.execute("DELETE FROM pharmacy_photos WHERE photo_id = %s AND pharmacy_id = %s",
                                        (photo_id, pharmacy_id))
        log_event(cur, "pharmacy", "photo_deleted", staff_actor(), pharmacy_id=pharmacy_id,
                target_type="pharmacy", target_id=pharmacy_id)
        conn.commit()
        delete_public_image(row[0])
        flash("Photo deleted.")
    cur.close()
    conn.close()
    return redirect(url_for("staff_pharmacy_edit"))


# In app.py, replace the whole staff_rejected() function (the part from
# @app.route("/staff/rejected" ... down to its last return) with this.

@app.route("/staff/rejected", methods=["GET", "POST"])
@limiter.limit(LIMIT_PHARMACY_SIGNUP, methods=["POST"])
@owner_required
def staff_rejected():
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT pharmacy_id, name, rejection_reason, fda_license_number, permit_photo
            FROM pharmacies
            WHERE pharmacy_id = %s AND is_deleted = TRUE AND rejection_reason IS NOT NULL""",
        (pharmacy_id,)
    )
    pharmacy = cur.fetchone()
    if not pharmacy:
        cur.close()
        conn.close()
        return redirect(url_for("staff_dashboard"))

    fda_value = pharmacy["fda_license_number"] or ""      # what the form shows first

    if request.method == "POST":
        fda = request.form.get("fda_license_number", "").strip()[:100]
        fda_value = fda                                    # keep what they typed if there is an error
        photo = request.files.get("permit_photo")
        error = None
        new_photo = None
        if not fda:
            error = "Enter your FDA license number."
        elif photo and photo.filename:
            try:
                new_photo = save_permit_photo(photo)
            except ValueError as exc:
                error = str(exc)

        if error:
            notify("error", "Couldn't resubmit", error)
        else:
            cur.execute(
                """UPDATE pharmacies
                SET is_deleted = FALSE, is_verified = 0, rejection_reason = NULL,
                    fda_license_number = %s, permit_photo = %s
                WHERE pharmacy_id = %s""",
                (fda, new_photo or pharmacy["permit_photo"], pharmacy_id)
            )
            log_event(cur, "pharmacy", "resubmitted", staff_actor(), pharmacy_id=pharmacy_id,
                      target_type="pharmacy", target_id=pharmacy_id)
            conn.commit()
            if new_photo and pharmacy["permit_photo"]:
                delete_permit_photo(pharmacy["permit_photo"])
            cur.close()
            conn.close()
            clear_staff_session()      # back to waiting: no login until it is verified again
            notify("success", "Resubmitted",
                   "An administrator will review it again. You can log in once it is verified.")
            return redirect(url_for("staff_login"))

    cur.close()
    conn.close()
    return render_template("staff_rejected.html", pharmacy=pharmacy, fda_value=fda_value)

    cur.close()
    conn.close()
    return render_template("staff_rejected.html", pharmacy=pharmacy)






# admin

def admin_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "admin_id" not in session:
            flash("Please log in as an administrator to do that.")
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


ADMIN_NAV = [
    # (key used by {% set active_nav %}, label, endpoint name)
    ("dashboard",    "Dashboard",    "admin_dashboard"),
    ("verification", "Verification", "admin_verification"),
    ("reports",      "Reports",      "admin_reports"),
    ("moderation",   "Moderation",   "admin_moderation"),
]


@app.context_processor
def inject_admin_shell():
    if "admin_id" not in session:
        return {}

    nav = [{"key": key, "label": label, "href": url_for(endpoint)}
           for key, label, endpoint in ADMIN_NAV]

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM reports WHERE status = 'pending'")
    pending_reports = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM pharmacies WHERE is_deleted = FALSE AND is_verified = 0")
    pending_pharmacies = cur.fetchone()[0]
    cur.execute("""SELECT COUNT(*) FROM pharmacy_users u
                   JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
                   WHERE u.role = 'staff' AND u.prc_license_number IS NOT NULL
                     AND u.prc_verified_at IS NULL AND p.is_deleted = FALSE""")
    pending_prc = cur.fetchone()[0]
    cur.close()
    conn.close()

    def plural(n, one, many):
        return f"{n} {one if n == 1 else many}"

    # what the bell dropdown lists: only the modules that actually have something waiting
    alerts = []
    if pending_reports:
        alerts.append({"label": "Reports", "count": pending_reports,
                       "detail": plural(pending_reports, "report", "reports") + " waiting for review",
                       "href": url_for("admin_reports")})
    if pending_pharmacies:
        alerts.append({"label": "Pharmacy verification", "count": pending_pharmacies,
                       "detail": plural(pending_pharmacies, "pharmacy", "pharmacies") + " waiting to be verified",
                       "href": url_for("admin_verification")})
    if pending_prc:
        alerts.append({"label": "Staff PRC licenses", "count": pending_prc,
                       "detail": plural(pending_prc, "license", "licenses") + " waiting to be checked",
                       "href": url_for("admin_verification", tab="prc")})

    return {"admin_nav": nav,
            "admin_alerts": alerts,
            "admin_badge_count": pending_reports + pending_pharmacies + pending_prc}

@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit(LIMIT_ADMIN_LOGIN, methods=["POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM admins WHERE username = %s", (username,))
        admin = cur.fetchone()
        cur.close()
        conn.close()

        if username and admin and check_password_hash(admin["password_hash"], password):
            session["admin_id"] = admin["admin_id"]
            session["admin_username"] = admin["username"]
            session["admin_sv"] = admin["session_version"]
            return redirect(safe_next(request.args.get("next"), url_for("admin_dashboard")))

        flash("Incorrect administrator username or password.")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    clear_admin_session()
    return redirect(url_for("admin_login"))

@app.route("/admin/account")
@admin_login_required
def admin_account():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT admin_id, username, email, full_name, phone_number FROM admins WHERE admin_id = %s",
        (session["admin_id"],)
    )
    admin = cur.fetchone()
    cur.close()
    conn.close()
    return render_template(
        "admin_account.html",
        admin=admin,
        email_action=url_for("admin_account_email"),
        password_action=url_for("admin_account_password"),
        current_email=admin["email"] or ""
    )


@app.route("/admin/account/profile", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@admin_login_required
def admin_account_profile():
    full_name = clean_name(request.form.get("full_name", ""))[:150]
    phone_number = request.form.get("phone_number", "").strip()[:30]

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "UPDATE admins SET full_name = %s, phone_number = %s WHERE admin_id = %s",
        (full_name or None, phone_number or None, session["admin_id"])
    )
    log_event(cur, "account", "profile_updated", admin_actor())
    conn.commit()
    cur.close()
    conn.close()
    flash("Profile saved.")
    return redirect(url_for("admin_account"))


@app.route("/admin/account/password", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@admin_login_required
def admin_account_password():
    error = change_password(
        "admin", session["admin_id"],
        request.form.get("current", ""), request.form.get("new", ""), request.form.get("confirm", "")
    )
    flash(error or PASSWORD_UPDATED_MESSAGE)
    return redirect(url_for("admin_account"))


@app.route("/admin/account/email", methods=["POST"])
@limiter.limit(LIMIT_ACCOUNT)
@admin_login_required
def admin_account_email():
    error = change_email(
        "admin", session["admin_id"],
        request.form.get("email", ""), request.form.get("password", "")
    )
    flash(error or "Email updated.")
    return redirect(url_for("admin_account"))


@app.route("/admin/pharmacy/<int:pharmacy_id>/permit-photo")
@admin_login_required
def admin_permit_photo(pharmacy_id):
    """Serves a pharmacy's business permit photo. Admin-only on purpose."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT permit_photo FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row[0]:
        abort(404)
    return send_from_directory(PERMIT_UPLOAD_FOLDER, row[0])


@app.route("/admin/staff/<int:user_id>/prc-photo")
@admin_login_required
def admin_prc_photo(user_id):
    """Serves a staff member's PRC license photo. Admin-only on purpose."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT prc_license_photo FROM pharmacy_users WHERE user_id = %s", (user_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row[0]:
        abort(404)
    return send_from_directory(PERMIT_UPLOAD_FOLDER, row[0])


@app.route("/admin/staff/<int:user_id>/verify-prc", methods=["POST"])
@admin_login_required
def admin_verify_prc(user_id):
    """Flips a staff member's PRC license between verified and not verified."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """SELECT prc_license_number, prc_verified_at, pharmacy_id
           FROM pharmacy_users WHERE user_id = %s AND role = 'staff'""",
        (user_id,)
    )
    row = cur.fetchone()
    if not row or not row[0]:
        cur.close()
        conn.close()
        abort(404)

    now_verified = row[1] is None
    cur.execute(
        "UPDATE pharmacy_users SET prc_verified_at = " + ("NOW()" if now_verified else "NULL") +
        " WHERE user_id = %s",
        (user_id,)
    )
    log_event(cur, "moderation", "verify_prc" if now_verified else "unverify_prc", admin_actor(),
            pharmacy_id=row[2], target_type="staff", target_id=user_id)
    conn.commit()
    cur.close()
    conn.close()
    flash("PRC license marked as verified." if now_verified else "PRC license verification removed.")
    if now_verified:
        email_staff_if_fully_verified(user_id)
    return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))


@app.route("/admin/dashboard")
@admin_login_required
def admin_dashboard():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    # first name for "Welcome, ...!" (uses the full_name column added for Settings)
    cur.execute("SELECT full_name FROM admins WHERE admin_id = %s", (session["admin_id"],))
    me = cur.fetchone() or {}
    admin_name = (me.get("full_name") or "").split(" ")[0] or "Admin"

    # every pharmacy that got customer stock answers in the window
    cur.execute("""
        SELECT p.pharmacy_id, p.name, COUNT(*) AS total,
               SUM(sc.was_in_stock <> sc.listed_in_stock) AS wrong
        FROM stock_confirmations sc
        JOIN pharmacies p ON p.pharmacy_id = sc.pharmacy_id
        WHERE p.is_deleted = FALSE AND sc.created_at >= NOW() - INTERVAL %s DAY
        GROUP BY p.pharmacy_id, p.name
    """, (FLAG_WINDOW_DAYS,))
    accuracy = cur.fetchall()
    cur.close()
    conn.close()

    for row in accuracy:
        row["wrong"] = int(row["wrong"] or 0)
        row["rate"] = row["wrong"] / row["total"]
        row["flagged"] = row["total"] >= FLAG_MIN_ANSWERS and row["rate"] >= FLAG_MISMATCH_RATE
    # flagged first, then worst rate, then most answers
    accuracy.sort(key=lambda r: (not r["flagged"], -r["rate"], -r["total"]))

    return render_template(
        "admin_dashboard.html",
        admin_name=admin_name,
        sample_count=len(accuracy),
        answers_total=sum(r["total"] for r in accuracy),
        answers_wrong=sum(r["wrong"] for r in accuracy),
        flagged_count=sum(1 for r in accuracy if r["flagged"]),
        accuracy=accuracy,
        flag_min_answers=FLAG_MIN_ANSWERS,
        flag_pct=round(FLAG_MISMATCH_RATE * 100),
        flag_days=FLAG_WINDOW_DAYS,
    )

@app.route("/admin/verification")
@admin_login_required
def admin_verification():
    tab = request.args.get("tab", "pending")
    if tab not in ("pending", "reviewed", "prc"):
        tab = "pending"
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("""
        SELECT
          COALESCE(SUM(is_deleted = FALSE AND is_verified = 0), 0) AS awaiting,
          COALESCE(SUM(is_deleted = FALSE AND is_verified = 0 AND created_at >= CURDATE()), 0) AS today,
          COALESCE(SUM(is_deleted = FALSE AND is_verified = 1), 0) AS verified
        FROM pharmacies
    """)
    stats = cur.fetchone()

    resub_sql = """EXISTS (SELECT 1 FROM activity_log l
                           WHERE l.action = 'resubmitted' AND l.target_type = 'pharmacy'
                             AND l.target_id = p.pharmacy_id)"""
    cur.execute(f"""
        SELECT COUNT(*) AS n FROM pharmacies p
        WHERE p.is_deleted = FALSE AND p.is_verified = 0 AND {resub_sql}
    """)
    stats["resubmissions"] = cur.fetchone()["n"]

    cur.execute("""
        SELECT COUNT(*) AS n FROM pharmacy_users u
        JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
        WHERE u.role = 'staff' AND u.prc_license_number IS NOT NULL
          AND u.prc_verified_at IS NULL AND p.is_deleted = FALSE
    """)
    stats["prc_waiting"] = cur.fetchone()["n"]

    apps, selected, staff_prc = [], None, []

    if tab == "prc":
        cur.execute("""
            SELECT u.user_id, u.username, u.email, u.status,
                   u.prc_full_name, u.prc_license_number, u.prc_license_photo, u.prc_verified_at,
                   p.pharmacy_id, p.name AS pharmacy_name
            FROM pharmacy_users u
            JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
            WHERE u.role = 'staff' AND u.prc_license_number IS NOT NULL AND p.is_deleted = FALSE
            ORDER BY (u.prc_verified_at IS NOT NULL), u.user_id DESC
            LIMIT 100
        """)
        staff_prc = cur.fetchall()
    else:
        if tab == "pending":
            where = "p.is_deleted = FALSE AND p.is_verified = 0"
        else:
            where = ("(p.is_deleted = FALSE AND p.is_verified = 1) "
                     "OR (p.is_deleted = TRUE AND p.rejection_reason IS NOT NULL)")
        cur.execute(f"""
            SELECT p.pharmacy_id, p.name, p.address, p.contact_number, p.fda_license_number,
                   p.permit_photo, p.is_verified, p.is_deleted, p.rejection_reason, p.created_at,
                   u.username AS owner_name, u.email AS owner_email,
                   {resub_sql} AS resubmitted
            FROM pharmacies p
            LEFT JOIN pharmacy_users u ON u.pharmacy_id = p.pharmacy_id AND u.role = 'owner'
            WHERE {where}
            ORDER BY p.created_at DESC
            LIMIT 50
        """)
        apps = cur.fetchall()
        for a in apps:
            if a["is_deleted"]:
                a["state"] = "rejected"
            elif a["is_verified"]:
                a["state"] = "verified"
            else:
                a["state"] = "resubmitted" if a["resubmitted"] else "pending"
        selected_id = request.args.get("id", type=int)
        selected = next((a for a in apps if a["pharmacy_id"] == selected_id), apps[0] if apps else None)

    cur.close()
    conn.close()
    return render_template("admin_verification.html", tab=tab, stats=stats,
                           apps=apps, selected=selected, staff_prc=staff_prc)


REPORTS_PER_PAGE = 10
OPEN_REPORT_STATUSES = ("pending", "in_review")
REPORT_STATUS_LABELS = {"pending": "Pending", "in_review": "In review",
                        "resolved": "Actioned", "dismissed": "Dismissed"}


def short_name(full_name, email):
    """'Dana Ramos' -> 'D. Ramos' (falls back to the part of the email before the @)."""
    parts = (full_name or "").split()
    if not parts:
        return (email or "Someone").split("@")[0]
    return parts[0] if len(parts) == 1 else f"{parts[0][0]}. {parts[-1]}"


def friendly_date(dt):
    today = datetime.now().date()
    if dt.date() == today:
        return "Today"
    if dt.date() == today - timedelta(days=1):
        return "Yesterday"
    return dt.strftime("%b %d")


@app.route("/admin/reports")
@admin_login_required
def admin_reports():
    show = "closed" if request.args.get("show") == "closed" else "open"
    statuses = OPEN_REPORT_STATUSES if show == "open" else ("resolved", "dismissed")
    ph = ",".join(["%s"] * len(statuses))
    page = max(request.args.get("page", 1, type=int), 1)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(f"SELECT COUNT(*) AS n FROM reports WHERE status IN ({ph})", statuses)
    total = cur.fetchone()["n"]
    pages = max(1, math.ceil(total / REPORTS_PER_PAGE))
    page = min(page, pages)

    cur.execute(f"""
        SELECT rp.report_id, rp.target_type, rp.reason, rp.status, rp.created_at,
               c.full_name, c.email,
               COALESCE(p.name, rvp.name) AS pharmacy_name
        FROM reports rp
        LEFT JOIN customers c ON c.customer_id = rp.customer_id
        LEFT JOIN pharmacies p  ON rp.target_type = 'pharmacy' AND p.pharmacy_id = rp.target_id
        LEFT JOIN reviews rv    ON rp.target_type = 'review'   AND rv.review_id = rp.target_id
        LEFT JOIN pharmacies rvp ON rvp.pharmacy_id = rv.pharmacy_id
        WHERE rp.status IN ({ph})
        ORDER BY (rp.status = 'pending') DESC, rp.created_at DESC
        LIMIT %s OFFSET %s
    """, list(statuses) + [REPORTS_PER_PAGE, (page - 1) * REPORTS_PER_PAGE])
    rows = cur.fetchall()
    cur.close()
    conn.close()

    for r in rows:
        r["kind"] = "Review" if r["target_type"] == "review" else "Listing"
        r["by"] = short_name(r["full_name"], r["email"])
        r["when"] = friendly_date(r["created_at"])
        r["ref"] = report_reference(r["report_id"], r["created_at"])
        r["by"] = reporter_label(r)
        r["status_label"] = REPORT_STATUS_LABELS.get(r["status"], r["status"])

    first = (page - 1) * REPORTS_PER_PAGE + 1
    return render_template(
        "admin_reports.html",
        rows=rows, show=show, total=total, page=page, pages=pages,
        range_start=first if rows else 0, range_end=first + len(rows) - 1,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page < pages else None,
    )


@app.route("/admin/report/<int:report_id>/open", methods=["POST"])
@admin_login_required
def admin_report_open(report_id):
    """Marks a pending report 'in review', then sends the admin to where they can act on it."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT created_at FROM reports WHERE report_id = %s", (report_id,))
    found = cur.fetchone()
    if not found:
        cur.close()
        conn.close()
        abort(404)
    cur.execute("UPDATE reports SET status = 'in_review' WHERE report_id = %s AND status = 'pending'",
                (report_id,))
    if cur.rowcount:
        log_event(cur, "report", "report_in_review", admin_actor(), target_type="report",
                  target_id=report_id, detail=report_reference(report_id, found[0]))
    conn.commit()
    cur.close()
    conn.close()

    return redirect(url_for("admin_moderation", report=report_id))

MOD_TABS = ("queue", "disputed", "activity", "removed")

def first_name_initial(full_name, email):
    """'Mark Dela Cruz' -> 'Mark C.' (falls back to the part of the email before the @)."""
    parts = (full_name or "").split()
    if not parts:
        return (email or "Someone").split("@")[0]
    return parts[0] if len(parts) == 1 else f"{parts[0]} {parts[-1][0]}."


def load_report_detail(cur, report_id):
    """Everything the Moderation side panel needs for one report (cur must be a dict cursor)."""
    cur.execute("""
        SELECT rp.report_id, rp.target_type, rp.target_id, rp.reason, rp.comment, rp.status,
               rp.created_at, rp.moderation_note, c.full_name, c.email
        FROM reports rp
        LEFT JOIN customers c ON c.customer_id = rp.customer_id
        WHERE rp.report_id = %s
    """, (report_id,))
    rp = cur.fetchone()
    if not rp:
        return None

    rp["ref"] = report_reference(rp["report_id"], rp["created_at"])
    rp["status_label"] = REPORT_STATUS_LABELS.get(rp["status"], rp["status"])
    rp["is_open"] = rp["status"] in OPEN_REPORT_STATUSES
    rp["kind"] = "Review" if rp["target_type"] == "review" else "Listing"
    rp["by"] = reporter_label(rp)

    if rp["target_type"] == "review":
        cur.execute("""
            SELECT r.review_id, r.rating, r.comment, r.created_at, r.is_deleted,
                   p.pharmacy_id, p.name AS pharmacy_name, c.full_name, c.email
            FROM reviews r
            JOIN pharmacies p ON p.pharmacy_id = r.pharmacy_id
            LEFT JOIN customers c ON c.customer_id = r.customer_id
            WHERE r.review_id = %s
        """, (rp["target_id"],))
        t = cur.fetchone()
        if t:
            t["author"] = first_name_initial(t["full_name"], t["email"])
    else:
        cur.execute("""
            SELECT pharmacy_id, name AS pharmacy_name, address, is_verified, is_deleted
            FROM pharmacies WHERE pharmacy_id = %s
        """, (rp["target_id"],))
        t = cur.fetchone()
    rp["target"] = t
    return rp


@app.route("/admin/moderation")
@admin_login_required
def admin_moderation():
    tab = request.args.get("tab", "queue")
    if tab not in MOD_TABS:
        tab = "queue"

    ph = ",".join(["%s"] * len(OPEN_REPORT_STATUSES))
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute(f"""
        SELECT COUNT(*) AS total,
               COALESCE(SUM(target_type = 'review'), 0)   AS reviews,
               COALESCE(SUM(target_type = 'pharmacy'), 0) AS listings
        FROM reports WHERE status IN ({ph})
    """, OPEN_REPORT_STATUSES)
    open_counts = {k: int(v) for k, v in cur.fetchone().items()}

    rows, detail, selected_id = [], None, None
    if tab == "queue":
        cur.execute(f"""
            SELECT rp.report_id, rp.target_type, rp.reason, rp.status, rp.created_at,
                   c.full_name, c.email,
                   COALESCE(p.name, rvp.name) AS pharmacy_name
            FROM reports rp
            LEFT JOIN customers c   ON c.customer_id = rp.customer_id
            LEFT JOIN pharmacies p  ON rp.target_type = 'pharmacy' AND p.pharmacy_id = rp.target_id
            LEFT JOIN reviews rv    ON rp.target_type = 'review'   AND rv.review_id = rp.target_id
            LEFT JOIN pharmacies rvp ON rvp.pharmacy_id = rv.pharmacy_id
            WHERE rp.status IN ({ph})
            ORDER BY (rp.status = 'pending') DESC, rp.created_at DESC
            LIMIT 10
        """, OPEN_REPORT_STATUSES)
        rows = cur.fetchall()
        for r in rows:
            r["kind"] = "Review" if r["target_type"] == "review" else "Listing"
            r["by"] = short_name(r["full_name"], r["email"])
            r["when"] = friendly_date(r["created_at"])
            r["status_label"] = REPORT_STATUS_LABELS.get(r["status"], r["status"])

        for r in rows:
            r["by"] = reporter_label(r)

        selected_id = request.args.get("report", type=int) or (rows[0]["report_id"] if rows else None)
        if selected_id:
            detail = load_report_detail(cur, selected_id)

    removed_pharmacies, removed_reviews = [], []
    if tab == "removed":
        # rejected applications (rejection_reason set) live under Verification > Reviewed
        cur.execute("""
            SELECT pharmacy_id, name, address FROM pharmacies
            WHERE is_deleted = TRUE AND rejection_reason IS NULL
            ORDER BY name
        """)
        removed_pharmacies = cur.fetchall()
        cur.execute("""
            SELECT r.review_id, r.rating, r.comment, r.created_at,
                   c.full_name, c.email, p.name AS pharmacy_name
            FROM reviews r
            JOIN customers c ON r.customer_id = c.customer_id
            JOIN pharmacies p ON r.pharmacy_id = p.pharmacy_id
            WHERE r.is_deleted = TRUE
            ORDER BY r.created_at DESC
            LIMIT 50
        """)
        removed_reviews = cur.fetchall()
        for rv in removed_reviews:
            rv["author"] = first_name_initial(rv["full_name"], rv["email"])
    cur.close()
    conn.close()

    disputed = get_disputed()
    flagged = get_flagged_pharmacies()
    for f in flagged:
        f["wrong"] = int(f["wrong"] or 0)
        f["rate"] = f["wrong"] / f["total"]

    activity = query_log(ADMIN_LOG_CATEGORIES)["rows"][:15] if tab == "activity" else []

    return render_template(
        "admin_moderation.html",
        tab=tab, open_counts=open_counts, rows=rows, detail=detail, selected_id=selected_id,
        disputed=disputed, flagged=flagged, activity=activity,
        flag_days=FLAG_WINDOW_DAYS, flag_min_answers=FLAG_MIN_ANSWERS,
        flag_pct=round(FLAG_MISMATCH_RATE * 100),
        dispute_min=DISPUTE_MIN_MISMATCHES, confirm_days=CONFIRM_WINDOW_DAYS,
        removed_pharmacies=removed_pharmacies, removed_reviews=removed_reviews,
    )

@app.route("/admin/report/<int:report_id>/resolve", methods=["POST"])
@admin_login_required
def admin_report_resolve(report_id):
    """One handler for the Moderation panel buttons: remove / mark actioned / dismiss."""
    action = request.form.get("action")
    note = request.form.get("note", "").strip()[:500]
    if action not in ("remove", "resolve", "dismiss"):
        abort(400)

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT target_type, target_id, status, created_at FROM reports WHERE report_id = %s",
                (report_id,))
    rep = cur.fetchone()
    if not rep:
        cur.close()
        conn.close()
        abort(404)

    target_type, target_id, status, created_at = rep
    ref = report_reference(report_id, created_at)
    if status not in OPEN_REPORT_STATUSES:
        cur.close()
        conn.close()
        flash("That report was already handled.")
        return redirect(url_for("admin_moderation"))

    if action == "dismiss":
        cur.execute("UPDATE reports SET status = 'dismissed' WHERE report_id = %s", (report_id,))
        log_event(cur, "report", "report_dismissed", admin_actor(), target_type="report",
                  target_id=report_id, detail=ref)
        report_ids, outcome, message = [report_id], "dismissed", f"Report {ref} dismissed."

    elif action == "resolve":
        cur.execute("UPDATE reports SET status = 'resolved' WHERE report_id = %s", (report_id,))
        log_event(cur, "report", "report_actioned", admin_actor(), target_type="report",
                  target_id=report_id, detail=note or ref)
        report_ids, outcome, message = [report_id], "action_taken", f"Report {ref} marked as actioned."

    else:  # remove
        if target_type == "review":
            cur.execute("SELECT pharmacy_id FROM reviews WHERE review_id = %s", (target_id,))
            row = cur.fetchone()
            cur.execute("UPDATE reviews SET is_deleted = TRUE WHERE review_id = %s", (target_id,))
            log_event(cur, "moderation", "remove_review", admin_actor(),
                      pharmacy_id=row[0] if row else None, target_type="review",
                      target_id=target_id, detail=note or ref)
            message = "Review removed. Reporters have been notified."
        else:
            cur.execute("UPDATE pharmacies SET is_deleted = TRUE WHERE pharmacy_id = %s", (target_id,))
            log_event(cur, "moderation", "remove_pharmacy", admin_actor(), pharmacy_id=target_id,
                      target_type="pharmacy", target_id=target_id, detail=note or ref)
            message = "Pharmacy removed. Reporters have been notified."
        report_ids = close_pending_reports(cur, target_type, target_id)
        outcome = "action_taken"

    if report_ids and note:
        ph = ",".join(["%s"] * len(report_ids))
        cur.execute(f"UPDATE reports SET moderation_note = %s WHERE report_id IN ({ph})",
                    [note] + list(report_ids))
    conn.commit()
    cur.close()
    conn.close()

    email_reporters_of_outcome(report_ids, outcome)
    flash(message)
    return redirect(url_for("admin_moderation"))


@app.route("/admin/pharmacy/<int:pharmacy_id>/verify", methods=["POST"])
@admin_login_required
def admin_verify_pharmacy(pharmacy_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT is_verified FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
    row = cur.fetchone()
    if not row:
        cur.close()
        conn.close()
        abort(404)
    now_verified = 0 if row[0] else 1
    cur.execute("UPDATE pharmacies SET is_verified = %s WHERE pharmacy_id = %s", (now_verified, pharmacy_id))
    log_event(cur, "moderation", "verify_pharmacy" if now_verified else "unverify_pharmacy", admin_actor(),
            pharmacy_id=pharmacy_id, target_type="pharmacy", target_id=pharmacy_id)
    conn.commit()
    cur.close()
    conn.close()
    flash("Pharmacy verification status updated.")
    return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))


@app.route("/admin/pharmacy/<int:pharmacy_id>/reject", methods=["POST"])
@admin_login_required
def admin_reject_pharmacy(pharmacy_id):
    reason = request.form.get("reason", "").strip()[:500]
    if not reason:
        flash("Please write a reason so the owner knows what to fix.")
        return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "UPDATE pharmacies SET is_deleted = TRUE, is_verified = 0, rejection_reason = %s WHERE pharmacy_id = %s",
        (reason, pharmacy_id)
    )
    report_ids = close_pending_reports(cur, "pharmacy", pharmacy_id)
    log_event(cur, "moderation", "reject_pharmacy", admin_actor(),
            pharmacy_id=pharmacy_id, target_type="pharmacy", target_id=pharmacy_id, detail=reason)
    conn.commit()
    cur.close()
    conn.close()
    email_reporters_of_outcome(report_ids, "action_taken")
    flash("Pharmacy rejected. The owner will see your reason and can resubmit.")
    return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))

@app.route("/admin/pharmacy/<int:pharmacy_id>/restore", methods=["POST"])
@admin_login_required
def admin_restore_pharmacy(pharmacy_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "UPDATE pharmacies SET is_deleted = FALSE, rejection_reason = NULL WHERE pharmacy_id = %s",
        (pharmacy_id,)
    )
    log_event(cur, "moderation", "restore_pharmacy", admin_actor(),
            pharmacy_id=pharmacy_id, target_type="pharmacy", target_id=pharmacy_id)
    conn.commit()
    cur.close()
    conn.close()
    flash("Pharmacy restored.")

    return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))


@app.route("/admin/review/<int:review_id>/restore", methods=["POST"])
@admin_login_required
def admin_restore_review(review_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT pharmacy_id FROM reviews WHERE review_id = %s", (review_id,))
    row = cur.fetchone()
    cur.execute("UPDATE reviews SET is_deleted = FALSE WHERE review_id = %s", (review_id,))
    log_event(cur, "moderation", "restore_review", admin_actor(),
            pharmacy_id=row[0] if row else None, target_type="review", target_id=review_id)
    conn.commit()
    cur.close()
    conn.close()
    flash("Review restored.")

    return redirect(safe_next(request.form.get("next"), url_for("admin_dashboard")))


@app.route("/admin/activity")
@admin_login_required
def admin_activity():
    data = query_log(ADMIN_LOG_CATEGORIES)
    return render_template("admin_activity.html", categories=ADMIN_LOG_CATEGORIES, **data)

def get_disputed(pharmacy_id=None):
    """Listings where recent customer answers disagreed with the listed stock status.
    Only answers given after the last listing update count, so updating a listing clears it."""
    sql = """
        SELECT p.pharmacy_id, p.name AS pharmacy_name,
               m.medicine_id, m.name AS medicine_name, m.strength, m.dosage_form,
               pm.stock_qty,
               TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago,
               TIMESTAMPDIFF(MINUTE, MAX(sc.created_at), NOW()) AS last_answer_minutes,
               SUM(sc.was_in_stock <> sc.listed_in_stock) AS mismatches,
               SUM(sc.was_in_stock = 1) AS said_in,
               SUM(sc.was_in_stock = 0) AS said_out,
               COUNT(*) AS answers
        FROM stock_confirmations sc
        JOIN pharmacy_medicines pm ON pm.pharmacy_id = sc.pharmacy_id AND pm.medicine_id = sc.medicine_id
        JOIN pharmacies p ON p.pharmacy_id = sc.pharmacy_id
        JOIN medicines m ON m.medicine_id = sc.medicine_id
        WHERE p.is_deleted = FALSE
          AND sc.created_at >= NOW() - INTERVAL %s DAY
          AND sc.created_at > pm.last_updated
    """
    params = [CONFIRM_WINDOW_DAYS]
    if pharmacy_id:
        sql += " AND sc.pharmacy_id = %s"
        params.append(pharmacy_id)
    sql += """
        GROUP BY p.pharmacy_id, p.name, m.medicine_id, m.name, m.strength, m.dosage_form,
                 pm.stock_qty, pm.last_updated
        HAVING mismatches >= %s
        ORDER BY mismatches DESC
    """
    params.append(DISPUTE_MIN_MISMATCHES)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(sql, params)
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


def get_flagged_pharmacies():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT p.pharmacy_id, p.name, COUNT(*) AS total,
                SUM(sc.was_in_stock <> sc.listed_in_stock) AS wrong
        FROM stock_confirmations sc
        JOIN pharmacies p ON p.pharmacy_id = sc.pharmacy_id
        WHERE p.is_deleted = FALSE AND sc.created_at >= NOW() - INTERVAL %s DAY
        GROUP BY p.pharmacy_id, p.name
        HAVING total >= %s AND wrong / total >= %s
        ORDER BY wrong / total DESC
    """, (FLAG_WINDOW_DAYS, FLAG_MIN_ANSWERS, FLAG_MISMATCH_RATE))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows




@app.route("/admin/disputed")
@admin_login_required
def admin_disputed():
    return redirect(url_for("admin_moderation", tab="disputed"))

@app.route("/forgot-password/<account_type>", methods=["GET", "POST"])
@limiter.limit(LIMIT_RESET, methods=["POST"])
def forgot_password(account_type):
    if account_type not in ACCOUNT_TABLES:
        abort(404)

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        table, id_col = ACCOUNT_TABLES[account_type]

        if valid_email(email):
            conn = get_connection()
            cur = conn.cursor(dictionary=True)
            cur.execute(f"SELECT {id_col} AS account_id FROM {table} WHERE email = %s", (email,))
            account = cur.fetchone()

            if account:
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode()).hexdigest()

                cur.execute(
                    """UPDATE password_resets SET used_at = NOW()
                    WHERE account_type = %s AND account_id = %s AND used_at IS NULL""",
                    (account_type, account["account_id"])
                )
                cur.execute(
                    """INSERT INTO password_resets (account_type, account_id, token_hash, expires_at)
                    VALUES (%s, %s, %s, NOW() + INTERVAL 1 HOUR)""",
                    (account_type, account["account_id"], token_hash)
                )
                conn.commit()

                base = os.environ.get("APP_BASE_URL", "").rstrip("/") or request.host_url.rstrip("/")
                link = base + url_for("reset_password", token=token)
                send_email(
                    email,
                    "Reset your PharmaFind password",
                    "Someone asked to reset the password for your PharmaFind account.\n\n"
                    f"Open this link within 1 hour to choose a new password:\n{link}\n\n"
                    "If you didn't ask for this, you can ignore this email."
                )

            cur.close()
            conn.close()

        flash("If that email is registered, we've sent a reset link. It expires in 1 hour.")
        return redirect(url_for(LOGIN_ENDPOINTS[account_type]))

    template = "admin_forgot_password.html" if account_type == "admin" else "forgot_password.html"
    return render_template(template, account_type=account_type)

@app.route("/verify-email/<token>")
@limiter.limit(LIMIT_VERIFY)
def verify_email(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT account_type, account_id, purpose, new_email FROM email_verifications
            WHERE token_hash = %s AND used_at IS NULL AND expires_at > NOW()""",
        (token_hash,)
    )
    row = cur.fetchone()

    if not row or row["account_type"] not in VERIFY_ACCOUNTS:
        cur.close()
        conn.close()
        flash("That confirmation link is invalid or has expired.")
        return redirect(url_for("index"))

    table, id_col = ACCOUNT_TABLES[row["account_type"]]
    actor = (row["account_type"], row["account_id"], None)
    message = "Email confirmed."
    try:
        if row["purpose"] == "email_change" and row["new_email"]:
            cur.execute(
                f"UPDATE {table} SET email = %s, email_verified_at = NOW() WHERE {id_col} = %s",
                (row["new_email"], row["account_id"])
            )
            log_event(cur, "account", "email_changed", actor, detail=row["new_email"])
            message = "Your login email has been updated and confirmed."
        else:
            # Signup link: only counts if the account still uses the address it was sent to.
            cur.execute(
                f"""UPDATE {table} SET email_verified_at = NOW()
                    WHERE {id_col} = %s AND (%s IS NULL OR email = %s)""",
                (row["account_id"], row["new_email"], row["new_email"])
            )
            if cur.rowcount:
                log_event(cur, "account", "email_verified", actor, detail=row["new_email"])
                message = "Email confirmed. Thank you!"
            else:
                message = "That link is for an email address that is no longer on your account."
        cur.execute("UPDATE email_verifications SET used_at = NOW() WHERE token_hash = %s", (token_hash,))
        conn.commit()
    except mysql.connector.IntegrityError:
        conn.rollback()
        message = "That email is now used by another account, so it wasn't changed."
    finally:
        cur.close()
        conn.close()

    if row["account_type"] == "staff":
        email_staff_if_fully_verified(row["account_id"])

    flash(message)
    return redirect(url_for("index"))

@app.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit(LIMIT_RESET, methods=["POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT reset_id, account_type, account_id FROM password_resets
           WHERE token_hash = %s AND used_at IS NULL AND expires_at > NOW()""",
        (token_hash,)
    )
    reset = cur.fetchone()

    if not reset:
        cur.close()
        conn.close()
        flash("That reset link is invalid or has expired. Please request a new one.")
        return redirect(url_for("index"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = password_error(password)
        if not error and password != confirm:
            error = "The two passwords don't match."
        if error:
            flash(error)
            cur.close()
            conn.close()
            return render_template("reset_password.html")


        table, id_col = ACCOUNT_TABLES[reset["account_type"]]
        cur.execute(
            f"UPDATE {table} SET password_hash = %s, session_version = session_version + 1 WHERE {id_col} = %s",
            (generate_password_hash(password), reset["account_id"])
        )
        cur.execute("UPDATE password_resets SET used_at = NOW() WHERE reset_id = %s", (reset["reset_id"],))
        conn.commit()
        cur.close()
        conn.close()

        flash("Password updated. You can log in now.")
        return redirect(url_for(LOGIN_ENDPOINTS[reset["account_type"]]))

    cur.close()
    conn.close()
    return render_template("reset_password.html")


# ===== staff workspace routes (merged from staff_routes_patch.py) =====

STALE_DAYS = 30            # a listing not touched for this long shows under "Needs Attention"
INVENTORY_PER_PAGE = 10


# ---------- small helpers ----------

@app.template_filter("stamp")
def stamp(dt):
    """datetime -> 'Today 9:40 AM' / 'Oct 27, 9:00 AM'."""
    if not dt:
        return ""
    t = dt.strftime("%I:%M %p").lstrip("0")
    if dt.date() == datetime.now().date():
        return f"Today {t}"
    return f"{dt.strftime('%b %d')}, {t}"


@app.context_processor
def inject_staff_shell():
    """Gives staff_base.html a lazy staff_shell() so the queries only run on staff pages."""
    def staff_shell():
        if "staff_id" not in session:
            return None
        cached = g.get("staff_shell_data")
        if cached is not None:
            return cached
        pharmacy_id = session.get("staff_pharmacy_id")
        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT name, address, is_verified FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
        ph = cur.fetchone() or {}
        pending = 0
        if session.get("staff_role") == "owner":
            cur.execute("SELECT COUNT(*) AS n FROM pharmacy_users WHERE pharmacy_id = %s AND status = 'pending'",
                        (pharmacy_id,))
            pending = cur.fetchone()["n"]
        cur.close()
        conn.close()
        disputed = len(get_disputed(pharmacy_id))
        data = {"name": ph.get("name", ""), "address": ph.get("address", ""),
                "is_verified": bool(ph.get("is_verified")), "pending": pending,
                "disputed": disputed, "alerts": pending + disputed}
        g.staff_shell_data = data
        return data
    return {"staff_shell": staff_shell}


# ---------- dashboard ----------

@app.route("/staff/dashboard")
@staff_login_required
def staff_dashboard():
    pharmacy_id = session["staff_pharmacy_id"]
    is_owner = session.get("staff_role") == "owner"
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    if not pharmacy:
        cur.execute(
            "SELECT 1 AS rejected FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = TRUE AND rejection_reason IS NOT NULL",
            (pharmacy_id,)
        )
        was_rejected = cur.fetchone()
        cur.close()
        conn.close()
        if was_rejected and is_owner:
            return redirect(url_for("staff_rejected"))
        clear_staff_session()
        flash("Your pharmacy is no longer registered on PharmaFind.")
        return redirect(url_for("staff_login"))

    cur.execute("""SELECT COUNT(*) AS listed,
                          COALESCE(SUM(stock_qty > 0), 0) AS in_stock,
                          COALESCE(SUM(stock_qty <= 0), 0) AS out_stock
                   FROM pharmacy_medicines WHERE pharmacy_id = %s""", (pharmacy_id,))
    stats = {k: int(v) for k, v in cur.fetchone().items()}

    cur.execute("SELECT COUNT(*) AS n, AVG(rating) AS avg FROM reviews WHERE pharmacy_id = %s AND is_deleted = FALSE",
                (pharmacy_id,))
    rv = cur.fetchone()
    rating_count = rv["n"]
    rating_avg = round(float(rv["avg"]), 1) if rv["avg"] is not None else None

    cur.execute("""
        SELECT m.medicine_id, m.name, pm.stock_qty
        FROM pharmacy_medicines pm JOIN medicines m ON m.medicine_id = pm.medicine_id
        WHERE pm.pharmacy_id = %s AND (pm.stock_qty <= 0 OR pm.last_updated < NOW() - INTERVAL %s DAY)
        ORDER BY (pm.stock_qty <= 0) DESC, pm.last_updated ASC
        LIMIT 8
    """, (pharmacy_id, STALE_DAYS))
    needs = cur.fetchall()

    staff_summary = None
    if is_owner:
        cur.execute("""SELECT username, status FROM pharmacy_users
                       WHERE pharmacy_id = %s AND role = 'staff' AND status IN ('approved', 'pending')
                       ORDER BY username""", (pharmacy_id,))
        people = cur.fetchall()
        staff_summary = {"approved": sum(1 for p in people if p["status"] == "approved"),
                         "pending": [p["username"] for p in people if p["status"] == "pending"]}

    cur.execute("""SELECT category, action, actor_name, detail, created_at FROM activity_log
                   WHERE pharmacy_id = %s ORDER BY created_at DESC, log_id DESC LIMIT 6""", (pharmacy_id,))
    log_rows = cur.fetchall()
    cur.close()
    conn.close()

    disputed = get_disputed(pharmacy_id)
    attention = [{"name": d["medicine_name"], "reason": "Customers reported different stock",
                  "label": "Review", "href": url_for("staff_disputed")} for d in disputed[:3]]
    disputed_ids = {d["medicine_id"] for d in disputed}
    for n in needs:
        if n["medicine_id"] in disputed_ids:
            continue
        attention.append({
            "name": n["name"],
            "reason": "Marked out of stock" if n["stock_qty"] <= 0 else "Not updated in a while",
            "label": "Update",
            "href": url_for("staff_inventory", q=n["name"]),
        })
    attention = attention[:5]

    activity = []
    for r in log_rows:
        detail = r["detail"] or ""
        # inventory rows look like "Biogesic: stock 120 → 100"
        target, sep, rest = detail.partition(": ")
        if not sep:
            target, rest = "", detail
        activity.append({
            "title": f"{r['category'].capitalize()} · {r['action'].replace('_', ' ').capitalize()}",
            "target": target,
            "detail": strip_price(rest),
            "actor": r["actor_name"] or "—",
            "when": stamp(r["created_at"]),
        })

    checks = [("contact number", bool(pharmacy["contact_number"])),
              ("address", bool(pharmacy["address"])),
              ("opening hours", pharmacy["opening_time"] is not None),
              ("description", bool((pharmacy["description"] or "").strip())),
              ("cover image", bool(pharmacy["cover"]))]
    essentials = {"ready": sum(1 for _, ok in checks if ok), "total": len(checks),
                  "missing": [label for label, ok in checks if not ok]}

    return render_template(
        "staff_dashboard.html",
        pharmacy=pharmacy, is_owner=is_owner, stats=stats,
        disputed_count=len(disputed), rating_avg=rating_avg, rating_count=rating_count,
        attention=attention, staff_summary=staff_summary, activity=activity, essentials=essentials,
    )


# ---------- inventory ----------

@app.route("/staff/inventory")
@staff_login_required
def staff_inventory():
    pharmacy_id = session["staff_pharmacy_id"]
    form_state = session.pop("inv_form", None)
    if form_state and form_state.get("mode") == "edit" and form_state.get("medicine_id"):
        form_state["action"] = url_for("update_medicine_listing", pharmacy_id=pharmacy_id,
                                        medicine_id=form_state["medicine_id"])
        form_state["id"] = "PF-%03d" % form_state["medicine_id"]
    status = request.args.get("status") or request.args.get("tab", "")   # old ?tab= links still work
    if status not in ("in", "out", "disputed"):
        status = ""
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "")
    if category not in ("otc", "rx"):
        category = ""
    page = max(request.args.get("page", 1, type=int), 1)

    disputed_ids = {d["medicine_id"] for d in get_disputed(pharmacy_id)}

    where, params = ["pm.pharmacy_id = %s"], [pharmacy_id]
    for w in term_words(q):
        where.append("(m.name LIKE %s OR m.generic_name LIKE %s)")
        params += [like_pattern(w)] * 2
    if category:
        where.append("m.is_prescription = %s")
        params.append(category == "rx")
    if status == "out":
        where.append("pm.stock_qty <= 0")
    elif status == "in":
        where.append("pm.stock_qty > 0")
        if disputed_ids:
            where.append("m.medicine_id NOT IN (" + ",".join(["%s"] * len(disputed_ids)) + ")")
            params += list(disputed_ids)
    elif status == "disputed":
        if disputed_ids:
            where.append("m.medicine_id IN (" + ",".join(["%s"] * len(disputed_ids)) + ")")
            params += list(disputed_ids)
        else:
            where.append("1 = 0")
    base = ("FROM pharmacy_medicines pm JOIN medicines m ON m.medicine_id = pm.medicine_id WHERE "
            + " AND ".join(where))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT name FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
    pharmacy_name = (cur.fetchone() or {}).get("name", "")

    cur.execute("""SELECT COUNT(*) AS total, COALESCE(SUM(stock_qty <= 0), 0) AS out_n
                   FROM pharmacy_medicines WHERE pharmacy_id = %s""", (pharmacy_id,))
    c = cur.fetchone()
    counts = {"total": c["total"], "out": int(c["out_n"]), "disputed": len(disputed_ids)}

    cur.execute("SELECT COUNT(*) AS n " + base, params)
    total = cur.fetchone()["n"]
    pages = max(1, math.ceil(total / INVENTORY_PER_PAGE))
    page = min(page, pages)

    cur.execute(
        """SELECT m.medicine_id, m.name, m.generic_name, m.strength, m.dosage_form, m.is_prescription,
                pm.stock_qty, pm.last_updated,
                (SELECT COUNT(*) FROM pharmacy_medicines x
                    WHERE x.medicine_id = m.medicine_id AND x.pharmacy_id <> pm.pharmacy_id) AS other_listings """
        + base + " ORDER BY m.name, m.strength LIMIT %s OFFSET %s",
        params + [INVENTORY_PER_PAGE, (page - 1) * INVENTORY_PER_PAGE]
    )
    rows = cur.fetchall()
    for r in rows:
        r["status"] = ("Disputed" if r["medicine_id"] in disputed_ids
                       else "In stock" if r["stock_qty"] > 0 else "Out of stock")

    cur.execute("""SELECT medicine_id, name FROM medicines
                   WHERE medicine_id NOT IN (SELECT medicine_id FROM pharmacy_medicines WHERE pharmacy_id = %s)
                   ORDER BY name LIMIT 500""", (pharmacy_id,))
    unlisted_medicines = cur.fetchall()
    cur.close()
    conn.close()

    first = (page - 1) * INVENTORY_PER_PAGE + 1
    return render_template(
        "staff_inventory.html",
        pharmacy_id=pharmacy_id, pharmacy_name=pharmacy_name, rows=rows, counts=counts, status=status,
        f={"q": q, "category": category}, unlisted_medicines=unlisted_medicines,
        total=total, page=page, pages=pages,
        range_start=first if rows else 0, range_end=first + len(rows) - 1,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page < pages else None,
        page_links=page_links(page, pages),
        form_state=form_state, dosage_forms=list(DOSAGE_FORMS),
    )

@app.route("/staff/inventory/add", methods=["POST"])
@staff_login_required
def staff_inventory_add():
    pharmacy_id = session["staff_pharmacy_id"]
    v, errors = validate_medicine_form(request.form)
    if errors:
        return inventory_form_error("add", v, errors)

    label = med_label(v["medicine_name"], v["strength"])
    already = {"medicine_name": "That medicine is already in your inventory."}
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT medicine_id FROM medicines
                       WHERE name = %s AND strength = %s AND dosage_form = %s LIMIT 1""",
                    (v["medicine_name"], v["strength"], v["dosage_form"]))
        existing = cur.fetchone()
        if existing:
            medicine_id = existing["medicine_id"]
            cur.execute("SELECT 1 FROM pharmacy_medicines WHERE pharmacy_id = %s AND medicine_id = %s",
                        (pharmacy_id, medicine_id))
            if cur.fetchone():
                return inventory_form_error("add", v, already)
        else:
            cur.execute(
                """INSERT INTO medicines (name, generic_name, strength, dosage_form, is_prescription)
                   VALUES (%s, %s, %s, %s, %s)""",
                (v["medicine_name"], v["generic_name"] or None, v["strength"], v["dosage_form"],
                 v["category"] == "rx")
            )
            medicine_id = cur.lastrowid
        cur.execute(
            "INSERT INTO pharmacy_medicines (pharmacy_id, medicine_id, stock_qty) VALUES (%s, %s, %s)",
            (pharmacy_id, medicine_id, v["_stock"])
        )
        log_event(cur, "inventory", "listing_added", staff_actor(), pharmacy_id=pharmacy_id,
                  target_type="medicine", target_id=medicine_id,
                  detail=f"{label}: stock {v['_stock']}")
        conn.commit()
    except mysql.connector.IntegrityError:
        conn.rollback()
        return inventory_form_error("add", v, already)
    finally:
        cur.close()
        conn.close()
    notify("info", f"{label} has been added to the inventory.")
    return redirect(url_for("staff_inventory"))

@app.route("/staff/inventory/remove/<int:medicine_id>", methods=["POST"])
@staff_login_required
def staff_inventory_remove(medicine_id):
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT name FROM medicines WHERE medicine_id = %s", (medicine_id,))
    med = cur.fetchone()
    cur.execute("DELETE FROM pharmacy_medicines WHERE pharmacy_id = %s AND medicine_id = %s",
                (pharmacy_id, medicine_id))
    removed = cur.rowcount
    if removed:
        log_event(cur, "inventory", "listing_removed", staff_actor(), pharmacy_id=pharmacy_id,
                  target_type="medicine", target_id=medicine_id, detail=med["name"] if med else None)
    conn.commit()
    cur.close()
    conn.close()
    if removed and med:
        notify("error", "Medicine removed", f"{med['name']} no longer appears in this pharmacy's inventory.")
    else:
        notify("info", "That medicine was already removed.")
    return redirect_back("staff_inventory")

@app.route("/pharmacy/<int:pharmacy_id>/medicine/<int:medicine_id>/update", methods=["POST"])
@staff_login_required
def update_medicine_listing(pharmacy_id, medicine_id):
    if session["staff_pharmacy_id"] != pharmacy_id:
        notify("error", "You can only update listings for your own pharmacy.")
        return redirect(url_for("staff_dashboard"))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """SELECT pm.stock_qty, m.name, m.generic_name, m.strength, m.dosage_form, m.is_prescription,
                      (SELECT COUNT(*) FROM pharmacy_medicines x
                        WHERE x.medicine_id = m.medicine_id AND x.pharmacy_id <> pm.pharmacy_id) AS others
               FROM pharmacy_medicines pm JOIN medicines m ON pm.medicine_id = m.medicine_id
               WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s""",
            (pharmacy_id, medicine_id)
        )
        current = cur.fetchone()
        if not current:
            notify("error", "That medicine isn't listed at this pharmacy.")
            return redirect_back("staff_inventory")

        # Name, strength, form and category live in the shared catalog. If another pharmacy lists
        # this medicine too, they stay locked and only this pharmacy's stock changes.
        locked = current["others"] > 0
        form = request.form.to_dict()
        if locked:
            form.update(medicine_name=current["name"], generic_name=current["generic_name"] or "",
                        strength=current["strength"], dosage_form=current["dosage_form"],
                        category="rx" if current["is_prescription"] else "otc")
        v, errors = validate_medicine_form(form, allow_unset_form=(current["dosage_form"] == ""))
        old_label = med_label(current["name"], current["strength"])
        if errors:
            return inventory_form_error("edit", v, errors, medicine_id, old_label, locked)

        catalog_changed = (
            v["medicine_name"], v["generic_name"], v["strength"], v["dosage_form"], v["category"] == "rx"
        ) != (
            current["name"], current["generic_name"] or "", current["strength"], current["dosage_form"],
            bool(current["is_prescription"])
        )
        if catalog_changed:
            try:
                cur.execute(
                    """UPDATE medicines SET name = %s, generic_name = %s, strength = %s,
                              dosage_form = %s, is_prescription = %s WHERE medicine_id = %s""",
                    (v["medicine_name"], v["generic_name"] or None, v["strength"], v["dosage_form"],
                     v["category"] == "rx", medicine_id)
                )
            except mysql.connector.IntegrityError:
                conn.rollback()
                return inventory_form_error(
                    "edit", v,
                    {"medicine_name": "Another medicine already has this name, strength and dosage form."},
                    medicine_id, old_label, locked)

        old_stock_qty = current["stock_qty"]
        new_stock_qty = v["_stock"]
        cur.execute(
            "UPDATE pharmacy_medicines SET stock_qty = %s WHERE pharmacy_id = %s AND medicine_id = %s",
            (new_stock_qty, pharmacy_id, medicine_id)
        )
        listing_changed = old_stock_qty != new_stock_qty
        if listing_changed or catalog_changed:
            detail = f"{med_label(v['medicine_name'], v['strength'])}: stock {old_stock_qty} → {new_stock_qty}"
            if catalog_changed:
                detail += "; details edited"
            log_event(cur, "inventory", "listing_updated", staff_actor(), pharmacy_id=pharmacy_id,
                      target_type="medicine", target_id=medicine_id, detail=detail)
        conn.commit()
    finally:
        cur.close()
        conn.close()

    if listing_changed:
        threading.Thread(
            target=_notify_safely,
            args=(pharmacy_id, medicine_id, old_stock_qty, new_stock_qty),
            daemon=True
        ).start()

    label = med_label(v["medicine_name"], v["strength"])
    if listing_changed or catalog_changed:
        notify("success", "Changes saved", f"{label}: stock {new_stock_qty}.")
    else:
        notify("info", "No changes to save", f"{label} was already up to date.")
    return redirect_back("staff_inventory")

# ---------- disputed listings ----------

@app.route("/staff/disputed")
@staff_login_required
def staff_disputed():
    return render_template("disputed.html", rows=get_disputed(session["staff_pharmacy_id"]),
                           days=CONFIRM_WINDOW_DAYS, dispute_min=DISPUTE_MIN_MISMATCHES,
                           max_stock=MAX_STOCK)


@app.route("/staff/disputed/<int:medicine_id>/resolve", methods=["POST"])
@staff_login_required
def staff_dispute_resolve(medicine_id):
    """'Listing is correct' = staff checked the shelf and the listing is right as it is.
    Touching last_updated makes the older customer answers stop counting."""
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT m.name, m.strength FROM pharmacy_medicines pm
                       JOIN medicines m ON m.medicine_id = pm.medicine_id
                       WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s""", (pharmacy_id, medicine_id))
        row = cur.fetchone()
        if not row:
            notify("error", "That medicine isn't listed at your pharmacy.")
        else:
            label = med_label(row["name"], row["strength"])
            cur.execute("UPDATE pharmacy_medicines SET last_updated = NOW() WHERE pharmacy_id = %s AND medicine_id = %s",
                        (pharmacy_id, medicine_id))
            log_event(cur, "inventory", "dispute_resolved", staff_actor(), pharmacy_id=pharmacy_id,
                      target_type="medicine", target_id=medicine_id, detail=label)
            conn.commit()
            notify("success", "Dispute cleared", f"{label} was checked and is correct as listed.")
    finally:
        cur.close()
        conn.close()
    return redirect(url_for("staff_disputed"))


@app.route("/staff/disputed/<int:medicine_id>/update", methods=["POST"])
@staff_login_required
def staff_dispute_update(medicine_id):
    """'Update inventory & clear dispute' = staff counted the shelf and corrected the stock.
    last_updated is always touched, so the dispute clears even if the numbers turn out to be the same."""
    pharmacy_id = session["staff_pharmacy_id"]

    try:
        stock = int((request.form.get("stock_qty") or "").strip())
    except ValueError:
        stock = None
    problems = []
    if stock is None or stock < 0 or stock > MAX_STOCK:
        problems.append(f"Stock must be a whole number from 0 to {MAX_STOCK:,}.")
    if problems:
        notify("error", "Couldn't update the listing", " ".join(problems))
        return redirect(url_for("staff_disputed"))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("""SELECT pm.stock_qty, m.name, m.strength
                       FROM pharmacy_medicines pm JOIN medicines m ON m.medicine_id = pm.medicine_id
                       WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s""", (pharmacy_id, medicine_id))
        row = cur.fetchone()
        if not row:
            notify("error", "That medicine isn't listed at your pharmacy.")
            return redirect(url_for("staff_disputed"))
        old_stock = row["stock_qty"]
        label = med_label(row["name"], row["strength"])
        cur.execute("""UPDATE pharmacy_medicines SET stock_qty = %s, last_updated = NOW()
                       WHERE pharmacy_id = %s AND medicine_id = %s""",
                    (stock, pharmacy_id, medicine_id))
        log_event(cur, "inventory", "dispute_updated", staff_actor(), pharmacy_id=pharmacy_id,
                  target_type="medicine", target_id=medicine_id,
                  detail=f"{label}: stock {old_stock} → {stock}")
        conn.commit()
    finally:
        cur.close()
        conn.close()

    changed = old_stock != stock
    if changed:
        threading.Thread(
            target=_notify_safely,
            args=(pharmacy_id, medicine_id, old_stock, stock),
            daemon=True
        ).start()
        notify("success", "Inventory updated, dispute cleared", f"{label}: stock {stock}.")
    else:
        notify("success", "Dispute cleared", f"{label} was confirmed at {stock} units.")
    return redirect(url_for("staff_disputed"))


# ---------- reviews ----------

REVIEWS_PER_PAGE = 10
REPLY_MAX = 1000
REVIEW_TABS = ("all", "unanswered", "replied")
NO_REPLY = "(r.reply_text IS NULL OR r.reply_text = '')"


def long_date(dt):
    """October 4, 2026 (no leading zero, works on Windows too)."""
    return f"{dt:%B} {dt.day}, {dt.year}" if dt else ""


def long_datetime_pht(dt):
    """October 27, 2026 · 10:15 AM PHT"""
    if not dt:
        return ""
    return f"{long_date(dt)} · {dt:%I:%M %p}".replace(" · 0", " · ") + " PHT"


@app.route("/staff/reviews")
@staff_login_required
def staff_reviews():
    pharmacy_id = session["staff_pharmacy_id"]
    tab = request.args.get("tab", "all")
    if tab not in REVIEW_TABS:
        tab = "all"
    page = max(request.args.get("page", 1, type=int), 1)
    open_reply = request.args.get("reply", type=int)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT name, address FROM pharmacies WHERE pharmacy_id = %s", (pharmacy_id,))
    pharmacy = cur.fetchone() or {"name": "", "address": ""}

    cur.execute(
        f"""SELECT COUNT(*) AS total,
                   COALESCE(SUM({NO_REPLY}), 0) AS unanswered
            FROM reviews r
            WHERE r.pharmacy_id = %s AND r.is_deleted = FALSE""",
        (pharmacy_id,)
    )
    c = cur.fetchone()
    counts = {"all": c["total"], "unanswered": int(c["unanswered"])}
    counts["replied"] = counts["all"] - counts["unanswered"]

    total = counts[tab]
    pages = max(1, math.ceil(total / REVIEWS_PER_PAGE))
    page = min(page, pages)

    where = ""
    if tab == "unanswered":
        where = f" AND {NO_REPLY}"
    elif tab == "replied":
        where = f" AND NOT {NO_REPLY}"

    cur.execute(
        f"""SELECT r.review_id, r.rating, r.comment, r.created_at, r.reply_text, r.replied_at,
                   c.full_name, c.email,
                   u.prc_full_name, u.username AS replier_username, u.role AS replier_role,
                   (SELECT COUNT(*) FROM reports x
                      JOIN pharmacy_users xu ON xu.user_id = x.staff_user_id
                      WHERE x.target_type = 'review' AND x.target_id = r.review_id
                        AND xu.pharmacy_id = r.pharmacy_id) AS pharmacy_reported
            FROM reviews r
            JOIN customers c ON c.customer_id = r.customer_id
            LEFT JOIN pharmacy_users u ON u.user_id = r.replied_by
            WHERE r.pharmacy_id = %s AND r.is_deleted = FALSE{where}
            ORDER BY r.created_at DESC, r.review_id DESC
            LIMIT %s OFFSET %s""",
        (pharmacy_id, REVIEWS_PER_PAGE, (page - 1) * REVIEWS_PER_PAGE)
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()

    for r in rows:
        r["author"] = first_name_initial(r["full_name"], r["email"])
        r["first_name"] = (r["full_name"] or "").split(" ")[0] or r["author"]
        r["has_reply"] = bool(r["reply_text"])
        r["created_label"] = long_date(r["created_at"])
        r["replied_label"] = long_datetime_pht(r["replied_at"])
        r["replied_name"] = r["prc_full_name"] or r["replier_username"] or "Pharmacy team"
        r["replied_role"] = ("Pharmacy owner" if r["replier_role"] == "owner"
                             else "Pharmacy staff" if r["replier_role"] else "Pharmacy team")

    return render_template(
        "staff_reviews.html",
        reviews=rows, counts=counts, tab=tab, pharmacy=pharmacy, open_reply=open_reply,
        total=total, page=page, pages=pages,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page < pages else None,
        page_links=page_links(page, pages),
    )


@app.route("/staff/review/<int:review_id>/reply", methods=["POST"])
@limiter.limit(LIMIT_REVIEW)
@staff_login_required
def staff_review_reply(review_id):
    pharmacy_id = session["staff_pharmacy_id"]
    # The workspace Reviews page sends ?next=; the public pharmacy page doesn't and keeps the
    # old behaviour (flash message, empty reply removes it).
    workspace = request.form.get("next") is not None
    back = safe_next(request.form.get("next"), url_for("pharmacy_detail", pharmacy_id=pharmacy_id))
    text = request.form.get("reply", "").strip()[:REPLY_MAX]
    removing = request.form.get("action") == "remove" or (not text and not workspace)

    def done(kind, title, body=""):
        if workspace:
            notify(kind, title, body)
        else:
            flash(title if not body else f"{title} {body}")
        return redirect(back)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT r.reply_text, c.full_name, c.email
           FROM reviews r JOIN customers c ON c.customer_id = r.customer_id
           WHERE r.review_id = %s AND r.pharmacy_id = %s AND r.is_deleted = FALSE""",
        (review_id, pharmacy_id)
    )
    review = cur.fetchone()
    if not review:
        cur.close()
        conn.close()
        return done("error", "Couldn't update that reply", "That review is no longer available.")

    first = (review["full_name"] or "").split(" ")[0] or first_name_initial(review["full_name"], review["email"])
    had_reply = bool(review["reply_text"])

    if not text and not removing:
        cur.close()
        conn.close()
        notify("error", "Reply can't be empty", "Write your reply before publishing.")
        sep = "&" if "?" in back else "?"
        return redirect(f"{back}{sep}reply={review_id}")

    if removing and not had_reply:
        cur.close()
        conn.close()
        return done("error", "Nothing to remove", "This review doesn't have a reply.")

    if removing:
        cur.execute(
            """UPDATE reviews SET reply_text = NULL, replied_at = NULL, replied_by = NULL
               WHERE review_id = %s AND pharmacy_id = %s""",
            (review_id, pharmacy_id)
        )
    else:
        cur.execute(
            """UPDATE reviews SET reply_text = %s, replied_at = NOW(), replied_by = %s
               WHERE review_id = %s AND pharmacy_id = %s AND is_deleted = FALSE""",
            (text, session["staff_id"], review_id, pharmacy_id)
        )
    changed = cur.rowcount
    if changed:
        log_event(cur, "review", "reply_removed" if removing else "reply_posted", staff_actor(),
                  pharmacy_id=pharmacy_id, target_type="review", target_id=review_id,
                  detail="edited" if (had_reply and not removing) else None)
    conn.commit()
    cur.close()
    conn.close()

    if not changed:
        return done("error", "Couldn't update that reply", "Please try again.")
    if removing:
        return done("success", "Reply removed", f"Your response to {first}'s review is no longer public.")
    if had_reply:
        return done("success", "Reply updated", f"Your response below {first}'s review has been updated.")
    return done("success", "Reply published", f"Your response is now visible below {first}'s review.")


# ---------- pharmacy profile (owner edits, staff can look) ----------

@app.route("/staff/pharmacy", methods=["GET", "POST"])
@staff_login_required
def staff_pharmacy_edit():
    pharmacy_id = session["staff_pharmacy_id"]
    is_owner = session.get("staff_role") == "owner"
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    if not pharmacy:
        cur.close()
        conn.close()
        return redirect(url_for("staff_dashboard"))

    if request.method == "POST":
        if not is_owner:
            cur.close()
            conn.close()
            flash("Only the pharmacy owner can edit the pharmacy profile.")
            return redirect(url_for("staff_pharmacy_edit"))

        description = request.form.get("description", "").strip()[:1000]
        contact_number = request.form.get("contact_number", "").strip()[:30]
        pharmacy_email = request.form.get("pharmacy_email", "").strip().lower()
        is_24h = request.form.get("is_24h") == "on"
        opening_time = parse_clock(request.form.get("opening_time", ""))
        closing_time = parse_clock(request.form.get("closing_time", ""))
        if is_24h:
            opening_time = closing_time = "00:00:00"
        days_open = parse_days(request.form.getlist("days_open"))
        lat_val = to_float(request.form.get("latitude", "").strip())
        lng_val = to_float(request.form.get("longitude", "").strip())
        payments = ",".join(k for k in PAYMENT_LABELS if k in request.form.getlist("payment"))

        error = None
        if not contact_number:
            error = "Please enter the pharmacy's contact number."
        elif not pharmacy_email or not valid_email(pharmacy_email):
            error = "Please enter a valid business email address."
        elif not days_open:
            error = "Choose at least one day your pharmacy is open."
        elif opening_time is None or closing_time is None:
            error = "Enter your opening and closing times, or tick Open 24 hours."
        elif (lat_val is None or lng_val is None
              or not (-90 <= lat_val <= 90 and -180 <= lng_val <= 180)):
            error = "Please place a pin on the map for your pharmacy's location."

        logo, cover = pharmacy["logo"], pharmacy["cover"]
        old_files, new_files = [], []
        if not error:
            try:
                for field, side, current in (("logo", 400, logo), ("cover", 1600, cover)):
                    upload = request.files.get(field)
                    new_name = save_public_image(upload, side) if upload and upload.filename else None
                    if new_name:
                        new_files.append(new_name)
                        old_files.append(current)
                        current = new_name
                    elif request.form.get("remove_" + field) and current:
                        old_files.append(current)
                        current = None
                    if field == "logo":
                        logo = current
                    else:
                        cover = current
            except ValueError as exc:
                error = str(exc)

        if error:
            for name in new_files:
                delete_public_image(name)
            cur.close()
            conn.close()
            flash(error)
            return redirect(url_for("staff_pharmacy_edit"))

        cur.execute(
            """UPDATE pharmacies SET description = %s, contact_number = %s, email = %s,
                   opening_time = %s, closing_time = %s, is_24h = %s, days_open = %s,
                   latitude = %s, longitude = %s, has_delivery = %s, senior_discount = %s,
                   pwd_discount = %s, payment_methods = %s, logo = %s, cover = %s
               WHERE pharmacy_id = %s""",
            (description or None, contact_number or None, pharmacy_email or None,
             opening_time, closing_time, is_24h, days_open,
             lat_val, lng_val, request.form.get("has_delivery") == "on",
             request.form.get("senior_discount") == "on", request.form.get("pwd_discount") == "on",
             payments or None, logo, cover, pharmacy_id)
        )
        log_event(cur, "pharmacy", "profile_updated", staff_actor(), pharmacy_id=pharmacy_id,
                  target_type="pharmacy", target_id=pharmacy_id)
        conn.commit()
        cur.close()
        conn.close()
        for name in old_files:
            delete_public_image(name)
        flash("Pharmacy profile saved.")
        return redirect(url_for("staff_pharmacy_edit"))

    cur.execute("SELECT photo_id, filename FROM pharmacy_photos WHERE pharmacy_id = %s ORDER BY photo_id",
                (pharmacy_id,))
    photos = cur.fetchall()
    cur.close()
    conn.close()

    return render_template(
        "staff_pharmacy_edit.html",
        pharmacy=pharmacy, is_owner=is_owner, photos=photos, max_photos=MAX_GALLERY_PHOTOS,
        payment_labels=PAYMENT_LABELS,
        selected_payments={k for k in (pharmacy["payment_methods"] or "").split(",") if k},
        day_codes=DAY_CODES, day_names=DAY_NAMES, picked=days_set(pharmacy["days_open"]),
    )

STAFF_REPORT_REASONS = ("Spam", "Offensive content", "Fake review", "Other")


def reporter_label(r):
    """Who filed a report, for the admin pages: the customer's short name, or the pharmacy
    staff member's name and pharmacy. r is a row that has report_id, full_name and email."""
    if r.get("full_name") or r.get("email"):
        return short_name(r["full_name"], r["email"])
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        """SELECT u.prc_full_name, u.username, u.role, p.name AS pharmacy_name
           FROM reports rp
           JOIN pharmacy_users u ON u.user_id = rp.staff_user_id
           JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
           WHERE rp.report_id = %s""",
        (r["report_id"],)
    )
    row = cur.fetchone()
    cur.close()
    conn.close()
    if not row:
        return "Someone"
    who = row["prc_full_name"] or row["username"]
    return f"{who}, {row['pharmacy_name']} ({row['role']})"


@app.route("/staff/review/<int:review_id>/report", methods=["POST"])
@limiter.limit(LIMIT_REPORT)
@staff_login_required
def staff_report_review(review_id):
    """A pharmacy owner or staff member reports a review of their own pharmacy to the admins."""
    pharmacy_id = session["staff_pharmacy_id"]
    back = safe_next(request.form.get("next"), url_for("staff_reviews"))
    reason = request.form.get("reason", "").strip()
    comment = request.form.get("comment", "").strip()[:1000]

    if reason not in STAFF_REPORT_REASONS:
        notify("error", "Choose a reason", "Pick why you are reporting this review.")
        return redirect(back)

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT review_id FROM reviews WHERE review_id = %s AND pharmacy_id = %s AND is_deleted = FALSE",
        (review_id, pharmacy_id)
    )
    if not cur.fetchone():
        cur.close()
        conn.close()
        notify("error", "Couldn't report that review", "That review is no longer available.")
        return redirect(back)

    # One report per review for the whole pharmacy, so two staff members don't file duplicates.
    cur.execute(
        """SELECT COUNT(*) FROM reports rp
           JOIN pharmacy_users u ON u.user_id = rp.staff_user_id
           WHERE rp.target_type = 'review' AND rp.target_id = %s AND u.pharmacy_id = %s""",
        (review_id, pharmacy_id)
    )
    if cur.fetchone()[0]:
        cur.close()
        conn.close()
        notify("info", "Already reported", "Our team will review this review.")
        return redirect(back)

    try:
        cur.execute(
            """INSERT INTO reports (staff_user_id, target_type, target_id, reason, comment)
               VALUES (%s, 'review', %s, %s, %s)""",
            (session["staff_id"], review_id, reason, comment or None)
        )
        report_id = cur.lastrowid
        log_event(cur, "report", "review_reported", staff_actor(),
                  pharmacy_id=pharmacy_id, target_type="review", target_id=review_id,
                  detail=f"{report_reference(report_id)}: {reason}")
        conn.commit()
        threading.Thread(
            target=_notify_admins_safely,
            args=(report_id, "review", review_id, reason, comment or None),
            daemon=True
        ).start()
        notify("success", "Review reported", "Our administrators will look into it.")
    except mysql.connector.IntegrityError:
        conn.rollback()
        notify("info", "Already reported", "Our team will review this review.")
    cur.close()
    conn.close()
    return redirect(back)


def notify(kind, title, body=""):
    """Staff-workspace toast. kind: 'success' | 'error' | 'info'."""
    flash(f"{title}\n{body}" if body else title, kind)

# ---------- Staff email confirmation by emailed code ----------

@app.route("/staff/confirm-email", methods=["GET", "POST"])
@limiter.limit(LIMIT_CODE, methods=["POST"])
def staff_confirm_email():
    user_id = session.get("staff_confirm_id")
    if not user_id:
        return redirect(url_for("staff_login"))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT user_id, email, role, email_verified_at FROM pharmacy_users WHERE user_id = %s", (user_id,))
    user = cur.fetchone()

    if not user or user["role"] != "staff" or user["email_verified_at"]:
        cur.close()
        conn.close()
        session.pop("staff_confirm_id", None)
        if user and user["email_verified_at"]:
            flash("Your email is already confirmed. You can log in.")
        return redirect(url_for("staff_login"))

    if request.method == "POST":
        code = re.sub(r"\D", "", request.form.get("code", ""))
        if len(code) != 6:
            flash("Enter the 6-digit code from your email.")
        else:
            code_hash = hashlib.sha256(f"{user_id}:{code}".encode()).hexdigest()
            cur.execute(
                """SELECT verification_id, new_email FROM email_verifications
                    WHERE account_type = 'staff' AND account_id = %s AND purpose = 'signup_code'
                        AND token_hash = %s AND used_at IS NULL AND expires_at > NOW()""",
                (user_id, code_hash)
            )
            hit = cur.fetchone()
            if not hit:
                flash("That code is wrong or has expired. Check the latest email, or ask for a new code.")
            else:
                # Only counts if the account still uses the address the code was sent to.
                cur.execute("UPDATE pharmacy_users SET email_verified_at = NOW() WHERE user_id = %s AND email = %s",
                            (user_id, hit["new_email"]))
                confirmed = cur.rowcount
                cur.execute("UPDATE email_verifications SET used_at = NOW() WHERE verification_id = %s",
                            (hit["verification_id"],))
                if confirmed:
                    log_event(cur, "account", "email_verified", ("staff", user_id, None), detail=hit["new_email"])
                conn.commit()
                cur.close()
                conn.close()
                session.pop("staff_confirm_id", None)
                if confirmed:
                    email_staff_if_fully_verified(user_id)
                    flash("Email confirmed. Log in to continue. If you can't get in yet, you may still be "
                          "waiting for the pharmacy owner's approval or the PRC license check.")
                else:
                    flash("That code was for an email address that is no longer on your account.")
                return redirect(url_for("staff_login"))

    cur.close()
    conn.close()
    return render_template("staff_confirm_email.html", masked_email=mask_email(user["email"]),
                           code_minutes=CODE_MINUTES, cooldown=VERIFY_COOLDOWN_SECONDS)


@app.route("/staff/confirm-email/resend", methods=["POST"])
@limiter.limit(LIMIT_CODE_RESEND)
def staff_confirm_email_resend():
    user_id = session.get("staff_confirm_id")
    if not user_id:
        return redirect(url_for("staff_login"))
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT email, role, email_verified_at FROM pharmacy_users WHERE user_id = %s", (user_id,))
    user = cur.fetchone()
    cur.close()
    conn.close()
    if not user or user["role"] != "staff" or user["email_verified_at"]:
        session.pop("staff_confirm_id", None)
        return redirect(url_for("staff_login"))
    if send_staff_code(user_id, user["email"], cooldown=True):
        flash("A new code is on its way. Check your inbox (and spam folder).")
    else:
        flash(f"A code was just sent. Please wait {VERIFY_COOLDOWN_SECONDS} seconds before asking for another.")
    return redirect(url_for("staff_confirm_email"))


# ---------- "Check registration status" (new) ----------

@app.route("/staff/status", methods=["GET", "POST"])
@limiter.limit(LIMIT_LOGIN, methods=["POST"])
def staff_status():
    result = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("""SELECT u.*, p.name AS pharmacy_name, p.is_verified, p.is_deleted, p.rejection_reason
                       FROM pharmacy_users u JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
                       WHERE u.email = %s""", (email,))
        u = cur.fetchone()
        cur.close()
        conn.close()

        if not u or not check_password_hash(u["password_hash"], password):
            flash("Incorrect email or password.")
        else:
            email_hint = ("Log in to enter the 6-digit code we emailed you."
                          if u["role"] == "staff" else "Open the confirmation link we emailed you.")
            steps = [("Email confirmed", "done" if u["email_verified_at"] else "waiting",
                      "" if u["email_verified_at"] else email_hint)]
            if u["role"] == "owner":
                if u["is_deleted"] and u["rejection_reason"]:
                    steps.append(("Pharmacy review", "blocked", "Rejected: " + u["rejection_reason"]))
                else:
                    steps.append(("Pharmacy review", "done" if u["is_verified"] else "waiting",
                                  "" if u["is_verified"] else "An administrator is checking your business permit and FDA license."))
            else:
                owner_state = {"approved": "done", "pending": "waiting", "rejected": "blocked"}[u["status"]]
                steps.append(("Owner approval", owner_state,
                              {"pending": "Your pharmacy owner has not approved you yet.",
                               "rejected": "The owner did not approve this request."}.get(u["status"], "")))
                steps.append(("PRC license check", "done" if u["prc_verified_at"] else "waiting",
                              "" if u["prc_verified_at"] else "A PharmaFind administrator still has to verify your PRC license."))
            result = {"name": u["pharmacy_name"], "role": u["role"], "steps": steps,
                      "ready": all(s[1] == "done" for s in steps[1:])}
    return render_template("staff_status.html", result=result)


if __name__ == "__main__":
    # Bound to 127.0.0.1 so only this computer can reach it. The debugger is
    # off unless FLASK_DEBUG=1 is set in .env (never enable it on a public server).
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")