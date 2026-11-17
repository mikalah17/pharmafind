"""
PharmaFind

security foundation:
- SECRET_KEY, DB login and CARTO key are read from the .env file
- CSRF tokens on every POST form (Flask-WTF)
- rate limits on login, signup, report and review submission (Flask-Limiter)
- "next" redirects only ever go to local paths
- lat/lng/price inputs are validated before use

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
                flash, send_from_directory, abort, jsonify)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash
import mysql.connector

from db import get_connection
from notifications import (notify_stock_or_price_change, notify_admins_of_report,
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
LIMIT_SUGGEST = "120 per minute"   

MIN_PASSWORD_LENGTH = 8
PH_TZ = timezone(timedelta(hours=8))
MAX_PRICE = 100000
MAX_STOCK = 100000

CONFIRM_WINDOW_DAYS = 7      
FLAG_WINDOW_DAYS = 30        
FLAG_MIN_ANSWERS = 5         
FLAG_MISMATCH_RATE = 0.4     
DISPUTE_MIN_MISMATCHES = 2   

PRIVACY_CONSENT_MESSAGE = "Please read and accept the Privacy Policy to continue."
PRC_NOT_VERIFIED_MESSAGE = ("Your PRC license hasn't been verified yet. A PharmaFind administrator "
                            "will check it, and we'll email you as soon as you're verified.")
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


def parse_price_and_stock(price_raw, stock_raw):
    """Returns (price, stock, error_message). Rejects negatives, junk, and absurd values."""
    price = to_float(price_raw)
    if price is None or price < 0 or price > MAX_PRICE:
        return None, None, "Price must be a number between 0 and 100,000."
    try:
        stock = int(stock_raw)
    except (TypeError, ValueError):
        return None, None, "Stock must be a whole number."
    if stock < 0 or stock > MAX_STOCK:
        return None, None, "Stock must be between 0 and 100,000."
    return round(price, 2), stock, None

def pharmacy_exists(cur, pharmacy_id):
    cur.execute("SELECT 1 FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    return cur.fetchone() is not None

# activity log

LOG_PER_PAGE = 50
INVENTORY_LOG_DAYS = 90
ADMIN_LOG_CATEGORIES = ["account", "pharmacy", "review", "report", "team", "moderation"]
OWNER_LOG_CATEGORIES = ["inventory", "pharmacy", "review", "team", "moderation"]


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


def query_log(allowed, pharmacy_id=None):
    """Search, tag filter, date range and pagination shared by the admin and owner log pages."""
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "")
    if category not in allowed:
        category = ""
    date_from = valid_date(request.args.get("from"))
    date_to = valid_date(request.args.get("to"))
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

    base = """
        FROM activity_log l
        LEFT JOIN pharmacies p
          ON p.pharmacy_id = COALESCE(l.pharmacy_id, CASE WHEN l.target_type = 'pharmacy' THEN l.target_id END)
        WHERE """ + " AND ".join(where)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)

# old inventory change logs are removed here to prevent pileup
    cur.execute(
        "DELETE FROM activity_log WHERE category = 'inventory' AND created_at < NOW() - INTERVAL %s DAY",
        (INVENTORY_LOG_DAYS,)
    )
    conn.commit()

    cur.execute("SELECT COUNT(*) AS n " + base, params)
    total = cur.fetchone()["n"]
    pages = max(1, math.ceil(total / LOG_PER_PAGE))
    page = min(page, pages)

    cur.execute(
        "SELECT l.*, p.name AS pharmacy_name " + base +
        " ORDER BY l.created_at DESC, l.log_id DESC LIMIT %s OFFSET %s",
        params + [LOG_PER_PAGE, (page - 1) * LOG_PER_PAGE]
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()

    return {
        "rows": rows,
        "total": total,
        "page": page,
        "pages": pages,
        "f": {"q": q, "category": category, "date_from": date_from, "date_to": date_to},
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
        notify_stock_or_price_change(*args)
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
        "SELECT report_id FROM reports WHERE target_type = %s AND target_id = %s AND status = 'pending'",
        (target_type, target_id)
    )
    report_ids = [row[0] for row in cur.fetchall()]
    if report_ids:
        cur.execute(
            "UPDATE reports SET status = %s WHERE target_type = %s AND target_id = %s AND status = 'pending'",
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
    return {"carto_api_key": os.environ.get("CARTO_API_KEY", ""), "is_guest": is_guest}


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
    for key in ("staff_id", "staff_username", "staff_pharmacy_id", "staff_role", "staff_sv"):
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


def staff_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "staff_id" not in session:
            flash("Please log in as pharmacy staff to do that.")
            return redirect(url_for("staff_login", next=request.path))

        conn = get_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT status, role, pharmacy_id, prc_verified_at FROM pharmacy_users WHERE user_id = %s",
            (session["staff_id"],)
        )
        row = cur.fetchone()
        cur.close()
        conn.close()

        if not row or row["status"] != "approved":
            clear_staff_session()
            flash("Your staff access is no longer active.")
            return redirect(url_for("staff_login"))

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


@app.route("/")
def index():
    return render_template(
        "index.html",
        results=None,
        groups=[],
        multi=False,
        terms=[],
        alternatives=[],
        pins=[],
        total=0,
        page=1,
        pages=1,
        prev_url=None,
        next_url=None,
        query="",
        in_stock_only=False,
        open_now=False,
        min_price="",
        max_price="",
        lat="",
        lng="",
        sort_by="relevance",
        favorite_ids=get_favorite_ids(session.get("customer_id")),
        subscribed=get_subscription_keys(session.get("customer_id"))
    )

@app.route("/join")
def join():
    return render_template("join.html")


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")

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
            COUNT(DISTINCT p.pharmacy_id) AS pharmacy_count,
            MIN(pm.price) AS min_price
        FROM medicines m
        JOIN pharmacy_medicines pm ON pm.medicine_id = m.medicine_id AND pm.stock_qty > 0
        JOIN pharmacies p ON p.pharmacy_id = pm.pharmacy_id AND p.is_deleted = FALSE
        WHERE LOWER(TRIM(m.generic_name)) IN ({g_ph})
        AND m.medicine_id NOT IN ({e_ph})
        GROUP BY m.medicine_id, m.name, m.generic_name, m.is_prescription
        ORDER BY pharmacy_count DESC, min_price ASC
        LIMIT 6
    """, generics + exclude)
    return cur.fetchall()

@app.route("/search")
def search():
    query = request.args.get("q", "").strip()[:200]
    in_stock_only = request.args.get("in_stock_only") == "on"
    open_now = request.args.get("open_now") == "on"
    sort_by = request.args.get("sort_by", "relevance")
    page = max(request.args.get("page", 1, type=int), 1)

    min_price_val = to_float(request.args.get("min_price", "").strip())
    max_price_val = to_float(request.args.get("max_price", "").strip())
    min_price = "" if min_price_val is None else request.args.get("min_price", "").strip()
    max_price = "" if max_price_val is None else request.args.get("max_price", "").strip()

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
                    pm.price,
                    pm.stock_qty,
                    p.is_verified,
                    TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago
                    {distance_select}
            FROM pharmacy_medicines pm
            JOIN medicines m ON pm.medicine_id = m.medicine_id
            JOIN pharmacies p ON pm.pharmacy_id = p.pharmacy_id
            WHERE p.is_deleted = FALSE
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

        if in_stock_only:
            sql += " AND pm.stock_qty > 0"
        if min_price_val is not None:
            sql += " AND pm.price >= %s"
            params.append(min_price_val)
        if max_price_val is not None:
            sql += " AND pm.price <= %s"
            params.append(max_price_val)
        if open_now:
            now_time = datetime.now(PH_TZ).strftime("%H:%M:%S")
            sql += """ AND p.opening_time IS NOT NULL AND p.closing_time IS NOT NULL AND (
                p.opening_time = p.closing_time
                OR (p.opening_time < p.closing_time AND %s BETWEEN p.opening_time AND p.closing_time)
                OR (p.opening_time > p.closing_time AND (%s >= p.opening_time OR %s <= p.closing_time))
            )"""
            params += [now_time, now_time, now_time]

        if not multi:  
            if sort_by == "price":
                sql += " ORDER BY pm.price ASC"
            elif sort_by == "stock":
                sql += " ORDER BY pm.stock_qty DESC"
            elif sort_by == "distance" and has_location:
                sql += " ORDER BY distance_km ASC"
            else:
                sql += " ORDER BY (pm.stock_qty > 0) DESC, p.is_verified DESC, pm.price ASC"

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
                        "is_verified": row["is_verified"],
                        "distance_km": row.get("distance_km"),
                        "best": {},
                    })
                    best = g["best"].get(term)
                    if best is None or ((row["stock_qty"] <= 0, row["price"])
                                        < (best["stock_qty"] <= 0, best["price"])):
                        g["best"][term] = row

            for g in by_pharmacy.values():
                listings, missing, total_price = [], [], 0.0
                for term in terms:
                    row = g["best"].get(term)
                    if row is not None:
                        listings.append(row)
                    if row is None or row["stock_qty"] <= 0:
                        missing.append(term)
                    else:
                        total_price += float(row["price"])
                g["listings"] = listings
                g["missing"] = missing
                g["available"] = len(terms) - len(missing)
                g["total_price"] = total_price
                groups.append(g)

            def sort_key(g):
                dist = g["distance_km"] if g["distance_km"] is not None else float("inf")
                if sort_by == "price":
                    return (-g["available"], g["total_price"])
                if sort_by == "distance" and has_location:
                    return (-g["available"], dist)
                return (-g["available"], -int(bool(g["is_verified"])), g["total_price"])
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
                pins.append({"name": r["pharmacy_name"],
                            "medicine": ", ".join(in_stock_names) or "Nothing in stock",
                            "address": r["address"],
                            "status": f"{r['available']} of {len(terms)} in stock",
                            "price": float(r["total_price"]),
                            "lat": float(r["pharmacy_lat"]), "lng": float(r["pharmacy_lng"])})
            else:
                pins.append({"name": r["pharmacy_name"], "medicine": r["medicine_name"],
                            "address": r["address"], "status": r["status"],
                            "price": float(r["price"]),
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
        in_stock_only=in_stock_only,
        open_now=open_now,
        min_price=min_price,
        max_price=max_price,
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
        WHERE p.is_deleted = FALSE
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
              "Confirm it to start getting stock and price alerts.")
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
    if not pharmacy:
        cur.close()
        conn.close()
        return "Pharmacy not found", 404


    cur.execute("""
        SELECT r.review_id, r.rating, r.comment, r.created_at, r.reply_text, r.replied_at,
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
            SELECT m.medicine_id, m.name, m.generic_name, m.is_prescription, pm.price, pm.stock_qty,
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
@login_required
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
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("""
        SELECT p.*
        FROM favorites f
        JOIN pharmacies p ON f.pharmacy_id = p.pharmacy_id
        WHERE f.customer_id = %s AND p.is_deleted = FALSE
        ORDER BY f.created_at DESC
    """, (session["customer_id"],))
    favorited = cur.fetchall()
    cur.close()
    conn.close()

    return render_template("favorites.html", pharmacies=favorited)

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
               WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s AND p.is_deleted = FALSE""",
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
        WHERE s.customer_id = %s AND p.is_deleted = FALSE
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
                WHERE target_type = 'review' AND status = 'pending'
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
@login_required
def submit_review(pharmacy_id):
    rating = request.form.get("rating", "")
    comment = request.form.get("comment", "").strip()[:1000]

    if rating not in ("1", "2", "3", "4", "5"):
        flash("Please choose a rating from 1 to 5.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT 1 AS ok FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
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
               WHERE target_type = 'review' AND target_id = %s AND status = 'pending'""",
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
@login_required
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
@login_required
def report_review(pharmacy_id, review_id):
    reason = request.form.get("reason", "").strip()
    comment = request.form.get("comment", "").strip()

    if not reason:
        flash("Please choose a reason for the report.")
        return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        "SELECT 1 FROM reviews WHERE review_id = %s AND pharmacy_id = %s AND is_deleted = FALSE",
        (review_id, pharmacy_id)
    )
    if not cur.fetchone():
        cur.close()
        conn.close()
        abort(404)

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
@login_required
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
            WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s AND p.is_deleted = FALSE""",
        (pharmacy_id, medicine_id)
    )
    listing = cur.fetchone()

    if not listing:
        flash("That medicine isn't listed at this pharmacy.")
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
    cur.execute("SELECT pharmacy_id, name FROM pharmacies WHERE is_deleted = FALSE ORDER BY name")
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
            return render_template("staff_register.html", pharmacies=pharmacies)

        try:
            prc_photo_filename = save_permit_photo(prc_photo, "PRC license photo")
        except ValueError as exc:
            flash(str(exc))
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies)
        except OSError:
            flash("Could not save the uploaded photo. Please try again.")
            cur.close()
            conn.close()
            return render_template("staff_register.html", pharmacies=pharmacies)

        try:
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
            return render_template("staff_register.html", pharmacies=pharmacies)
        except Exception:
            conn.rollback()
            delete_permit_photo(prc_photo_filename)
            cur.close()
            conn.close()
            raise

        cur.close()
        conn.close()

        send_verification_email("staff", new_staff_id, email, "signup", new_email=email)
        email_owners_of_staff_request(new_staff_id)

        flash("Request sent! Check your email to confirm your address. "
              "You can log in once the pharmacy owner has approved your account AND a PharmaFind "
              "administrator has verified your PRC license. We'll email you when that's done.")
        return redirect(url_for("staff_login"))

    cur.close()
    conn.close()
    return render_template("staff_register.html", pharmacies=pharmacies)

@app.route("/pharmacy/register", methods=["GET", "POST"])
@limiter.limit(LIMIT_PHARMACY_SIGNUP, methods=["POST"])
def pharmacy_register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        latitude = request.form.get("latitude", "").strip()
        longitude = request.form.get("longitude", "").strip()
        opening_time = request.form.get("opening_time", "").strip()
        closing_time = request.form.get("closing_time", "").strip()
        contact_number = request.form.get("contact_number", "").strip()
        fda_license_number = request.form.get("fda_license_number", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        permit_photo = request.files.get("permit_photo")

        if (not name or not address or not fda_license_number
                or not username or not email or not password
                or not permit_photo or not permit_photo.filename):
            flash("Pharmacy name, address, business permit photo, FDA license number, your name, email, and password are required.")
            return render_template("pharmacy_register.html")

        if not valid_email(email):
            flash("Please enter a valid email address.")
            return render_template("pharmacy_register.html")
        
        error = password_error(password)
        if error:
            flash(error)
            return render_template("pharmacy_register.html")

        if not request.form.get("privacy_consent"):
            flash(PRIVACY_CONSENT_MESSAGE)
            return render_template("pharmacy_register.html")

        lat_val = to_float(latitude)
        lng_val = to_float(longitude)
        if (lat_val is None or lng_val is None
                or not (-90 <= lat_val <= 90 and -180 <= lng_val <= 180)):
            flash("Please place a pin on the map for your pharmacy's location.")
            return render_template("pharmacy_register.html")

        try:
            photo_filename = save_permit_photo(permit_photo)
        except ValueError as exc:
            flash(str(exc))
            return render_template("pharmacy_register.html")
        except OSError:
            flash("Could not save the uploaded photo. Please try again.")
            return render_template("pharmacy_register.html")

        conn = get_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """INSERT INTO pharmacies
                    (name, address, latitude, longitude, opening_time, closing_time,
                    contact_number, permit_photo, fda_license_number)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (name, address, lat_val, lng_val,
                    opening_time or None, closing_time or None, contact_number or None,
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
            return render_template("pharmacy_register.html")
        except Exception:
            conn.rollback()
            delete_permit_photo(photo_filename)
            cur.close()
            conn.close()
            raise

        cur.close()
        conn.close()

        send_verification_email("staff", staff_id, email, "signup", new_email=email)

        session["staff_id"] = staff_id
        session["staff_username"] = username
        session["staff_pharmacy_id"] = pharmacy_id
        session["staff_sv"] = 0
        flash(f"{name} is now registered on PharmaFind. It will appear as unverified until an administrator reviews your business permit and FDA license. "
              "We also sent a confirmation link to your email.")
        return redirect(url_for("staff_dashboard"))

    return render_template("pharmacy_register.html")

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
            if staff["status"] == "pending":
                flash("Your account is waiting for approval from the pharmacy owner.")
                return render_template("staff_login.html")
            if staff["status"] == "rejected":
                flash("The pharmacy owner has not approved this account.")
                return render_template("staff_login.html")
            if staff["role"] == "staff" and staff["prc_verified_at"] is None:
                flash(PRC_NOT_VERIFIED_MESSAGE)
                return render_template("staff_login.html")

            session["staff_id"] = staff["user_id"]
            session["staff_username"] = staff["username"]
            session["staff_pharmacy_id"] = staff["pharmacy_id"]
            session["staff_role"] = staff["role"]
            session["staff_sv"] = staff["session_version"]
            return redirect(safe_next(request.args.get("next"), url_for("staff_dashboard")))

        flash("Incorrect email or password.")

    return render_template("staff_login.html")


@app.route("/staff/logout")
def staff_logout():
    clear_staff_session()
    return redirect(url_for("staff_login"))


@app.route("/staff/dashboard")
@staff_login_required
def staff_dashboard():
    pharmacy_id = session["staff_pharmacy_id"]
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
        if was_rejected and session.get("staff_role") == "owner":
            return redirect(url_for("staff_rejected"))
        clear_staff_session()
        flash("Your pharmacy is no longer registered on PharmaFind.")
        return redirect(url_for("staff_login"))

    cur.execute("""
        SELECT m.medicine_id, m.name, m.generic_name, m.is_prescription, pm.price, pm.stock_qty
        FROM pharmacy_medicines pm
        JOIN medicines m ON pm.medicine_id = m.medicine_id
        WHERE pm.pharmacy_id = %s
        ORDER BY m.name
    """, (pharmacy_id,))
    listings = cur.fetchall()

    cur.execute("""
        SELECT medicine_id, name FROM medicines
        WHERE medicine_id NOT IN (
            SELECT medicine_id FROM pharmacy_medicines WHERE pharmacy_id = %s
        )
        ORDER BY name
    """, (pharmacy_id,))
    unlisted_medicines = cur.fetchall()

    pending_count = 0
    if session.get("staff_role") == "owner":
        cur.execute(
            "SELECT COUNT(*) AS n FROM pharmacy_users WHERE pharmacy_id = %s AND status = 'pending'",
            (pharmacy_id,)
        )
        pending_count = cur.fetchone()["n"]

    cur.close()
    conn.close()

    return render_template(
        "staff_dashboard.html",
        pharmacy=pharmacy,
        listings=listings,
        unlisted_medicines=unlisted_medicines,
        pending_count=pending_count
    )

@app.route("/staff/profile", methods=["GET", "POST"])
@staff_login_required
def staff_profile():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT user_id, username, email, role, email_verified_at FROM pharmacy_users WHERE user_id = %s", (session["staff_id"],))
    me = cur.fetchone()

    if request.method == "POST":
        username = clean_name(request.form.get("username", ""))[:50]
        if not username:
            flash("Please enter a name.")
        else:
            cur.execute("UPDATE pharmacy_users SET username = %s WHERE user_id = %s", (username, session["staff_id"]))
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
        pending_email=get_pending_email("staff", session["staff_id"])   # <- added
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

@app.route("/staff/team")
@owner_required
def staff_team():
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()

    cur.execute("""
        SELECT user_id, username, email, role, status, prc_full_name, prc_license_number, prc_verified_at
        FROM pharmacy_users
        WHERE pharmacy_id = %s
        ORDER BY FIELD(status, 'pending', 'approved', 'rejected'), role = 'owner' DESC, username
    """, (pharmacy_id,))
    members = cur.fetchall()
    cur.close()
    conn.close()

    return render_template("staff_team.html", pharmacy=pharmacy, members=members)


@app.route("/staff/team/<int:user_id>/<action>", methods=["POST"])
@owner_required
def staff_team_action(user_id, action):
    if action not in ("approve", "reject"):
        abort(404)

    pharmacy_id = session["staff_pharmacy_id"]
    new_status = "approved" if action == "approve" else "rejected"

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT status FROM pharmacy_users WHERE user_id = %s AND pharmacy_id = %s AND role <> 'owner'",
        (user_id, pharmacy_id)
    )
    before = cur.fetchone()
    previous_status = before[0] if before else None
    cur.execute(
        """UPDATE pharmacy_users SET status = %s
            WHERE user_id = %s AND pharmacy_id = %s AND role <> 'owner'""",
                (new_status, user_id, pharmacy_id)
    )
    changed = cur.rowcount
    if changed:
        log_event(cur, "team", "staff_approved" if action == "approve" else "staff_removed", staff_actor(),
                pharmacy_id=pharmacy_id, target_type="staff", target_id=user_id)
    conn.commit()
    cur.close()
    conn.close()

    if changed:
        flash("Staff member approved." if action == "approve" else "Staff access removed.")
        if action == "approve":
            email_staff_if_fully_verified(user_id)
        elif previous_status in ("pending", "approved"):
            email_staff_access_ended(user_id, previous_status)
    else:
        flash("Couldn't update that person.")
    return redirect(url_for("staff_team"))

@app.route("/staff/activity")
@owner_required
def staff_activity():
    data = query_log(OWNER_LOG_CATEGORIES, session["staff_pharmacy_id"])
    return render_template("activity_log.html", is_admin=False, categories=OWNER_LOG_CATEGORIES, **data)

@app.route("/staff/pharmacy", methods=["GET", "POST"])
@owner_required
def staff_pharmacy_edit():
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM pharmacies WHERE pharmacy_id = %s AND is_deleted = FALSE", (pharmacy_id,))
    pharmacy = cur.fetchone()
    if not pharmacy:
        cur.close()
        conn.close()
        abort(404)

    if request.method == "POST":
        description = request.form.get("description", "").strip()[:1000]
        contact = request.form.get("contact_number", "").strip()[:30]
        is_24h = request.form.get("is_24h") == "on"
        opening = parse_clock(request.form.get("opening_time", ""))
        closing = parse_clock(request.form.get("closing_time", ""))
        if is_24h:
            opening = closing = "00:00:00"
        payments = [k for k in PAYMENT_LABELS if k in request.form.getlist("payment")]

        new_logo = new_cover = None
        try:
            new_logo = save_public_image(request.files.get("logo"), 400)
            new_cover = save_public_image(request.files.get("cover"), 1600)
        except ValueError as exc:
            delete_public_image(new_logo)
            cur.close()
            conn.close()
            flash(str(exc))
            return redirect(url_for("staff_pharmacy_edit"))

        logo, cover = pharmacy["logo"], pharmacy["cover"]
        if new_logo:
            delete_public_image(logo)
            logo = new_logo
        elif request.form.get("remove_logo") == "on":
            delete_public_image(logo)
            logo = None
        if new_cover:
            delete_public_image(cover)
            cover = new_cover
        elif request.form.get("remove_cover") == "on":
            delete_public_image(cover)
            cover = None

        cur.execute(
            """UPDATE pharmacies SET description = %s, contact_number = %s,
                    opening_time = %s, closing_time = %s, is_24h = %s,
                    has_delivery = %s, senior_discount = %s, pwd_discount = %s,
                    payment_methods = %s, logo = %s, cover = %s
            WHERE pharmacy_id = %s""",
            (description or None, contact or None, opening, closing, is_24h,
            request.form.get("has_delivery") == "on",
            request.form.get("senior_discount") == "on",
            request.form.get("pwd_discount") == "on",
                    ",".join(payments) or None, logo, cover, pharmacy_id)
        )
        log_event(cur, "pharmacy", "profile_updated", staff_actor(), pharmacy_id=pharmacy_id,
            target_type="pharmacy", target_id=pharmacy_id)
        conn.commit()
        cur.close()
        conn.close()
        flash("Pharmacy profile saved.")
        return redirect(url_for("staff_pharmacy_edit"))

    cur.execute("SELECT photo_id, filename FROM pharmacy_photos WHERE pharmacy_id = %s ORDER BY photo_id",
                (pharmacy_id,))
    photos = cur.fetchall()
    cur.close()
    conn.close()

    return render_template(
        "staff_pharmacy_edit.html",
        pharmacy=pharmacy,
        photos=photos,
        payment_labels=PAYMENT_LABELS,
        selected_payments=(pharmacy["payment_methods"] or "").split(","),
        max_photos=MAX_GALLERY_PHOTOS
    )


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


@app.route("/staff/review/<int:review_id>/reply", methods=["POST"])
@limiter.limit(LIMIT_REVIEW)
@staff_login_required
def staff_review_reply(review_id):
    pharmacy_id = session["staff_pharmacy_id"]
    text = request.form.get("reply", "").strip()[:1000]

    conn = get_connection()
    cur = conn.cursor()
    if text:
        cur.execute(
            """UPDATE reviews SET reply_text = %s, replied_at = NOW(), replied_by = %s
                WHERE review_id = %s AND pharmacy_id = %s AND is_deleted = FALSE""",
            (text, session["staff_id"], review_id, pharmacy_id)
        )
    else:
        cur.execute(
            """UPDATE reviews SET reply_text = NULL, replied_at = NULL, replied_by = NULL
                WHERE review_id = %s AND pharmacy_id = %s""",
            (review_id, pharmacy_id)
        )
    changed = cur.rowcount
    if changed:
        log_event(cur, "review", "reply_posted" if text else "reply_removed", staff_actor(),
                pharmacy_id=pharmacy_id, target_type="review", target_id=review_id)
    conn.commit()
    cur.close()
    conn.close()

    if not changed:
        flash("Couldn't update that reply.")
    else:
        flash("Reply posted." if text else "Reply removed.")
    return redirect(url_for("pharmacy_detail", pharmacy_id=pharmacy_id))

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

    if request.method == "POST":
        fda = request.form.get("fda_license_number", "").strip()[:100]
        photo = request.files.get("permit_photo")
        error = None
        new_photo = None
        if not fda:
            error = "FDA license number is required."
        elif photo and photo.filename:
            try:
                new_photo = save_permit_photo(photo)
            except ValueError as exc:
                error = str(exc)

        if error:
            flash(error)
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
            flash("Resubmitted. An administrator will review it again.")
            return redirect(url_for("staff_dashboard"))

    cur.close()
    conn.close()
    return render_template("staff_rejected.html", pharmacy=pharmacy)

@app.route("/staff/inventory/add", methods=["POST"])
@staff_login_required
def staff_inventory_add():
    pharmacy_id = session["staff_pharmacy_id"]
    medicine_name = clean_name(request.form.get("medicine_name", ""))
    generic_name = clean_name(request.form.get("generic_name", ""))

    if not medicine_name or len(medicine_name) > 150 or len(generic_name) > 150:
        flash("Medicine name is required (150 characters max).")
        return redirect(url_for("staff_dashboard"))

    price, stock_qty, error = parse_price_and_stock(
        request.form.get("price", "").strip(),
        request.form.get("stock_qty", "").strip()
    )
    if error:
        flash(error)
        return redirect(url_for("staff_dashboard"))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT medicine_id FROM medicines WHERE LOWER(name) = LOWER(%s) LIMIT 1", (medicine_name,))
        existing = cur.fetchone()

        if existing:
            medicine_id = existing["medicine_id"]
        else:
            cur.execute(
                "INSERT INTO medicines (name, generic_name, is_prescription) VALUES (%s, %s, %s)",
                (medicine_name, generic_name or None, request.form.get("is_prescription") == "on")
            )
            medicine_id = cur.lastrowid

        cur.execute(
            """INSERT INTO pharmacy_medicines (pharmacy_id, medicine_id, price, stock_qty)
                VALUES (%s, %s, %s, %s)""",
                (pharmacy_id, medicine_id, price, stock_qty)
        )
        log_event(cur, "inventory", "listing_added", staff_actor(), pharmacy_id=pharmacy_id,
                target_type="medicine", target_id=medicine_id,
                detail=f"{medicine_name}: ₱{price:.2f}, stock {stock_qty}")
        conn.commit()
        flash(f"{'Added' if existing else 'Created and added'} {medicine_name} to your inventory.")
    except mysql.connector.IntegrityError:
        conn.rollback()
        flash("That medicine is already in your inventory.")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("staff_dashboard"))


@app.route("/staff/inventory/remove/<int:medicine_id>", methods=["POST"])
@staff_login_required
def staff_inventory_remove(medicine_id):
    pharmacy_id = session["staff_pharmacy_id"]
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT name FROM medicines WHERE medicine_id = %s", (medicine_id,))
    med = cur.fetchone()
    cur.execute(
        "DELETE FROM pharmacy_medicines WHERE pharmacy_id = %s AND medicine_id = %s",
        (pharmacy_id, medicine_id)
    )
    if cur.rowcount:
        log_event(cur, "inventory", "listing_removed", staff_actor(), pharmacy_id=pharmacy_id,
                target_type="medicine", target_id=medicine_id, detail=med["name"] if med else None)
    conn.commit()
    cur.close()
    conn.close()
    flash("Medicine removed from your inventory.")
    return redirect(url_for("staff_dashboard"))


@app.route("/pharmacy/<int:pharmacy_id>/medicine/<int:medicine_id>/update", methods=["POST"])
@staff_login_required
def update_medicine_listing(pharmacy_id, medicine_id):
    if session["staff_pharmacy_id"] != pharmacy_id:
        flash("You can only update listings for your own pharmacy.")
        return redirect(url_for("staff_dashboard"))

    new_price, new_stock_qty, error = parse_price_and_stock(
        request.form.get("price", "").strip(),
        request.form.get("stock_qty", "").strip()
    )
    if error:
        flash(error)
        return redirect(url_for("staff_dashboard"))

    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    cur.execute(
        """SELECT pm.price, pm.stock_qty, m.name FROM pharmacy_medicines pm
        JOIN medicines m ON pm.medicine_id = m.medicine_id
        WHERE pm.pharmacy_id = %s AND pm.medicine_id = %s""",
        (pharmacy_id, medicine_id)
    )
    current = cur.fetchone()
    if not current:
        cur.close()
        conn.close()
        flash("That medicine isn't listed at this pharmacy.")
        return redirect(url_for("staff_dashboard"))

    old_price = float(current["price"])
    old_stock_qty = current["stock_qty"]

    cur.execute(
        "UPDATE pharmacy_medicines SET price = %s, stock_qty = %s WHERE pharmacy_id = %s AND medicine_id = %s",
                (new_price, new_stock_qty, pharmacy_id, medicine_id)
    )
    if old_price != new_price or old_stock_qty != new_stock_qty:
        log_event(cur, "inventory", "listing_updated", staff_actor(), pharmacy_id=pharmacy_id,
            target_type="medicine", target_id=medicine_id,
            detail=f"{current['name']}: ₱{old_price:.2f} → ₱{new_price:.2f}, stock {old_stock_qty} → {new_stock_qty}")
    conn.commit()
    cur.close()
    conn.close()

    threading.Thread(
        target=_notify_safely,
        args=(pharmacy_id, medicine_id, old_price, new_price, old_stock_qty, new_stock_qty),
        daemon=True
    ).start()

    flash("Listing updated.")
    return redirect(url_for("staff_dashboard"))

# admin

def admin_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "admin_id" not in session:
            flash("Please log in as an administrator to do that.")
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapped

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
    cur.execute("SELECT admin_id, username, email FROM admins WHERE admin_id = %s", (session["admin_id"],))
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
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/dashboard")
@admin_login_required
def admin_dashboard():
    conn = get_connection()
    cur = conn.cursor(dictionary=True)

    # p.* includes permit_photo and fda_license_number
    cur.execute("""
        SELECT p.*,
            (SELECT COUNT(*) FROM pharmacy_medicines pm WHERE pm.pharmacy_id = p.pharmacy_id) AS listing_count,
            (SELECT COUNT(*) FROM pharmacy_users pu WHERE pu.pharmacy_id = p.pharmacy_id) AS staff_count
        FROM pharmacies p
        WHERE p.is_deleted = FALSE
        ORDER BY p.is_verified ASC, p.created_at DESC
    """)
    pharmacies = cur.fetchall()

    cur.execute("""
        SELECT pharmacy_id, name, address, rejection_reason
        FROM pharmacies
        WHERE is_deleted = TRUE
        ORDER BY name
    """)
    removed_pharmacies = cur.fetchall()

    cur.execute("""
        SELECT r.review_id, r.rating, r.comment, r.created_at,
               c.full_name, c.email,
               p.name AS pharmacy_name, p.pharmacy_id
        FROM reviews r
        JOIN customers c ON r.customer_id = c.customer_id
        JOIN pharmacies p ON r.pharmacy_id = p.pharmacy_id
        WHERE r.is_deleted = FALSE
        ORDER BY r.created_at DESC
        LIMIT 50
    """)
    reviews = cur.fetchall()

    cur.execute("""
        SELECT r.review_id, r.rating, r.comment, r.created_at,
               c.full_name, c.email,
               p.name AS pharmacy_name
        FROM reviews r
        JOIN customers c ON r.customer_id = c.customer_id
        JOIN pharmacies p ON r.pharmacy_id = p.pharmacy_id
        WHERE r.is_deleted = TRUE
        ORDER BY r.created_at DESC
        LIMIT 50
    """)
    removed_reviews = cur.fetchall()

    cur.execute("""
        SELECT rp.report_id, rp.reason, rp.comment, rp.created_at,
               c.full_name, c.email,
               p.pharmacy_id, p.name AS pharmacy_name
        FROM reports rp
        JOIN customers c ON rp.customer_id = c.customer_id
        JOIN pharmacies p ON rp.target_id = p.pharmacy_id
        WHERE rp.target_type = 'pharmacy' AND rp.status = 'pending'
        ORDER BY rp.created_at DESC
    """)
    pharmacy_reports = cur.fetchall()

    cur.execute("""
        SELECT rp.report_id, rp.reason, rp.comment, rp.created_at,
               c.full_name, c.email,
               r.review_id, r.comment AS review_comment, r.rating,
               p2.pharmacy_id, p2.name AS pharmacy_name
        FROM reports rp
        JOIN customers c ON rp.customer_id = c.customer_id
        JOIN reviews r ON rp.target_id = r.review_id
        JOIN pharmacies p2 ON r.pharmacy_id = p2.pharmacy_id
        WHERE rp.target_type = 'review' AND rp.status = 'pending'
        ORDER BY rp.created_at DESC
    """)
    review_reports = cur.fetchall()

    for rep in pharmacy_reports + review_reports:
        rep["ref"] = report_reference(rep["report_id"], rep["created_at"])

    # staff who signed up with a PRC license; unverified ones first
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
    cur.close()
    conn.close()

    return render_template(
        "admin_dashboard.html",
        staff_prc=staff_prc,
        pharmacies=pharmacies,
        removed_pharmacies=removed_pharmacies,
        reviews=reviews,
        removed_reviews=removed_reviews,
        pharmacy_reports=pharmacy_reports,
        review_reports=review_reports
    )

@app.route("/admin/report/<int:report_id>/dismiss", methods=["POST"])
@admin_login_required
def admin_dismiss_report(report_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT created_at FROM reports WHERE report_id = %s", (report_id,))
    found = cur.fetchone()
    ref = report_reference(report_id, found[0] if found else None)
    # only a pending report can be dismissed, so a double click can't email the reporter twice
    cur.execute("UPDATE reports SET status = 'dismissed' WHERE report_id = %s AND status = 'pending'", (report_id,))
    changed = cur.rowcount
    if changed:
        log_event(cur, "report", "report_dismissed", admin_actor(), target_type="report", target_id=report_id,
                  detail=ref)
    conn.commit()
    cur.close()
    conn.close()

    if changed:
        email_reporters_of_outcome([report_id], "dismissed")
        flash(f"Report {ref} dismissed.")
    else:
        flash("That report was already handled.")
    return redirect(url_for("admin_dashboard"))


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
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/pharmacy/<int:pharmacy_id>/reject", methods=["POST"])
@admin_login_required
def admin_reject_pharmacy(pharmacy_id):
    reason = request.form.get("reason", "").strip()[:500]
    if not reason:
        flash("Please write a reason so the owner knows what to fix.")
        return redirect(url_for("admin_dashboard"))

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
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/pharmacy/<int:pharmacy_id>/delete", methods=["POST"])
@admin_login_required
def admin_delete_pharmacy(pharmacy_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE pharmacies SET is_deleted = TRUE WHERE pharmacy_id = %s", (pharmacy_id,))
    report_ids = close_pending_reports(cur, "pharmacy", pharmacy_id)
    log_event(cur, "moderation", "remove_pharmacy", admin_actor(),
            pharmacy_id=pharmacy_id, target_type="pharmacy", target_id=pharmacy_id)
    conn.commit()
    cur.close()
    conn.close()
    email_reporters_of_outcome(report_ids, "action_taken")
    flash("Pharmacy removed. It can be restored from the removed list below.")
    return redirect(url_for("admin_dashboard"))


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
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/review/<int:review_id>/delete", methods=["POST"])
@admin_login_required
def admin_delete_review(review_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT pharmacy_id FROM reviews WHERE review_id = %s", (review_id,))
    row = cur.fetchone()
    cur.execute("UPDATE reviews SET is_deleted = TRUE WHERE review_id = %s", (review_id,))
    report_ids = close_pending_reports(cur, "review", review_id)
    log_event(cur, "moderation", "remove_review", admin_actor(),
            pharmacy_id=row[0] if row else None, target_type="review", target_id=review_id)
    conn.commit()
    cur.close()
    conn.close()
    email_reporters_of_outcome(report_ids, "action_taken")
    flash("Review removed. It can be restored from the removed list below.")
    return redirect(url_for("admin_dashboard"))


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
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/activity")
@admin_login_required
def admin_activity():
    data = query_log(ADMIN_LOG_CATEGORIES)
    return render_template("activity_log.html", is_admin=True, categories=ADMIN_LOG_CATEGORIES, **data)

def get_disputed(pharmacy_id=None):
    """Listings where recent customer answers disagreed with the listed stock status.
    Only answers given after the last listing update count, so updating a listing clears it."""
    sql = """
        SELECT p.pharmacy_id, p.name AS pharmacy_name,
               m.medicine_id, m.name AS medicine_name,
               pm.stock_qty,
               TIMESTAMPDIFF(MINUTE, pm.last_updated, NOW()) AS minutes_ago,
               SUM(sc.was_in_stock <> sc.listed_in_stock) AS mismatches,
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
        GROUP BY p.pharmacy_id, p.name, m.medicine_id, m.name, pm.stock_qty, pm.last_updated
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


@app.route("/staff/disputed")
@staff_login_required
def staff_disputed():
    return render_template("disputed.html", rows=get_disputed(session["staff_pharmacy_id"]),
                            flagged=[], is_admin=False, days=CONFIRM_WINDOW_DAYS)


@app.route("/admin/disputed")
@admin_login_required
def admin_disputed():
    return render_template("disputed.html", rows=get_disputed(),
                            flagged=get_flagged_pharmacies(), is_admin=True,
                            days=CONFIRM_WINDOW_DAYS, flag_days=FLAG_WINDOW_DAYS)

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

    return render_template("forgot_password.html", account_type=account_type)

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

if __name__ == "__main__":
    # Bound to 127.0.0.1 so only this computer can reach it. The debugger is
    # off unless FLASK_DEBUG=1 is set in .env (never enable it on a public server).
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")