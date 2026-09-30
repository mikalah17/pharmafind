"""
notifications.py - Email alerts for PharmaFind

Customers follow a specific medicine at a specific pharmacy branch. When that
listing goes back in stock, goes out of stock, or changes price while in stock,
every follower who has email alerts turned on (and has confirmed their email)
gets one email.

Administrators also get an email whenever a customer reports a pharmacy or a
review (see notify_admins_of_report). Admins need an email saved on their
account page for this to reach them.

Emails are sent through SMTP (e.g. Gmail) if SMTP_USER and SMTP_PASSWORD are
set in .env, otherwise through SendGrid if its key is set, otherwise they are
printed to the console.
"""

import os
import smtplib
from email.message import EmailMessage

import requests
from itsdangerous import URLSafeSerializer

from db import get_connection

SENDGRID_API_KEY = os.environ.get("SENDGRID_API_KEY")
SENDGRID_FROM_EMAIL = os.environ.get("SENDGRID_FROM_EMAIL")
SENDGRID_URL = "https://api.sendgrid.com/v3/mail/send"

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")
SMTP_FROM = os.environ.get("SMTP_FROM") or SMTP_USER

APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000").rstrip("/")

# Don't email the same person about the same listing more than once per 10 minutes,
# so a staff member fixing a typo doesn't send two emails back to back.
THROTTLE_MINUTES = 10

_serializer = URLSafeSerializer(os.environ.get("SECRET_KEY", ""), salt="unsubscribe")


def make_unsubscribe_token(customer_id, pharmacy_id, medicine_id):
    return _serializer.dumps([customer_id, pharmacy_id, medicine_id])


def read_unsubscribe_token(token):
    """Returns (customer_id, pharmacy_id, medicine_id), or None if the token is bad."""
    try:
        customer_id, pharmacy_id, medicine_id = _serializer.loads(token)
        return int(customer_id), int(pharmacy_id), int(medicine_id)
    except Exception:
        return None


def _send_email(to_email, subject, body_text):
    """Sends one email. Tries SMTP, then SendGrid, then prints to the console."""
    if SMTP_USER and SMTP_PASSWORD:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = SMTP_FROM
        msg["To"] = to_email
        msg.set_content(body_text)
        try:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
                server.starttls()
                server.login(SMTP_USER, SMTP_PASSWORD)
                server.send_message(msg)
            return True
        except Exception as exc:
            print(f"[notifications] SMTP error: {exc}")
            return False

    if SENDGRID_API_KEY and SENDGRID_FROM_EMAIL:
        payload = {
            "personalizations": [{"to": [{"email": to_email}]}],
            "from": {"email": SENDGRID_FROM_EMAIL},
            "subject": subject,
            "content": [{"type": "text/plain", "value": body_text}],
        }
        headers = {
            "Authorization": f"Bearer {SENDGRID_API_KEY}",
            "Content-Type": "application/json",
        }
        try:
            response = requests.post(SENDGRID_URL, json=payload, headers=headers, timeout=10)
        except requests.RequestException as exc:
            print(f"[notifications] Could not reach SendGrid: {exc}")
            return False

        if response.status_code >= 300:
            print(f"[notifications] SendGrid error {response.status_code}: {response.text}")
            return False
        return True

    print(f"[notifications] Email not configured -- would have emailed {to_email}:")
    print(f"  Subject: {subject}")
    print(f"  {body_text}")
    return False


def _recently_notified(cur, customer_id, pharmacy_id, medicine_id):
    cur.execute(
        f"""SELECT 1 FROM notification_log
            WHERE customer_id = %s AND pharmacy_id = %s AND medicine_id = %s
              AND sent_at > NOW() - INTERVAL {int(THROTTLE_MINUTES)} MINUTE
            LIMIT 1""",
        (customer_id, pharmacy_id, medicine_id)
    )
    return cur.fetchone() is not None


def _describe_change(medicine_name, pharmacy_name, old_price, new_price, old_in, new_in):
    """Returns (subject, lines), or None when the change isn't worth an email."""
    if new_in and not old_in:
        headline = "is back in stock"
    elif old_in and not new_in:
        headline = "is now out of stock"
    elif new_in and old_price != new_price:
        headline = "has a new price"
    else:
        return None

    lines = [f"{medicine_name} at {pharmacy_name} {headline}.", ""]
    if old_price != new_price:
        lines.append(f"Price: P{old_price:.2f} -> P{new_price:.2f}")
    else:
        lines.append(f"Price: P{new_price:.2f}")
    lines.append(f"Status: {'In Stock' if new_in else 'Out of Stock'}")

    return f"{medicine_name} {headline} at {pharmacy_name}", lines


def notify_stock_or_price_change(pharmacy_id, medicine_id,
                                 old_price, new_price,
                                 old_stock_qty, new_stock_qty):
    """Emails everyone following this medicine at this pharmacy, if the change matters."""
    old_in = bool(old_stock_qty and old_stock_qty > 0)
    new_in = bool(new_stock_qty and new_stock_qty > 0)

    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """SELECT p.name AS pharmacy_name, m.name AS medicine_name
               FROM pharmacies p JOIN medicines m ON m.medicine_id = %s
               WHERE p.pharmacy_id = %s""",
            (medicine_id, pharmacy_id)
        )
        names = cur.fetchone()
        if not names:
            return

        change = _describe_change(
            names["medicine_name"], names["pharmacy_name"],
            old_price, new_price, old_in, new_in
        )
        if not change:
            return
        subject, lines = change

        # Only confirmed addresses get alerts, so nobody is emailed by someone else's typo.
        cur.execute(
            """SELECT c.customer_id, c.email
               FROM notification_subscriptions s
               JOIN customers c ON s.customer_id = c.customer_id
               WHERE s.pharmacy_id = %s AND s.medicine_id = %s
                 AND c.email_opt_in = 1 AND c.email_verified_at IS NOT NULL""",
            (pharmacy_id, medicine_id)
        )
        recipients = cur.fetchall()

        for customer in recipients:
            if _recently_notified(cur, customer["customer_id"], pharmacy_id, medicine_id):
                continue

            token = make_unsubscribe_token(customer["customer_id"], pharmacy_id, medicine_id)
            body = "\n".join(lines + [
                "",
                f"See the pharmacy: {APP_BASE_URL}/pharmacy/{pharmacy_id}",
                "",
                f"Stop these alerts: {APP_BASE_URL}/unsubscribe/{token}",
                "You can also manage all your alerts under Account after logging in.",
            ])

            if _send_email(customer["email"], subject, body):
                cur.execute(
                    """INSERT INTO notification_log (customer_id, pharmacy_id, medicine_id, channel)
                       VALUES (%s, %s, %s, 'email')""",
                    (customer["customer_id"], pharmacy_id, medicine_id)
                )
                conn.commit()
    finally:
        cur.close()
        conn.close()


def notify_admins_of_report(report_id, target_type, target_id, reason, comment):
    """Emails every administrator who has an email saved, about one new report.
    The reporter's identity is left out on purpose; admins see it on the dashboard."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT email FROM admins WHERE email IS NOT NULL AND email <> ''")
        admin_emails = [row["email"] for row in cur.fetchall()]
        if not admin_emails:
            print("[notifications] New report, but no administrator has an email saved, so no alert was sent.")
            return

        if target_type == "pharmacy":
            cur.execute("SELECT name FROM pharmacies WHERE pharmacy_id = %s", (target_id,))
            row = cur.fetchone()
            what = f"the pharmacy \"{row['name']}\"" if row else "a pharmacy"
            extra = []
        else:
            cur.execute(
                """SELECT r.rating, r.comment, p.name
                   FROM reviews r JOIN pharmacies p ON r.pharmacy_id = p.pharmacy_id
                   WHERE r.review_id = %s""",
                (target_id,)
            )
            row = cur.fetchone()
            what = f"a review of \"{row['name']}\"" if row else "a review"
            extra = []
            if row:
                snippet = (row["comment"] or "(no comment)")[:300]
                extra = [f"Review ({row['rating']} stars): {snippet}", ""]
    finally:
        cur.close()
        conn.close()

    lines = [
        f"A customer reported {what}.",
        "",
        f"Reason: {reason}",
    ]
    if comment:
        lines.append(f"Details: {comment[:500]}")
    lines.append("")
    lines += extra
    lines += [
        f"Review it on the dashboard: {APP_BASE_URL}/admin/dashboard",
    ]
    body = "\n".join(lines)
    subject = f"PharmaFind: new report ({reason})"

    for email in admin_emails:
        _send_email(email, subject, body)