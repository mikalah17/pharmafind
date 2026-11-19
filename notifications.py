"""
notifications.py - Email alerts for PharmaFind

Customers follow a specific medicine at a specific pharmacy branch. When that
listing goes back in stock, goes out of stock, or changes price while in stock,
every follower who has email alerts turned on (and has confirmed their email)
gets one email.

Administrators also get an email whenever a customer reports a pharmacy or a
review (see notify_admins_of_report). Admins need an email saved on their
account page for this to reach them.

The person who filed a report gets two emails about it: one right away saying it
was received (notify_reporter_of_report_received), and one after an admin has
dealt with it (notify_reporters_of_outcome). Both only go to confirmed email
addresses, the same rule the stock alerts follow.

Pharmacy staff get one email when their account is fully set up: their email is
confirmed, the pharmacy owner has approved them, and an admin has verified their PRC
license (see notify_staff_fully_verified). They also get an email if the owner declines
their request or removes them (notify_staff_access_ended), and the pharmacy owner gets
one when someone asks to join (notify_owners_of_staff_request).

Emails are sent through SMTP (e.g. Gmail) if SMTP_USER and SMTP_PASSWORD are
set in .env, otherwise through SendGrid if its key is set, otherwise they are
printed to the console.
"""

import base64
import os
import smtplib
from datetime import datetime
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


def _send_email(to_email, subject, body_text, reply_to=None, attachments=None):
    """Sends one email. Tries SMTP, then SendGrid, then prints to the console.

    reply_to: optional address that "Reply" should go to.
    attachments: optional list of (filename, mimetype, bytes), e.g. ("shot.png", "image/png", data).
    """
    if SMTP_USER and SMTP_PASSWORD:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = SMTP_FROM
        msg["To"] = to_email
        if reply_to:
            msg["Reply-To"] = reply_to
        msg.set_content(body_text)
        for filename, mimetype, data in (attachments or []):
            maintype, _, subtype = mimetype.partition("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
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
        if reply_to:
            payload["reply_to"] = {"email": reply_to}
        if attachments:
            payload["attachments"] = [
                {"content": base64.b64encode(data).decode("ascii"), "filename": filename,
                 "type": mimetype, "disposition": "attachment"}
                for filename, mimetype, data in attachments
            ]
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
        cur.execute("SELECT created_at, staff_user_id FROM reports WHERE report_id = %s", (report_id,))
        created = cur.fetchone()
        ref = report_reference(report_id, created["created_at"] if created else None)
        reporter = "A pharmacy" if created and created["staff_user_id"] else "A customer"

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
        f"{reporter} reported {what}.",
        "",
        f"Reference: {ref}",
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


# ---------------------------------------------------------------------------
# Emails to the customer who filed a report
# ---------------------------------------------------------------------------

def report_reference(report_id, created_at=None):
    """Reference number shown to people, e.g. PF-2026-000007. Built from the report id
    and the year it was filed, so nothing extra is stored in the database."""
    year = (created_at or datetime.now()).year
    return f"PF-{year}-{int(report_id):06d}"


def _describe_report_target(cur, target_type, target_id):
    """Short phrase for what was reported, e.g. 'the pharmacy "Botica X"'."""
    if target_type == "pharmacy":
        cur.execute("SELECT name FROM pharmacies WHERE pharmacy_id = %s", (target_id,))
        row = cur.fetchone()
        return f'the pharmacy "{row["name"]}"' if row else "a pharmacy"

    cur.execute(
        """SELECT p.name
           FROM reviews r JOIN pharmacies p ON r.pharmacy_id = p.pharmacy_id
           WHERE r.review_id = %s""",
        (target_id,)
    )
    row = cur.fetchone()
    return f'a review of "{row["name"]}"' if row else "a review"


def _load_reports_for_email(cur, report_ids):
    """The report plus the reporter's email, for the given report ids."""
    report_ids = [int(r) for r in report_ids]
    if not report_ids:
        return []
    placeholders = ",".join(["%s"] * len(report_ids))
    cur.execute(
        f"""SELECT rp.report_id, rp.created_at, rp.target_type, rp.target_id, rp.reason,
                   c.email, c.full_name, c.email_verified_at
            FROM reports rp
            JOIN customers c ON c.customer_id = rp.customer_id
            WHERE rp.report_id IN ({placeholders})""",
        tuple(report_ids)
    )
    return cur.fetchall()


def _salutation(full_name):
    parts = (full_name or "").split()
    return f"Dear {parts[0]}," if parts else "Dear PharmaFind user,"


def notify_reporter_of_report_received(report_id):
    """Tells the customer we got their report and that the admins will review it."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        rows = _load_reports_for_email(cur, [report_id])
        if not rows:
            return
        report = rows[0]
        # Same rule as the stock alerts: never email an address nobody has confirmed.
        if not report["email_verified_at"]:
            return
        what = _describe_report_target(cur, report["target_type"], report["target_id"])
    finally:
        cur.close()
        conn.close()

    ref = report_reference(report["report_id"], report["created_at"])
    body = "\n".join([
        _salutation(report["full_name"]),
        "",
        f"Thank you for submitting a report regarding {what}. "
        "This email confirms that we have received it.",
        "",
        f"Reference number: {ref}",
        f"Reason provided: {report['reason']}",
        "",
        "Our administrators will review your report and take appropriate action in accordance "
        "with our guidelines. You will receive another email once the review has been completed.",
        "",
        "No further action is required on your part.",
        "",
        "Sincerely,",
        "The PharmaFind Team",
    ])
    _send_email(report["email"],
                f"PharmaFind: Your report has been received ({ref})", body)


def notify_reporters_of_outcome(report_ids, outcome):
    """Emails each reporter what the admin decided.

    outcome is 'dismissed' (no action needed) or 'action_taken' (the pharmacy or
    review was removed). Rejected/removed reasons are not shared with the reporter."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    emails = []
    try:
        for report in _load_reports_for_email(cur, report_ids):
            if not report["email_verified_at"]:
                continue
            what = _describe_report_target(cur, report["target_type"], report["target_id"])
            ref = report_reference(report["report_id"], report["created_at"])

            if outcome == "dismissed":
                result = [
                    "Outcome: No action required.",
                    "After careful review, our team determined that the reported content does not "
                    "violate our guidelines. No changes have been made.",
                ]
            else:
                removed = "pharmacy" if report["target_type"] == "pharmacy" else "review"
                result = [
                    "Outcome: Action taken.",
                    f"Following our review, the reported {removed} has been removed from PharmaFind.",
                ]

            body = "\n".join([
                _salutation(report["full_name"]),
                "",
                f"We have completed our review of your report (Ref. {ref}) "
                f"regarding {what}.",
                "",
            ] + result + [
                "",
                "Thank you for helping us keep PharmaFind accurate and safe.",
                "",
                "Sincerely,",
                "The PharmaFind Team",
            ])
            emails.append((report["email"], ref, body))
    finally:
        cur.close()
        conn.close()

    # Send after the database connection is closed, and keep going if one fails.
    for to_email, ref, body in emails:
        try:
            _send_email(to_email, f"PharmaFind: Update on your report ({ref})", body)
        except Exception as exc:
            print(f"[notifications] Could not send report outcome email: {exc}")


# ---------------------------------------------------------------------------
# Email to a staff member once their account is fully set up
# ---------------------------------------------------------------------------

def notify_staff_fully_verified(user_id):
    """Emails a staff member once all three things are true:
      1. they confirmed their email address,
      2. the pharmacy owner approved them, and
      3. a PharmaFind admin verified their PRC license.

    Safe to call after any of those steps: if something is still missing it does nothing.
    It only ever sends once per person (it leaves a marker row in activity_log, so an admin
    un-verifying and re-verifying doesn't send a second email)."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """SELECT u.user_id, u.username, u.email, u.pharmacy_id, p.name AS pharmacy_name
               FROM pharmacy_users u
               JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
               WHERE u.user_id = %s AND u.role = 'staff'
                 AND u.status = 'approved'
                 AND u.prc_verified_at IS NOT NULL
                 AND u.email_verified_at IS NOT NULL
                 AND p.is_deleted = FALSE""",
            (user_id,)
        )
        staff = cur.fetchone()
        if not staff:
            return

        cur.execute(
            """SELECT 1 FROM activity_log
               WHERE action = 'staff_setup_emailed' AND target_type = 'staff' AND target_id = %s
               LIMIT 1""",
            (user_id,)
        )
        if cur.fetchone():
            return

        # Write the marker first, so two steps finishing at the same moment can't both send.
        cur.execute(
            """INSERT INTO activity_log (category, action, actor_type, pharmacy_id, target_type, target_id)
               VALUES ('team', 'staff_setup_emailed', 'system', %s, 'staff', %s)""",
            (staff["pharmacy_id"], user_id)
        )
        conn.commit()
        marker_id = cur.lastrowid

        body = "\n".join([
            f"Hello {staff['username']},",
            "",
            f"Good news! Your PharmaFind staff account for {staff['pharmacy_name']} is now fully set up:",
            "",
            "  - Your email address is confirmed",
            "  - The pharmacy owner has approved your account",
            "  - A PharmaFind administrator has verified your PRC license",
            "",
            f"You can log in here: {APP_BASE_URL}/staff/login",
            "",
            "Sincerely,",
            "The PharmaFind Team",
        ])
        sent = _send_email(staff["email"], "PharmaFind: Your staff account is verified", body)
        if not sent:
            # Nothing went out, so remove the marker and let a later step try again.
            cur.execute("DELETE FROM activity_log WHERE log_id = %s", (marker_id,))
            conn.commit()
    finally:
        cur.close()
        conn.close()


# ---------------------------------------------------------------------------
# Emails about staff requests: to the owner, and to staff who lose access
# ---------------------------------------------------------------------------

def notify_owners_of_staff_request(user_id):
    """Tells the pharmacy's owner that someone asked to join as staff.
    Goes to every owner of that pharmacy whose email is confirmed. It names only the
    username; the owner sees the rest on the Team page."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """SELECT u.username, u.pharmacy_id, p.name AS pharmacy_name
               FROM pharmacy_users u JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
               WHERE u.user_id = %s AND u.role = 'staff'""",
            (user_id,)
        )
        staff = cur.fetchone()
        if not staff:
            return
        cur.execute(
            """SELECT username, email FROM pharmacy_users
               WHERE pharmacy_id = %s AND role = 'owner' AND status = 'approved'
                 AND email_verified_at IS NOT NULL""",
            (staff["pharmacy_id"],)
        )
        owners = cur.fetchall()
    finally:
        cur.close()
        conn.close()

    for owner in owners:
        body = "\n".join([
            f"Hello {owner['username']},",
            "",
            f"{staff['username']} has asked to join the staff of {staff['pharmacy_name']} on PharmaFind.",
            "",
            "Please review the request on your Team page and approve or decline it:",
            f"{APP_BASE_URL}/staff/team",
            "",
            "They also need a PharmaFind administrator to verify their PRC license before they "
            "can log in. If you don't recognise this person, decline the request.",
            "",
            "Sincerely,",
            "The PharmaFind Team",
        ])
        _send_email(owner["email"], f"PharmaFind: {staff['username']} wants to join {staff['pharmacy_name']}", body)


def notify_staff_access_ended(user_id, previous_status):
    """Emails a staff member whose request the owner declined (previous_status 'pending')
    or who the owner removed from the team (previous_status 'approved').
    Only goes to a confirmed email address, like the other emails."""
    conn = get_connection()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(
            """SELECT u.username, u.email, u.email_verified_at, p.name AS pharmacy_name
               FROM pharmacy_users u JOIN pharmacies p ON p.pharmacy_id = u.pharmacy_id
               WHERE u.user_id = %s AND u.role = 'staff'""",
            (user_id,)
        )
        staff = cur.fetchone()
    finally:
        cur.close()
        conn.close()

    if not staff or not staff["email_verified_at"]:
        return

    if previous_status == "approved":
        subject = f"PharmaFind: Your access to {staff['pharmacy_name']} was removed"
        what = (f"The owner of {staff['pharmacy_name']} has removed your access to its staff account on "
                "PharmaFind. You can no longer log in as staff for this pharmacy.")
    else:
        subject = f"PharmaFind: Your request to join {staff['pharmacy_name']} was declined"
        what = (f"The owner of {staff['pharmacy_name']} has declined your request to join its staff on "
                "PharmaFind, so you won't be able to log in as staff for this pharmacy.")

    body = "\n".join([
        f"Hello {staff['username']},",
        "",
        what,
        "",
        "If you think this is a mistake, please contact the pharmacy owner directly.",
        "",
        "Sincerely,",
        "The PharmaFind Team",
    ])
    _send_email(staff["email"], subject, body)

# ---------------------------------------------------------------------------
# "Report an Issue" page: goes to the PharmaFind inbox, replies go to the user
# ---------------------------------------------------------------------------

ISSUE_REPORT_EMAIL = os.environ.get("ISSUE_REPORT_EMAIL", "pharmafind.ph@gmail.com")


def send_issue_report(reference, name, email, category, page, message,
                      account_label=None, screenshot=None):
    """Emails one issue report to the PharmaFind inbox.

    Reply-To is set to the user's address, so pressing Reply in Gmail answers the
    user directly. screenshot is optional: (filename, mimetype, bytes).
    Returns True if the email was sent."""
    def one_line(value):
        return " ".join(str(value or "").split())

    name, email, category, page = one_line(name), one_line(email), one_line(category), one_line(page)
    lines = [
        f"Reference: {reference}",
        f"Category: {category}",
        f"From: {name} <{email}>",
    ]
    if account_label:
        lines.append(f"Signed in as: {account_label}")
    if page:
        lines.append(f"Page: {page}")
    lines.append(f"Screenshot: {'attached' if screenshot else 'none'}")
    lines += ["", "Message:", message, "", "-" * 40,
              "Press Reply to answer the user directly (Reply-To is set to their email)."]

    subject = f"[PharmaFind Issue {reference}] {category}"
    return _send_email(ISSUE_REPORT_EMAIL, subject, "\n".join(lines),
                       reply_to=email,
                       attachments=[screenshot] if screenshot else None)