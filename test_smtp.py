from dotenv import load_dotenv
load_dotenv()
import os, smtplib

s = smtplib.SMTP(os.environ.get("SMTP_HOST", "smtp.gmail.com"),
                 int(os.environ.get("SMTP_PORT", "587")), timeout=10)
s.set_debuglevel(1)
s.starttls()
s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
print("LOGIN OK")
s.quit()