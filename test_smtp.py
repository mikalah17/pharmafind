from dotenv import load_dotenv
load_dotenv()
import notifications
print(notifications._send_email("mikalahquisumbing@gmail.com", "PharmaFind test", "working"))