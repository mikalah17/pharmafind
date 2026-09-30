import re, pathlib

TOKEN = '<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">'
form_re = re.compile(r'<form\b[^>]*method="post"[^>]*>', re.I)

for path in pathlib.Path("templates").glob("*.html"):
    text = path.read_text(encoding="utf-8")
    out, pos = [], 0
    for m in form_re.finditer(text):
        out.append(text[pos:m.end()])
        if "csrf_token" not in text[m.end():m.end() + 120]:
            out.append("\n" + TOKEN)
        pos = m.end()
    out.append(text[pos:])
    new = "".join(out)
    if new != text:
        path.write_text(new, encoding="utf-8")
        print("updated", path)