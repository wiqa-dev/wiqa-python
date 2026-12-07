# Wiqa (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/wiqa.svg)](https://pypi.org/project/wiqa/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Know who tried, from where, and how to close it.**

Wiqa is an open-source security layer that runs *inside* your app, not in front of it. It sees the request, and it also sees the exact query your code is about to send to the database, so it can tell "someone tried" apart from "the attack actually reached your database". It explains every finding in Arabic and English. Nothing leaves your server.

This repository is the Python library for **FastAPI, Starlette, Flask and Django** (any ASGI or WSGI app), with **MongoDB** (pymongo, Motor) and **SQL through SQLAlchemy or the Django ORM**. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · [العربي ↓](#بالعربي)

> Early release (v0.8). Read [What it does not do](#what-it-does-not-do-yet) before relying on it.

## What it catches

| Attack | Example | What happens without protection |
|---|---|---|
| NoSQL operator injection | `{"username": "admin", "password": {"$ne": ""}}` | Login as admin without the password |
| JavaScript injection in MongoDB | `' \|\| '1'=='1` inside a `$where` | Dumps every document |
| Regex DoS (ReDoS) | `GET /search?q=(a+)+$` into `$regex` | One request keeps the database busy |
| SQL injection | `' UNION SELECT password FROM users --` (SQLAlchemy, Django, psycopg, asyncpg, PyMySQL) | Reads or changes any table |
| XSS in input | `<script>…</script>`, `onerror=`, `javascript:` | Runs code in other users' browsers |
| Command injection | `8.8.8.8; cat /etc/passwd` into `subprocess.run(..., shell=True)` | Runs any command on your server |
| Path traversal | `../../.env` into `open(os.path.join("uploads", name))` | Reads or deletes files outside the folder |
| SSRF | `http://169.254.169.254/` into a "fetch this URL" feature | Reaches internal services and cloud keys |
| IDOR (opt-in) | `GET /orders/2001` while logged in as someone else | Reads or changes other users' records |
| Login brute force (opt-in) | Thousands of passwords against `/login` | Takes over accounts with weak passwords |
| Error leaks | A 500 page with a traceback or `DEBUG = True` | Shows file paths, queries, sometimes secrets |
| Unsafe deserialization | A pickled object in a cookie, `yaml.load` of user text | Runs the attacker's code on your server |
| Weak password hashing (warning) | `md5(password)` | A leaked database is cracked in hours |
| Disguised uploads | `avatar.jpg` that is really a page with `<script>`, an SVG with `onload=`, `shell.php` | Steals the account of whoever opens it, or runs on the server |
| Cross-site requests (CSRF, logged by default) | Another site makes a signed-in user's browser post to `/transfer` | Acts as the user without them knowing |
| JWT misuse (warning) | `"secret"` as the key, `verify_signature: False`, `alg: none` | Forged tokens, sign in as anyone |

## How it decides (and why Arabic text is safe)

1. **Request check:** every query-string, form and JSON value is scanned for XSS, ReDoS and MongoDB operators.
2. **Query check:** Wiqa hooks pymongo/Motor, SQLAlchemy and Django's database connections, plus `subprocess`/`os.system`, file opens and outbound name resolution. When a query runs, it asks: *did a value the user sent end up in a dangerous place?* An operator object that came from the request, user text inside `$where`, a user-typed pattern in `$regex`, or user text that breaks out of a SQL string literal.

A finding at step 2 is confirmed: the attack reached your database, a shell command, a file path or an outbound connection. Parameterized SQL and app-written operators never trigger it, whatever the user typed.

**False-positive test:** 84,344 real Arabic texts (Tatoeba in Modern Standard, Egyptian and Moroccan Arabic, 1,040 Arabic Wikipedia articles, 11,967 Arabic names from Wikidata) went through every check. **0 were flagged.** About 36 µs per text for all checks. Reproduce it with `python -m bench.arabic_false_positives`.

## Install and use

```bash
pip install wiqa
```

```python
from fastapi import FastAPI
from wiqa import WiqaMiddleware

app = FastAPI()
app.add_middleware(WiqaMiddleware, mode="monitor")  # log only. Switch to "block" when you trust it.
```

**Flask:**

```python
from wiqa import WiqaWSGIMiddleware

app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="monitor")
```

**Django** (`wsgi.py`; for `asgi.py` use `WiqaMiddleware` the same way):

```python
from django.core.wsgi import get_wsgi_application
from wiqa import WiqaWSGIMiddleware

application = WiqaWSGIMiddleware(get_wsgi_application(), mode="monitor")
```

Both take exactly the same options as `WiqaMiddleware` below.

That is all. The database guards install themselves for whichever drivers are present (pymongo, Motor, SQLAlchemy, Django). If you use CORS, add Wiqa **before** `CORSMiddleware` so blocked responses still carry CORS headers.

- `monitor`: nothing changes for your users. Each finding is logged on the `wiqa` logger, with the reason and how to fix it.
- `block`: the request gets `403` before the query reaches the database, even if your code catches exceptions with `try/except Exception`.
- `on_finding=callback`: called as `callback(finding, path)` for each finding, to send it to your own alerts.
- `guard_queries=False`: request checks only.

### What a blocked user sees

```json
{"detail": "تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.",
 "error": "blocked_by_wiqa", "kind": "xss", "reference": "9f3a1c2e"}
```

`detail` is what FastAPI frontends already show, so most apps display it with no change. The explanation and the fix stay in your logs; the user only gets a `reference` that matches the log line (`ref=9f3a1c2e`), so support can find the exact event. Change the text with `block_message="..."`.

### Temporary bans for repeat attackers (optional)

```python
app.add_middleware(
    WiqaMiddleware,
    mode="block",
    ban_after=5,                          # 5 attacking requests within ban_minutes -> banned
    ban_minutes=15,                       # default 15
    client_ip_header="cf-connecting-ip",  # behind Cloudflare. nginx: "x-real-ip" or "x-forwarded-for"
    # trusted_proxies=1,  # X-Forwarded-For is read from the right: how many proxies of yours add to it
)
```

Off by default (`ban_after=None`). A banned client gets `403` with `error: "banned_by_wiqa"` and a `Retry-After` header. In `monitor` mode nobody is banned; the log says `would-ban` instead, so you can pick a threshold safely.

Behind a proxy every request seems to come from the proxy, so **set `client_ip_header`** or one attacker could get everyone banned. Wiqa logs a warning if bans are on and it sees a proxy without that setting, and it never bans loopback addresses. Set it only when a proxy you control rewrites that header, or users could fake it. Bans live in memory per process: with several workers each keeps its own count, and a restart clears them.

### Stop users opening each other's records (IDOR, opt-in)

Tell Wiqa who the user is, and which records have an owner:

```python
from wiqa import owned_by, set_user

owned_by("orders", "owner_id")                      # MongoDB collection
owned_by(Invoice, "owner_id")                       # SQLAlchemy model or Django model
owned_by("projects", "owner_id", shared_if=lambda p: p.get("public"))  # public records pass

async def current_user(...):                        # your existing auth dependency
    user = ...
    set_user(user.id, also=[user.company_id], admin=user.is_admin)
    return user
```

A request is flagged only when **the user named the record** (its id is in the URL path or in an id-like field such as `order_id`), the record came back from the database, and **its owner is someone else**. The order of ids is never a signal: a user opening their own orders 1050, 1051 … 1056 is never stopped, while one walking through other users' ids is, and with `ban_after` gets banned. Shared records (`also=`), admins and `shared_if` never fire, and requests without `set_user` are not checked. On MongoDB, `update_one`/`delete_one` on someone else's record are stopped before they run (one extra lookup of the owner field).

New rule on a live app? Start it with `owned_by("orders", "owner_id", monitor=True)`: that rule only logs, even when the middleware is in `block`, so you can check a week of logs before enforcing it.

### Login brute force, error pages and settings

```python
app.add_middleware(WiqaMiddleware, mode="block", login_limit=5, login_minutes=15)
```

- `login_limit`: after 5 failed sign-ins (a request with a `password`/`otp`/`pin` field answered 400/401/403) on one account from one address, that login endpoint answers `429` for that address for `login_minutes`. A success on that same account clears its count (typos are forgiven); logging into your own account does not clear guesses at someone else's, and 4× `login_limit` failures across any accounts lock the address too. Requests without a password field (an expired token answered 401) never count, and the rest of the app keeps working for that address. Off by default.
- `hide_errors` (on by default): in `block`, a 5xx page that shows a traceback, a debug page or a database error name is replaced with a short message and a `reference`; the original is logged. Clean error responses pass untouched. In `monitor` it is only logged.
- Settings, warned once per process in the log: a session cookie without `HttpOnly` (or without `Secure` over HTTPS), CORS that sends credentials to `*` or `null`, and `DEBUG` left on.

### Code weaknesses it points out

These are about how the code is written, not about one request, so they are logged once per process and never block: a password from the request hashed with `md5`/`sha1`; a JWT HMAC secret that is short or well known; `jwt.decode` with the signature check off or `"none"` allowed (PyJWT and python-jose). Loading user data with `pickle.loads`, `yaml.unsafe_load` or `yaml.load` with `Loader`/`UnsafeLoader` is an attack (`safe_load` and `full_load` cannot run code and pass), so it is blocked in `block` mode before the data is loaded.

Raw values (passwords, search text) are never logged. No dependencies, no network calls, no telemetry.

### Uploaded files

`multipart/form-data` bodies up to `max_upload` bytes (default 20 MB) are read once and each file is judged by its **content**, not its name: an "image", PDF or video that is really a web page with script, a program, or has PHP hidden inside; an SVG or HTML file with script; a `.php`/`.jsp`/`.asp` file with server code; a `.htaccess` or `web.config`. Real photos, PDFs, Office files, CSVs, plain SVG drawings and a PNG renamed to `.jpg` pass. File names join the request's text, so `../../.env` as a file name is caught by the path guard when the app uses it, and text fields are scanned like any form.

### Requests forged by another site (CSRF)

A finding needs a method that changes things (POST, PUT, PATCH, DELETE), this site's cookies, no `Authorization` header, and the **browser itself** saying the request came from another site (`Sec-Fetch-Site: cross-site`, or an `Origin` of another site). Integrations and webhooks between servers, mobile apps, your own subdomains, token-based APIs and `Origin: null` are never judged. By default it is only **logged**, because some real flows look like this (a payment page posting back through the browser). Add those to `trusted_origins=["https://accept.paymob.com"]`, and once the log is clean switch on `cross_site="block"`.

### Monthly report in Arabic

```python
app.add_middleware(WiqaMiddleware, mode="block", events_file="/var/log/wiqa/events.jsonl")
```

```bash
python -m wiqa.report /var/log/wiqa/events.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
```

One self-contained page for the site owner: attempts, how many were stopped, kinds, most attacked pages, days, bans, and code weaknesses to fix. The events file holds times, kinds, paths and addresses only, never what the attacker typed.

## Try it yourself (the demo)

`demo/vulnerable_app.py` is a small FastAPI + MongoDB app with bugs on purpose (in-memory database, fake users).

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"        # Windows: .venv\Scripts\pip
.venv/bin/python -m demo.attack          # same attacks, without and with wiqa
.venv/bin/python -m pytest -q            # 186 tests
```

## What it does not do (yet)

- SQL is covered through SQLAlchemy, the Django ORM (including `raw()` and `connection.cursor()`), psycopg 3, psycopg2 (connections made with `psycopg2.connect()` and no custom `cursor_factory`), asyncpg and PyMySQL. Raw `sqlite3` and `mysqlclient` calls are not hooked.
- With WSGI (Flask, Django), queries that run while a streaming response is being sent are not checked at the query level.
- Command injection: a value placed safely in a list (`shell=False`) is never flagged, except when it is an option such as `--output=...` (put `--` before user values). A program name chosen by the user is not checked.
- Path traversal: only paths built from user input are checked; the app's own paths never fire.
- IDOR: MongoDB `find()` cursors by id, SQLAlchemy bulk `update()`/`delete()` statements and raw SQL are not checked yet; `find_one`, ORM objects and Django models are.
- SSRF: the host the user sent is checked after DNS. A public URL that **redirects** to an internal address is not caught yet: turn redirects off (`follow_redirects=False`) for user URLs. `uvloop` resolution is not hooked. Hosts in `Referer`/`User-Agent` and the request's own `Host` are never treated as user-chosen. IDOR checks `find_one` and single-document writes, not `find()` lists or aggregations.
- XSS is detected in the **input**. It does not encode your output, so keep escaping in your templates.
- In `block` mode any user text inside `$where` is refused, even harmless text, because that code shape is unsafe by design.
- A field that legitimately accepts HTML or regex (a code editor, a rich-text body) will be flagged by the request check. Use `monitor` first and see.
- The ReDoS check looks for nested quantifiers. It is a heuristic, not a full regex analyser.
- Bans and login locks are per process and in memory. There is no general rate limiting.
- It is not a replacement for fixing the code: type your Pydantic fields as `str`, use `re.escape()` on user text, and bind SQL parameters.

## Roadmap

- **Done in 0.3:** a short end-user message with a reference id, temporary bans for repeat attackers.
- **Done in 0.4:** Flask, Django and any WSGI app; the Django ORM SQL guard.
- **Done in 0.5:** command injection, path traversal and SSRF, checked at the call itself.
- **Done in 0.6:** IDOR through ownership rules.
- **Done in 0.7:** login brute force, leaked error pages, cookie/CORS/DEBUG warnings.
- **Done in 0.8:** unsafe deserialization, weak password hashing, JWT misuse.
- **Done in 0.9:** disguised uploads, cross-site requests, psycopg/asyncpg/PyMySQL, the Arabic monthly report.
- **Next:** real-world runs, an optional dashboard, WhatsApp alerts, Node.js.

## Security

Found a way past Wiqa? Please report it privately. See [SECURITY.md](SECURITY.md).

---

<div dir="rtl">

## بالعربي

**اعرف مين حاول، ومنين، وإزاي تقفلها.**

وِقاء طبقة حماية مفتوحة المصدر بتتركّب جوه تطبيقك، مش قدامه. بتشوف الطلب، وبتشوف كمان الـquery اللي الكود بتاعك هيبعتها للداتابيز بالظبط. عشان كده بتفرّق بين "حد حاول" و"الهجمة وصلت فعلًا للداتابيز". وبتشرح كل حاجة بالعربي. وبيانات عملائك عمرها ما بتخرج من سيرفرك.

الريبو ده هو مكتبة بايثون لـ **FastAPI وFlask وDjango** مع **MongoDB** (pymongo وMotor) و**SQL عن طريق SQLAlchemy أو الـ ORM بتاع Django**.

### بتمسك إيه

- **حقن أوامر MongoDB**، زي `{"$ne": ""}` في خانة الباسورد، اللي بيدخّل المهاجم كأدمن من غير باسورد.
- **حقن JavaScript** جوه `$where`.
- **ReDoS**، يعني نص بحث متصمم عشان يوقّف الداتابيز.
- **SQL injection**، زي `' UNION SELECT ...`.
- **XSS**، زي `<script>` أو `onerror=` في أي مدخل.
- **حقن أوامر السيرفر** (command injection)، زي `; cat /etc/passwd` في أمر بيتنفذ بـ `shell=True`.
- **الخروج من الفولدر** (path traversal)، زي `../../.env` في اسم ملف.
- **SSRF**، يعني رابط من اليوزر يخلّي السيرفر يكلّم حاجة داخلية زي `169.254.169.254` أو `localhost`.
- **IDOR**، يعني يوزر يغيّر الرقم في الرابط ويفتح طلب أو فاتورة بتاعة حد تاني. ده بيشتغل لما تقول للمكتبة مين اليوزر (`set_user`) وإيه اللي ليه صاحب (`owned_by`). واللي بيفتح حاجاته هو بالترتيب عمره ما بيتمنع.
- **تخمين الباسورد** (`login_limit`)، وصفحات الخطأ اللي بتطلّع أسرار الكود، وإعدادات خطر زي cookie من غير HttpOnly أو DEBUG شغال.
- **ملفات متنكرة**: صورة هي في الحقيقة صفحة فيها كود، أو SVG فيه سكريبت، أو ملف PHP.
- **طلب من موقع تاني باسم المستخدم** (CSRF): بيتسجل بس افتراضيًا عشان التكاملات، وتقدر تشغّل المنع بـ `cross_site="block"`.
- **تقرير شهري بالعربي** لصاحب الموقع: `python -m wiqa.report events.jsonl --site "اسم الموقع"`.
- **pickle أو yaml** على بيانات جاية من اليوزر (بتتمنع)، و**باسورد متخزن بـ md5**، و**JWT بـ secret ضعيف أو من غير تحقق من التوقيع** (تحذير في اللوج).

### هل هتمنع العربي؟

لأ. جرّبناها على **84,344 نص عربي حقيقي** (فصحى ومصري ومغربي، ومقالات من ويكيبيديا، وأسامي عربي)، **ولا نص واحد اتمسك غلط**.

### الاستخدام

سطرين: `app.add_middleware(WiqaMiddleware, mode="monitor")` في FastAPI، أو `app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="monitor")` في Flask، أو `application = WiqaWSGIMiddleware(get_wsgi_application(), mode="monitor")` في Django. ابدأ بـ `monitor`: بيسجّل بس، ومش بيغيّر حاجة لمستخدمينك. ولما تطمّن، حوّل لـ `block`. القيم الحساسة زي الباسوردات عمرها ما بتتكتب في اللوج.

### اللي لسه مش بتعمله

### الرسالة والحظر

في `block` المستخدم بيشوف رسالة قصيرة في `detail` ورقم مرجع (`reference`)، والشرح والحل بيفضلوا في اللوج بس. تقدر تغيّر الرسالة بـ `block_message="..."`.

ولو عايز تحظر اللي بيكرر الهجوم: `ban_after=5, ban_minutes=15`. ولو السيرفر ورا Cloudflare أو nginx لازم تحط `client_ip_header="cf-connecting-ip"` (أو `x-real-ip`، ولو `x-forwarded-for` بيتقري من اليمين)، وإلا كل الناس هتبان جاية من نفس العنوان. في `monitor` مفيش حظر، بس اللوج بيقولك `would-ban`.

### اللي لسه مش بتعمله

SQL عن طريق SQLAlchemy والـ ORM بتاع Django وpsycopg وasyncpg وPyMySQL، لكن مش sqlite3 المباشر. والـ SSRF مش بيمسك الرابط اللي بيعمل redirect لعنوان داخلي لسه. الـXSS بيتمسك في المدخل، مش في عرض الصفحة. الحظر في الذاكرة ولكل process لوحده. وهي مش بديل إنك تصلّح الكود.

لو لقيت ثغرة في وِقاء نفسها، شوف [SECURITY.md](SECURITY.md).

</div>

---

License: [Apache-2.0](LICENSE)
