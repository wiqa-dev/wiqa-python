# Wiqa (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/wiqa.svg)](https://pypi.org/project/wiqa/)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE)

**Know who tried, from where, and how to close it.**

Wiqa is an open-source security layer that runs *inside* your app, not in front of it. It sees the request, and it also sees the exact query your code is about to send to the database, so it can tell "someone tried" apart from "the attack actually reached your database". It explains every finding in Arabic and English. Nothing leaves your server.

This repository is the Python library for **FastAPI, Starlette, Flask and Django** (any ASGI or WSGI app), with **MongoDB** (pymongo, Motor) and **SQL through SQLAlchemy, the Django ORM, psycopg, asyncpg, PyMySQL, mysqlclient, mysql-connector-python, aiomysql, sqlite3 or aiosqlite**. The checks run in the same Rust engine as [wiqa-node](https://github.com/wiqa-dev/wiqa-node), so both libraries give the same answer for the same input. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · [العربي ↓](#بالعربي)

> Early release (v0.13). Read [What it does not do](#what-it-does-not-do-yet) before relying on it.

### New in 0.13

- `paths`: one path can be watched only (`"monitor"`), or spared one check, while the rest of the app stays in `block`.
- Someone else's record is caught when the statement names it through `OR`, `BETWEEN` or a `CAST` too.
- SQL is read by the rules of the server it goes to: a backslash inside `"..."` on MySQL, `E'...'` and `#>>` on PostgreSQL. Text could hide behind these before.

**Updating:** `pip install -U wiqa`, then restart the app. Your code stays as it is. All changes: [releases](https://github.com/wiqa-dev/wiqa-python/releases).

## What it catches

| Attack | Example | What happens without protection |
|---|---|---|
| NoSQL operator injection | `{"username": "admin", "password": {"$ne": ""}}` | Login as admin without the password |
| JavaScript injection in MongoDB | `' \|\| '1'=='1` inside a `$where` | Dumps every document |
| Regex DoS (ReDoS) | `GET /search?q=(a+)+$` into `$regex` | One request keeps the database busy |
| SQL injection | `' UNION SELECT password FROM users --` (SQLAlchemy, Django, and the PostgreSQL, MySQL and SQLite drivers) | Reads or changes any table |
| XSS in input | `<script>…</script>`, `onerror=`, `javascript:` | Runs code in other users' browsers |
| Command injection | `8.8.8.8; cat /etc/passwd` into `subprocess.run(..., shell=True)` | Runs any command on your server |
| Path traversal | `../../.env` into `open(os.path.join("uploads", name))` | Reads or deletes files outside the folder |
| SSRF | `http://169.254.169.254/` into a "fetch this URL" feature | Reaches internal services and cloud keys |
| IDOR (opt-in) | `GET /orders/2001` while logged in as someone else | Reads or changes other users' records |
| Login brute force (opt-in) | Thousands of passwords against `/login` | Takes over accounts with weak passwords |
| Error leaks | A 500 page with a traceback or `DEBUG = True` | Shows file paths, queries, sometimes secrets |
| Unsafe deserialization | A pickled object in a cookie, `yaml.load` of user text | Runs the attacker's code on your server |
| Template injection | `{{ config }}` typed into a name that goes into `render_template_string("Hi " + name)` (Jinja2, Django, Mako) | Runs the attacker's code on your server |
| XML external entities | `<!ENTITY x SYSTEM "file:///etc/passwd">` in a document parsed by `lxml` | Reads files from the server |
| Weak password hashing (warning) | `md5(password)` | A leaked database is cracked in hours |
| Disguised uploads | `avatar.jpg` that is really a page with `<script>`, an SVG with `onload=`, `shell.php` | Steals the account of whoever opens it, or runs on the server |
| Cross-site requests (CSRF, logged by default) | Another site makes a signed-in user's browser post to `/transfer` | Acts as the user without them knowing |
| JWT misuse (warning) | `"secret"` as the key, `verify_signature: False`, `alg: none` | Forged tokens, sign in as anyone |
| Open redirect | `/login?next=//evil.example` | Your own link sends visitors to a fake copy of your site, which takes their password or OAuth code |
| Mass assignment (logged by default) | `{"name": "Ali", "role": "admin"}` saved with `User(**body)` | A user makes themself an admin or tops up their own balance |
| Second-order injection | A user named `x' OR 1=1--`, stored safely, later put into SQL by hand | The attack runs later, from a request that looks clean |

## How it decides (and why Arabic text is safe)

1. **Request check:** every query-string, form and JSON value is scanned for XSS, ReDoS and MongoDB operators.
2. **Query check:** Wiqa hooks pymongo/Motor, SQLAlchemy, Django's database connections and the SQL drivers themselves, plus `subprocess`/`os.system`, file opens and outbound name resolution. When a query runs, it asks: *did a value the user sent end up in a dangerous place?* An operator object that came from the request, user text inside `$where`, a user-typed pattern in `$regex`, or user text that breaks out of a SQL string literal.

3. **Everything the user can send counts:** query, form, JSON and text bodies, cookies, custom `X-` headers and uploaded file names, plus the same values trimmed, lower-cased, base64-decoded or parsed as JSON. For SQL and shell commands a value is also looked for as an app may have changed it first: in capitals, one item or one word of it, decoded once more, without tags or with other spaces. No length or count limit exists for an attacker to pad past: the whole request is read up to `max_body` (8 MB), and a request bigger or deeper than Wiqa can read is reported as `oversized-input` instead of being passed on unread.

A finding at step 2 is confirmed: the attack reached your database, a shell command, a file path or an outbound connection. Parameterized SQL and app-written operators never trigger it, whatever the user typed.

**False-positive test:** 84,344 real Arabic texts (Tatoeba in Modern Standard, Egyptian and Moroccan Arabic, 1,040 Arabic Wikipedia articles, 11,967 Arabic names from Wikidata) went through every check. **0 were flagged.** About 0.3 ms per text for the 30 or so checks run on each one. Reproduce it with `python -m bench.arabic_false_positives`.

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

That is all. The database guards install themselves for whichever drivers are present (pymongo, Motor, SQLAlchemy, Django and the PostgreSQL, MySQL and SQLite drivers). If you use CORS, add Wiqa **before** `CORSMiddleware` so blocked responses still carry CORS headers.

- `monitor`: nothing changes for your users. Each finding is logged on the `wiqa` logger, with the reason and how to fix it.
- `block`: the request gets `403` before the query reaches the database, even if your code catches exceptions with `try/except Exception`.
- `on_finding=callback`: called as `callback(finding, path)` for each finding, to send it to your own alerts.
- `guard_queries=False`: request checks only.
- `redirect_hosts=["pay.example.com", ".example.com"]`: other sites the app may send visitors to (a leading dot allows every subdomain). See [Open redirects](#open-redirects).
- `mass_assignment="log"`: `"block"` refuses the write in `block` mode, `"off"` turns the check off. See [Mass assignment](#mass-assignment).
- `bans_file="/var/lib/wiqa/bans"`: bans are written there, so they survive a restart and hold in every worker that uses the same file.
- `internal_hosts=["10.0.0.5:9100"]`: internal services users may name, exactly. Passes only when the user sent the address alone; a URL to it is still judged.
- `html_fields={"/admin/posts/*": ["content", "blocks.html"]}`: body fields that hold HTML on purpose, by path (`*` is one part of it). Skips the XSS check only, so clean the HTML before showing it.
- `paths={"/webhooks/github": "monitor", "/admin/posts/*": ["xss"]}`: on the first path nothing is refused and everything is still logged; on the second only the XSS check just logs, and every other check still refuses. The path has to be written exactly as declared (one final `/` is ignored, `*` is exactly one part): `//`, `..` or upper case do not get the exception. A mistake in a path or in the name of a check stops the app at start. These findings ban nobody, and a path set to `"monitor"` also answers banned addresses. The names are the kinds you see in the log.
- `max_body=8_000_000`: the largest JSON or form body that is read and judged. A bigger one is reported as `oversized-input` (and refused in `block`).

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

#### Behind nginx or Cloudflare: which header

Wiqa needs the visitor's real address for bans, login limits and the report. Pick the header from what sits in front of your app:

| In front of the app | `client_ip_header` | Also do |
|---|---|---|
| Nothing (the app faces the internet) | leave it unset | |
| nginx with `proxy_set_header X-Real-IP $remote_addr;` | `"x-real-ip"` | |
| nginx with only `X-Forwarded-For` | `"x-forwarded-for"` | `trusted_proxies=1` (one proxy of yours) |
| Cloudflare (orange cloud), then nginx | `"cf-connecting-ip"` | let the server answer only Cloudflare's addresses ([list](https://www.cloudflare.com/ips/)), or anyone can skip Cloudflare, send a fake `CF-Connecting-IP`, dodge bans and get someone else banned |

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

A request is flagged only when **the user named the record** (its id is in the URL path or in an id-like field such as `order_id`), the record came back from the database, and **its owner is someone else**. The order of ids is never a signal: a user opening their own orders 1050, 1051 … 1056 is never stopped, while one walking through other users' ids is, and with `ban_after` gets banned. Shared records (`also=`), admins and `shared_if` never fire, and requests without `set_user` are not checked. On MongoDB, `update_one`/`delete_one` on someone else's record are stopped before they run (one extra lookup of the owner field). Lists are read too: `find`, `update_many` and `delete_many` by `_id`, `id`, `uuid` or `pk` (`$in` and `$or` included) are judged record by record, while a list by a parent's id (the comments of a post) is left alone. The id is recognised in its other spellings (`02001`, ` 2001`, an upper-case UUID or ObjectId).

SQL written by hand, and SQLAlchemy's and Django's bulk `update()`/`delete()`: name the table and add `sql=True`.

```python
owned_by("orders", "owner_id", sql=True)
```

Before a `SELECT`, `UPDATE` or `DELETE` that names that table's records by an id from the request, Wiqa reads their owner column with one extra query on the same connection. The record may come from a joined table, a `WITH` or a subquery. In `block` mode, if that query fails (a timeout, a lost connection), your statement does not run and your code gets the database's error. When the column does not exist the rule is switched off, with a warning.

New rule on a live app? Start it with `owned_by("orders", "owner_id", monitor=True)`: that rule only logs, even when the middleware is in `block`, so you can check a week of logs before enforcing it.

### Login brute force, error pages and settings

```python
app.add_middleware(WiqaMiddleware, mode="block", login_limit=5, login_minutes=15)
```

- `login_limit`: after 5 failed sign-ins (a request with a `password`/`otp`/`pin` field answered 400/401/403) on one account from one address, signing in to it from there answers `429` for `login_minutes`, on every path. The path is not looked at, so a form with a password that is refused elsewhere (a sign-up answered 400) counts too, once: the same form sent again after the 400 with the same password, to correct a phone number for example, is no new guess. Where the password itself is what your sign-up refuses, answer `422` or set the path aside: `paths={"/signup": ["brute-force"]}`. A success on that same account clears its count (typos are forgiven); logging into your own account does not clear guesses at someone else's, and 4× `login_limit` failures across any accounts lock every sign-in from the address. Requests without a password field (an expired token answered 401) never count, and the rest of the app keeps working for that address. Off by default. A sign-in from the server itself (`127.0.0.1`) is never locked, so try it from another address.
- `hide_errors` (on by default): in `block`, a 5xx page that shows a traceback, a debug page or a database error name is replaced with a short message and a `reference`; the original is logged. Clean error responses pass untouched. In `monitor` it is only logged.
- Settings, warned once per process in the log: a session cookie without `HttpOnly` (or without `Secure` over HTTPS), CORS that sends credentials to `*` or `null`, and `DEBUG` left on.

### Code weaknesses it points out

These are about how the code is written, not about one request, so they are logged once per process and never block: a password from the request hashed with `md5`/`sha1`; a JWT HMAC secret that is short or well known; `jwt.decode` with the signature check off or `"none"` allowed (PyJWT and python-jose). Loading user data with `pickle.loads`, `yaml.unsafe_load` or `yaml.load` with `Loader`/`UnsafeLoader` is an attack (`safe_load` and `full_load` cannot run code and pass), so it is blocked in `block` mode before the data is loaded.

Raw values (passwords, search text) are never logged. No dependencies, no network calls, no telemetry.

### Uploaded files

`multipart/form-data` bodies are read piece by piece: up to `max_upload` bytes (default 20 MB) before your app starts, and bigger ones while your app reads them, each piece judged before the app gets it. So each file is judged by its **content**, not its name: an "image", PDF or video that is really a web page with script, a program, or has PHP hidden inside; an SVG or HTML file with script; a `.php`/`.jsp`/`.asp` file with server code; a `.htaccess` or `web.config`. Real photos, PDFs, Office files, CSVs, plain SVG drawings and a PNG renamed to `.jpg` pass. File names join the request's text, so `../../.env` as a file name is caught by the path guard when the app uses it, and text fields are scanned like any form.

### Requests forged by another site (CSRF)

A finding needs a method that changes things (POST, PUT, PATCH, DELETE), this site's cookies, no `Authorization` header, and the **browser itself** saying the request came from another site (`Sec-Fetch-Site: cross-site`, or an `Origin` of another site). Integrations and webhooks between servers, mobile apps, your own subdomains, token-based APIs and `Origin: null` are never judged. By default it is only **logged**, because some real flows look like this (a payment page posting back through the browser). Add those to `trusted_origins=["https://accept.paymob.com"]`, and once the log is clean switch on `cross_site="block"`.

### Open redirects

Wiqa reads the `Location` header the app is about to send the way a browser reads it, so `//evil.example`, `/\evil.example`, `https:evil.example`, `https:///evil.example`, `https://shop.test@evil.example`, and tabs or new lines inside the address all count as evil.example. A redirect is a finding only when it leaves this site for a host the user typed that is not in `redirect_hosts`. Redirects the app builds itself (to its login page, to a payment provider it names) never fire. A `javascript:` or `data:` address built from user text is a finding too.

### Mass assignment

`User(**request.json)`, `user.update(data)` or `{"$set": body}` let a client add a field the form never had. Wiqa looks at the write itself (SQL `INSERT`/`UPDATE` parameters through every SQL driver above, MongoDB inserts and updates): a privileged field (role, admin and staff flags, verified flags, balance and credit, plan and tier, permissions) written with the exact value the request sent for it is a finding. When the app sets the field itself (`role="user"` after reading the body), the value is the app's and nothing fires. Admins (`set_user(..., admin=True)`) are never flagged. Logged by default; `mass_assignment="block"` refuses the write in `block` mode.

### Second-order injection

An attack can be stored safely with bound parameters and go off later, when the app reads it back and puts it into SQL or a shell command by hand. The request that triggers it carries nothing suspicious. While a request runs, risky text the app reads back from its database (rows from every SQL driver above; MongoDB documents) is kept for that request only and judged like user input. Stored text used safely, ordinary names and Arabic text never fire.

### Monthly report in Arabic

```python
app.add_middleware(WiqaMiddleware, mode="block", events_file="/var/log/wiqa/events.jsonl")
```

```bash
python -m wiqa.report /var/log/wiqa/events.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
```

One self-contained page for the site owner: attempts, how many were stopped, kinds, most attacked pages, days, bans, and code weaknesses to fix. The events file holds times, kinds, paths and addresses only, never what the attacker typed. Its folder must exist and be writable by the app's user. The same tool reads the file wiqa-node writes, so a Node site gets the same report.

## Try it yourself (the demo)

`demo/vulnerable_app.py` is a small FastAPI + MongoDB app with bugs on purpose (in-memory database, fake users).

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"        # Windows: .venv\Scripts\pip
.venv/bin/python -m demo.attack          # same attacks, without and with wiqa
.venv/bin/python -m pytest -q            # 815 tests
```

## What it does not do (yet)

- SQL is covered through SQLAlchemy, the Django ORM (including `raw()` and `connection.cursor()`), psycopg 3, psycopg2, asyncpg, PyMySQL, mysqlclient, mysql-connector-python, aiomysql, sqlite3 and aiosqlite. Other drivers are not.
- A `sqlite3` or `psycopg2` connection opened before `import wiqa` is not checked. The log says so, except in an app that also uses SQLAlchemy or Django. Keep `import wiqa` above the line that connects.
- With WSGI (Flask, Django), an answer sent as a generator is guarded while it is made. A refusal after its first piece was sent stops the query, but the status is already on its way, so the visitor gets a cut answer instead of a 403.
- A value the app changes in a way of its own before it goes into raw SQL or a command: letters after the first quote replaced by others, or the text cut at an uncommon length. Common changes are looked for: Arabic letters, vowels and digits made alike, accents removed, full width signs, another name before the quote, common lengths, the text reversed. Bind the parameters there; bound values need none of this.
- A text that repeats, sign for sign, a part of the statement that could be an attack by itself (`price < 5 or stock = 0` in a search whose own SQL holds those words): it is refused, bound or not, because Wiqa cannot tell who wrote it.
- Sorting by a plain column the visitor names (`sort=name,price`): that is what the page is for, so list the columns you allow.
- Command injection: a value placed safely in a list (`shell=False`) is never flagged, except when it is an option such as `--output=...` (put `--` before user values). A program name chosen by the user is not checked.
- Path traversal: only paths built from user input are checked; the app's own paths never fire.
- IDOR in SQL needs `sql=True`. Joined tables, `WITH` and subqueries whose rows are returned are checked; a record that only decides which other rows are returned (`WHERE order_id IN (SELECT id FROM orders WHERE id = %s)`) is not, nor is one an aggregate reaches after its first `$match`. A condition on another joined table that rows have to meet (`JOIN members m ON m.order_id = o.id AND m.user_id = ?`) counts as the app's own check when its column has the owner's name. A record is named by `=`, `IN`, `= ANY` or `BETWEEN` (its two ends), also in an arm of an `OR` and with a `CAST` around the id. `LIKE`, `<`, `>` and anything worked out from the id (`id + 0`) are not read, so filter by the owner there.
- A text without spaces that is a regular expression with a nested quantifier (`(a+)+`) is refused in block mode wherever it is sent, a comment on a programming forum included. Inside a sentence it passes.
- The user's text that is only an internal address (`127.0.0.1`), while the same request makes the app call a service on that address: the call is refused, unless you list the service in `internal_hosts`. A sentence that quotes a full URL on another port (`it fails at http://127.0.0.1:3000/x`) passes.
- SSRF: the host the user sent is checked after DNS, and redirects that `requests`, `httpx`, `aiohttp`, `urllib3` and `urllib` follow are checked hop by hop, so a public URL that redirects to an internal address is stopped. Redirects in other HTTP clients, and clients with a network stack of their own (`pycurl`), are not hooked. Hosts in `Referer`/`User-Agent` are never treated as user-chosen.
- XML external entities are checked in every way `lxml` reads a document (`iterparse` and `parser.feed()` too), except a file named by its path, a stream that cannot be rewound, and parser classes taken from `lxml` before `import wiqa`.
- Open redirects are judged on the `Location` header. A redirect done in the page itself (a meta refresh, `window.location` in script) is not.
- Wheels are built for Linux (x86_64 and ARM64, glibc 2.28 or newer), Alpine Linux (musl 1.2, x86_64 and ARM64), macOS (Intel and Apple Silicon) and Windows x64. On another platform, build [wiqa-engine](https://github.com/wiqa-dev/wiqa-engine) with `cargo build --release` and set `WIQA_ENGINE_LIB` to the library.
- XSS is detected in the **input**. It does not encode your output, so keep escaping in your templates.
- In `block` mode any user text inside `$where` is refused, even harmless text, because that code shape is unsafe by design.
- A field that legitimately accepts HTML (a rich-text body) will be flagged by the request check until you name it in `html_fields`. Use `monitor` first and see.
- The ReDoS check looks for nested quantifiers. It is a heuristic, not a full regex analyser.
- Attacks and failed sign-ins are counted per process and in memory. Bans are too, unless you set `bans_file`. There is no general rate limiting.
- In `monitor` mode a mistake of Wiqa's own never reaches your app: the check that failed is skipped and the log names it. In `block` mode that request fails instead, so an attack cannot get through by breaking a check.
- It is not a replacement for fixing the code: type your Pydantic fields as `str`, use `re.escape()` on user text, and bind SQL parameters.

## Roadmap

- **Done in 0.3:** a short end-user message with a reference id, temporary bans for repeat attackers.
- **Done in 0.4:** Flask, Django and any WSGI app; the Django ORM SQL guard.
- **Done in 0.5:** command injection, path traversal and SSRF, checked at the call itself.
- **Done in 0.6:** IDOR through ownership rules.
- **Done in 0.7:** login brute force, leaked error pages, cookie/CORS/DEBUG warnings.
- **Done in 0.8:** unsafe deserialization, weak password hashing, JWT misuse.
- **Done in 0.9:** disguised uploads, cross-site requests, psycopg/asyncpg/PyMySQL, the Arabic monthly report.
- **Done in 0.10:** the checks moved to the Rust engine shared with [wiqa-node](https://github.com/wiqa-dev/wiqa-node); open redirects, mass assignment and second-order injection; SSRF through redirects; cookies, custom headers, text bodies, base64 and JSON inside values; no size limit left for padding to hide an attack behind.
- **Done in 0.11:** uploads of any size judged piece by piece; ownership in SQL written by hand, bulk statements and aggregates; template injection and XML external entities; `internal_hosts`, `html_fields`, `bans_file`; streamed Flask and Django answers; redirects in aiohttp and urllib3; uvloop.
- **Done in 0.12:** ownership through joins, `WITH` and subqueries; XML read piece by piece; wheels for Alpine Linux; fewer ordinary requests refused.
- **Next:** PHP and Laravel, as a library of its own.

## Security

Found a way past Wiqa? Please report it privately. See [SECURITY.md](SECURITY.md).

---

<div dir="rtl">

## بالعربي

**اعرف مين حاول، ومنين، وإزاي تقفلها.**

وِقاء طبقة حماية مفتوحة المصدر بتتركّب جوه تطبيقك، مش قدامه. بتشوف الطلب، وبتشوف كمان الـquery اللي الكود بتاعك هيبعتها للداتابيز بالظبط. عشان كده بتفرّق بين "حد حاول" و"الهجمة وصلت فعلًا للداتابيز". وبتشرح كل حاجة بالعربي. وبيانات عملائك عمرها ما بتخرج من سيرفرك.

الريبو ده هو مكتبة بايثون لـ **FastAPI وFlask وDjango** مع **MongoDB** (pymongo وMotor) و**SQL عن طريق SQLAlchemy أو الـ ORM بتاع Django أو psycopg أو asyncpg أو مكتبات MySQL أو sqlite3**. والفحص نفسه بيتعمل في نفس محرك Rust اللي بتستخدمه مكتبة Node، فالاتنين بيدّوا نفس الحكم على نفس المدخل.

### بتمسك إيه

- **حقن أوامر MongoDB**، زي `{"$ne": ""}` في خانة الباسورد، اللي بيدخّل المهاجم كأدمن من غير باسورد.
- **حقن JavaScript** جوه `$where`.
- **ReDoS**، يعني نص بحث متصمم عشان يوقّف الداتابيز.
- **SQL injection**، زي `' UNION SELECT ...`.
- **XSS**، زي `<script>` أو `onerror=` في أي مدخل.
- **حقن أوامر السيرفر** (command injection)، زي `; cat /etc/passwd` في أمر بيتنفذ بـ `shell=True`.
- **الخروج من الفولدر** (path traversal)، زي `../../.env` في اسم ملف.
- **SSRF**، يعني رابط من اليوزر يخلّي السيرفر يكلّم حاجة داخلية زي `169.254.169.254` أو `localhost`.
- **IDOR**، يعني يوزر يغيّر الرقم في الرابط ويفتح طلب أو فاتورة بتاعة حد تاني. ده بيشتغل لما تقول للمكتبة مين اليوزر (`set_user`) وإيه اللي ليه صاحب (`owned_by`). وبتمسكه كمان لو السجل جه عن طريق JOIN أو subquery، لو عرّفت الجدول بـ `sql=True`. واللي بيفتح حاجاته هو بالترتيب عمره ما بيتمنع.
- **تخمين الباسورد** (`login_limit`)، وصفحات الخطأ اللي بتطلّع أسرار الكود، وإعدادات خطر زي cookie من غير HttpOnly أو DEBUG شغال.
- **ملفات متنكرة**: صورة هي في الحقيقة صفحة فيها كود، أو SVG فيه سكريبت، أو ملف PHP.
- **طلب من موقع تاني باسم المستخدم** (CSRF): بيتسجل بس افتراضيًا عشان التكاملات، وتقدر تشغّل المنع بـ `cross_site="block"`.
- **Open redirect**: لينك على موقعك زي `/login?next=//evil.example` بيودّي الزائر على نسخة مزيفة من موقعك. وِقاء بتقرا العنوان زي ما المتصفح بيقراه، وتقدر تسمح بمواقع معينة بـ `redirect_hosts`.
- **Mass assignment**: يوزر يبعت `"role": "admin"` أو `"balance"` في فورم التسجيل والكود بيحفظ الـ body زي ما هو. بيتسجل في اللوج افتراضيًا، وتقدر تمنعه بـ `mass_assignment="block"`.
- **Second-order injection**: هجمة اتخزنت في الداتابيز بأمان، وبعدين الكود قراها وحطها في SQL أو أمر بإيده. وِقاء بتمسكها وقت ما تتنفذ.
- **مفيش حد أقصى للطول أو العدد** يقدر المهاجم يعدّيه بحشو الطلب: الطلب كله بيتقري لحد 8 ميجا، واللي أكبر من كده بيتسجل كهجمة.
- **تقرير شهري بالعربي** لصاحب الموقع: `python -m wiqa.report events.jsonl --site "اسم الموقع"`.
- **كود جوه القوالب** (template injection): كلام اليوزر لما يتلزق في نص القالب نفسه في Jinja2 أو Django أو Mako، و**XML بيقرا ملفات السيرفر** مع lxml.
- **pickle أو yaml** على بيانات جاية من اليوزر (بتتمنع)، و**باسورد متخزن بـ md5**، و**JWT بـ secret ضعيف أو من غير تحقق من التوقيع** (تحذير في اللوج).

### هل هتمنع العربي؟

لأ. جرّبناها على **84,344 نص عربي حقيقي** (فصحى ومصري ومغربي، ومقالات من ويكيبيديا، وأسامي عربي)، **ولا نص واحد اتمسك غلط**.

### الاستخدام

سطرين: `app.add_middleware(WiqaMiddleware, mode="monitor")` في FastAPI، أو `app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="monitor")` في Flask، أو `application = WiqaWSGIMiddleware(get_wsgi_application(), mode="monitor")` في Django. ابدأ بـ `monitor`: بيسجّل بس، ومش بيغيّر حاجة لمستخدمينك. ولما تطمّن، حوّل لـ `block`. القيم الحساسة زي الباسوردات عمرها ما بتتكتب في اللوج.

### الرسالة والحظر

في `block` المستخدم بيشوف رسالة قصيرة في `detail` ورقم مرجع (`reference`)، والشرح والحل بيفضلوا في اللوج بس. تقدر تغيّر الرسالة بـ `block_message="..."`.

ولو عايز تحظر اللي بيكرر الهجوم: `ban_after=5, ban_minutes=15`. ولو السيرفر ورا Cloudflare أو nginx لازم تحط `client_ip_header="cf-connecting-ip"` (أو `x-real-ip`، ولو `x-forwarded-for` بيتقري من اليمين)، وإلا كل الناس هتبان جاية من نفس العنوان. في `monitor` مفيش حظر، بس اللوج بيقولك `would-ban`.

### اللي لسه مش بتعمله

اتصال `sqlite3` أو `psycopg2` مفتوح قبل سطر `import wiqa` مش بيتفحص، واللوج بيقولك. خلّي `import wiqa` فوق السطر اللي بيفتح الاتصال.

SQL عن طريق SQLAlchemy والـ ORM بتاع Django وpsycopg وasyncpg ومكتبات MySQL الأربعة وsqlite3 وaiosqlite. والـ SSRF بقى بيمسك الرابط اللي بيعمل redirect لعنوان داخلي مع requests وhttpx وaiohttp وurllib. وفيه نسخ جاهزة لـ Linux (وAlpine كمان) وmacOS وWindows. الـXSS بيتمسك في المدخل، مش في عرض الصفحة. الحظر في الذاكرة ولكل process لوحده، إلا لو حددت `bans_file` فبيفضل بعد الـ restart ويمشي على كل الـ processes. وهي مش بديل إنك تصلّح الكود.

**التحديث:** `pip install -U wiqa` وبعدها restart، والكود بتاعك مش بيتغير فيه حاجة.

لو لقيت ثغرة في وِقاء نفسها، شوف [SECURITY.md](SECURITY.md).

</div>

---

## License

[FSL-1.1-ALv2](LICENSE) (Functional Source License). In short, and the license text is what counts:

- **You can** use Wiqa for free in your own apps, commercial ones included, and set it up in your clients' apps.
- **You can** read, change and share the code.
- **You cannot** offer it, or a modified copy, as a commercial product or service that competes with Wiqa.
- Each version also becomes available under Apache-2.0 two years after its release.

Versions up to 0.10.0 were released under Apache-2.0 and stay under it.

<div dir="rtl">

### الرخصة بالعربي

مجانية على مواقعك ومواقع عملائك، حتى لو بتكسب منها. الممنوع إن حد ياخد وِقاء أو نسخة معدلة منها ويبيعها كمنتج منافس. وكل نسخة بتبقى متاحة كمان برخصة Apache-2.0 بعد سنتين من نزولها.

</div>
