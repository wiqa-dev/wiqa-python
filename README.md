# Wiqa (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/wiqa.svg)](https://pypi.org/project/wiqa/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Know who tried, from where, and how to close it.**

Wiqa is an open-source security layer that runs *inside* your app, not in front of it. It sees the request, and it also sees the exact query your code is about to send to the database, so it can tell "someone tried" apart from "the attack actually reached your database". It explains every finding in Arabic and English. Nothing leaves your server.

This repository is the Python library for **FastAPI / Starlette**, with **MongoDB** (pymongo, Motor) and **SQL through SQLAlchemy**. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · [العربي ↓](#بالعربي)

> Early release (v0.2). Read [What it does not do](#what-it-does-not-do-yet) before relying on it.

## What it catches

| Attack | Example | What happens without protection |
|---|---|---|
| NoSQL operator injection | `{"username": "admin", "password": {"$ne": ""}}` | Login as admin without the password |
| JavaScript injection in MongoDB | `' \|\| '1'=='1` inside a `$where` | Dumps every document |
| Regex DoS (ReDoS) | `GET /search?q=(a+)+$` into `$regex` | One request keeps the database busy |
| SQL injection | `' UNION SELECT password FROM users --` | Reads or changes any table |
| XSS in input | `<script>…</script>`, `onerror=`, `javascript:` | Runs code in other users' browsers |

## How it decides (and why Arabic text is safe)

1. **Request check:** every query-string, form and JSON value is scanned for XSS, ReDoS and MongoDB operators.
2. **Query check:** Wiqa hooks pymongo/Motor and SQLAlchemy. When a query runs, it asks: *did a value the user sent end up in a dangerous place?* An operator object that came from the request, user text inside `$where`, a user-typed pattern in `$regex`, or user text that breaks out of a SQL string literal.

A finding at step 2 is confirmed: the attack reached your database. Parameterized SQL and app-written operators never trigger it, whatever the user typed.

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

That is all. The database guards install themselves for whichever drivers are present (pymongo, Motor, SQLAlchemy). If you use CORS, add Wiqa **before** `CORSMiddleware` so blocked responses still carry CORS headers.

- `monitor`: nothing changes for your users. Each finding is logged on the `wiqa` logger.
- `block`: the request gets `403` with a JSON body (`error: "blocked_by_wiqa"`, `kind`, `message_ar`, `message_en`), before the query reaches the database.
- `on_finding=callback`: called as `callback(finding, path)` for each finding, to send it to your own alerts.
- `guard_queries=False`: request checks only.

Raw values (passwords, search text) are never logged. No dependencies, no network calls, no telemetry.

## Try it yourself (the demo)

`demo/vulnerable_app.py` is a small FastAPI + MongoDB app with bugs on purpose (in-memory database, fake users).

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"        # Windows: .venv\Scripts\pip
.venv/bin/python -m demo.attack          # same attacks, without and with wiqa
.venv/bin/python -m pytest -q            # 46 tests
```

## What it does not do (yet)

- SQL is covered through SQLAlchemy only. Raw `sqlite3`, `psycopg` or `asyncpg` calls are not hooked.
- XSS is detected in the **input**. It does not encode your output, so keep escaping in your templates.
- In `block` mode any user text inside `$where` is refused, even harmless text, because that code shape is unsafe by design.
- A field that legitimately accepts HTML or regex (a code editor, a rich-text body) will be flagged by the request check. Use `monitor` first and see.
- The ReDoS check looks for nested quantifiers. It is a heuristic, not a full regex analyser.
- No IP blocking or rate limiting yet.
- It is not a replacement for fixing the code: type your Pydantic fields as `str`, use `re.escape()` on user text, and bind SQL parameters.

## Roadmap

- **Next:** a short end-user message and temporary blocking for repeat attackers, a findings dashboard, WhatsApp alerts.
- **Later:** one fast engine for every language (Node.js, Django and more), an Arabic/English security report.

## Security

Found a way past Wiqa? Please report it privately. See [SECURITY.md](SECURITY.md).

---

<div dir="rtl">

## بالعربي

**اعرف مين حاول، ومنين، وإزاي تقفلها.**

وِقاء طبقة حماية مفتوحة المصدر بتتركّب جوه تطبيقك، مش قدامه. بتشوف الطلب، وبتشوف كمان الـquery اللي الكود بتاعك هيبعتها للداتابيز بالظبط. عشان كده بتفرّق بين "حد حاول" و"الهجمة وصلت فعلًا للداتابيز". وبتشرح كل حاجة بالعربي. وبيانات عملائك عمرها ما بتخرج من سيرفرك.

الريبو ده هو مكتبة بايثون لـ **FastAPI** مع **MongoDB** (pymongo وMotor) و**SQL عن طريق SQLAlchemy**.

### بتمسك إيه

- **حقن أوامر MongoDB**، زي `{"$ne": ""}` في خانة الباسورد، اللي بيدخّل المهاجم كأدمن من غير باسورد.
- **حقن JavaScript** جوه `$where`.
- **ReDoS**، يعني نص بحث متصمم عشان يوقّف الداتابيز.
- **SQL injection**، زي `' UNION SELECT ...`.
- **XSS**، زي `<script>` أو `onerror=` في أي مدخل.

### هل هتمنع العربي؟

لأ. جرّبناها على **84,344 نص عربي حقيقي** (فصحى ومصري ومغربي، ومقالات من ويكيبيديا، وأسامي عربي)، **ولا نص واحد اتمسك غلط**.

### الاستخدام

سطرين: `app.add_middleware(WiqaMiddleware, mode="monitor")`. ابدأ بـ `monitor`: بيسجّل بس، ومش بيغيّر حاجة لمستخدمينك. ولما تطمّن، حوّل لـ `block`. القيم الحساسة زي الباسوردات عمرها ما بتتكتب في اللوج.

### اللي لسه مش بتعمله

SQL عن طريق SQLAlchemy بس. الـXSS بيتمسك في المدخل، مش في عرض الصفحة. ولسه مفيش حظر للـIP. وهي مش بديل إنك تصلّح الكود.

لو لقيت ثغرة في وِقاء نفسها، شوف [SECURITY.md](SECURITY.md).

</div>

---

License: [Apache-2.0](LICENSE)
