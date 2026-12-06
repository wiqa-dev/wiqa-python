# Wiqa (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-python/actions/workflows/tests.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Know who tried, from where, and how to close it.**

Wiqa is an open-source security layer that runs *inside* your app, not in front of it. It sees every request from the inside, stops the attack before it reaches your code or your database, and explains it in Arabic and English. Nothing leaves your server.

This repository is the Python library for **FastAPI / Starlette + MongoDB**. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · [العربي ↓](#بالعربي)

> Early release (v0.1). It catches two attack classes today. Read [What it does not do](#what-it-does-not-do-yet) before relying on it.

## What it catches

| Attack | Example | What happens without protection |
|---|---|---|
| NoSQL operator injection | `{"username": "admin", "password": {"$ne": ""}}` | Login as admin without the password |
| Regex DoS (ReDoS) | `GET /search?q=^(a+)+$` | One request keeps the database/server busy |

Normal input passes: Arabic text, names like `O'Brien`, prices like `$15`, phone numbers.

## Install and use

```bash
pip install wiqa   # not on PyPI yet; for now: pip install -e .
```

```python
from fastapi import FastAPI
from wiqa import WiqaMiddleware

app = FastAPI()
app.add_middleware(WiqaMiddleware, mode="monitor")  # log only. Switch to "block" when you trust it.
```

In `monitor` mode nothing changes for your users; each finding is logged on the `wiqa` logger. In `block` mode the request gets `403` with a JSON explanation. Raw values (passwords, search text) are never logged.

No dependencies, no network calls, no telemetry.

## Try it yourself (the demo)

`demo/vulnerable_app.py` is a small FastAPI + MongoDB app with both bugs on purpose (in-memory database, fake users).

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"        # Windows: .venv\Scripts\pip
.venv/bin/python -m demo.attack          # same attacks, without and with wiqa
.venv/bin/python -m pytest -q            # 31 tests
```

## What it does not do (yet)

- It checks the **request**, not the final query sent to MongoDB, so an operator built inside your own code is not seen.
- It does not cover SQL databases, XSS, SSRF, or auth logic bugs.
- The ReDoS check looks for nested quantifiers; it is a heuristic, not a full regex analyser.
- It is not a replacement for fixing the code: type your Pydantic fields as `str` and use `re.escape()` on user text.

## Roadmap

- **Working on:** query-level checks inside pymongo/motor (so a real Arabic name is never blocked), SQL injection and XSS, first real apps in monitor mode.
- **Next:** one fast engine for every language (Node.js, Django and more), WhatsApp alerts, an Arabic/English security report.

## Security

Found a way past Wiqa? Please report it privately. See [SECURITY.md](SECURITY.md).

---

<div dir="rtl">

## بالعربي

**اعرف مين حاول، ومنين، وإزاي تقفلها.**

وِقاء طبقة حماية مفتوحة المصدر بتتركّب جوه تطبيقك، مش قدامه. بتشوف كل طلب من جوه، وبتوقف الهجمة قبل ما توصل للكود أو الداتابيز، وبتشرحها بالعربي. وبيانات عملائك عمرها ما بتخرج من سيرفرك.

الريبو ده هو مكتبة بايثون لـ **FastAPI + MongoDB**.

### بتمسك إيه دلوقتي

- **حقن أوامر MongoDB**، زي `{"$ne": ""}` في خانة الباسورد، اللي بيدخّل المهاجم كأدمن من غير باسورد.
- **ReDoS**، يعني نص بحث متصمم عشان يوقّف السيرفر.

النصوص العادية بتعدّي: العربي، والأسماء زي `O'Brien`، والأسعار زي `$15`.

### الاستخدام

ابدأ بوضع `monitor`: بيسجّل بس، ومش بيغيّر حاجة لمستخدمينك. ولما تطمّن، حوّل لـ `block`. القيم الحساسة زي الباسوردات عمرها ما بتتكتب في اللوج.

### اللي لسه مش بتعمله

بتفحص الطلب نفسه، مش الـquery النهائية. ومش بتغطي SQL ولا XSS لسه، وده اللي شغالين عليه دلوقتي. وهي مش بديل إنك تصلّح الكود.

لو لقيت ثغرة في وِقاء نفسها، شوف [SECURITY.md](SECURITY.md).

</div>

---

License: [Apache-2.0](LICENSE)
