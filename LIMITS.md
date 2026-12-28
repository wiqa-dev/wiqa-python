# Limits of wiqa for Python

What this package does not see, what it may refuse though nobody meant harm, and what to do in each case. The short list is in the [README](README.md#limits).

## Not seen

- SQL is covered through SQLAlchemy, the Django ORM (including `raw()` and `connection.cursor()`), psycopg 3, psycopg2, asyncpg, PyMySQL, mysqlclient, mysql-connector-python, aiomysql, sqlite3 and aiosqlite. Other drivers are not.
- A `sqlite3` or `psycopg2` connection opened before `import wiqa` is not checked. The log says so, except in an app that also uses SQLAlchemy or Django. Keep `import wiqa` above the line that connects.
- A value the app changes in a way of its own before it goes into raw SQL or a command: letters after the first quote replaced by others, or the text cut at an uncommon length. Common changes are looked for: Arabic letters, vowels and digits made alike, accents removed, full width signs, another name before the quote, common lengths, the text reversed. Bind the parameters there; bound values need none of this.
- Sorting by a plain column the visitor names (`sort=name,price`): that is what the page is for, so list the columns you allow.
- Command injection: a value placed safely in a list (`shell=False`) is never flagged, except when it is an option such as `--output=...` (put `--` before user values). A program name chosen by the user is not checked.
- Path traversal: only paths built from user input are checked; the app's own paths never fire.
- IDOR in SQL needs `sql=True`. Joined tables, `WITH` and subqueries whose rows are returned are checked; a record that only decides which other rows are returned (`WHERE order_id IN (SELECT id FROM orders WHERE id = %s)`) is not, nor is one an aggregate reaches after its first `$match`. A condition on another joined table that rows have to meet (`JOIN members m ON m.order_id = o.id AND m.user_id = ?`) counts as the app's own check when its column has the owner's name. A record is named by `=`, `IN`, `= ANY` or `BETWEEN` (its two ends), also in an arm of an `OR` and with a `CAST` around the id. `LIKE`, `<`, `>` and anything worked out from the id (`id + 0`) are not read, so filter by the owner there.
- SSRF: the host the user sent is checked after DNS, and redirects that `requests`, `httpx`, `aiohttp`, `urllib3` and `urllib` follow are checked hop by hop, so a public URL that redirects to an internal address is stopped. Redirects in other HTTP clients, and clients with a network stack of their own (`pycurl`), are not hooked. Hosts in `Referer`/`User-Agent` are never treated as user-chosen.
- XML external entities are checked in every way `lxml` reads a document (`iterparse` and `parser.feed()` too), except a file named by its path, a stream that cannot be rewound, and parser classes taken from `lxml` before `import wiqa`.
- Open redirects are judged on the `Location` header. A redirect done in the page itself (a meta refresh, `window.location` in script) is not.

## May be refused by mistake

- A text that repeats, sign for sign, a part of the statement that could be an attack by itself (`price < 5 or stock = 0` in a search whose own SQL holds those words): it is refused, bound or not, because Wiqa cannot tell who wrote it.
- A text without spaces that is a regular expression with a nested quantifier (`(a+)+`) is refused in block mode wherever it is sent, a comment on a programming forum included. Inside a sentence it passes.
- The user's text that is only an internal address (`127.0.0.1`), while the same request makes the app call a service on that address: the call is refused, unless you list the service in `internal_hosts`. A sentence that quotes a full URL on another port (`it fails at http://127.0.0.1:3000/x`) passes.
- In `block` mode any user text inside `$where` is refused, even harmless text, because that code shape is unsafe by design.
- A field that legitimately accepts HTML (a rich-text body) will be flagged by the request check until you name it in `html_fields`. Use `monitor` first and see.
- The ReDoS check looks for nested quantifiers. It is a heuristic, not a full regex analyser.

## How it runs

- With WSGI (Flask, Django), an answer sent as a generator is guarded while it is made. A refusal after its first piece was sent stops the query, but the status is already on its way, so the visitor gets a cut answer instead of a 403.
- Wheels are built for Linux (x86_64 and ARM64, glibc 2.28 or newer), Alpine Linux (musl 1.2, x86_64 and ARM64), macOS (Intel and Apple Silicon) and Windows x64. On another platform, build [wiqa-engine](https://github.com/wiqa-dev/wiqa-engine) with `cargo build --release` and set `WIQA_ENGINE_LIB` to the library.
- Attacks and failed sign-ins are counted per process and in memory. Bans are too, unless you set `bans_file`. There is no general rate limiting.
- In `monitor` mode a mistake of Wiqa's own never reaches your app: the check that failed is skipped and the log names it. In `block` mode that request fails instead, so an attack cannot get through by breaking a check.

## Not its job

- XSS is detected in the **input**. It does not encode your output, so keep escaping in your templates.
- It is not a replacement for fixing the code: type your Pydantic fields as `str`, use `re.escape()` on user text, and bind SQL parameters.
