"""0.4.0: the WSGI middleware with real Flask and Django apps, and the Django ORM SQL guard."""
from __future__ import annotations

import sys
import types

import pytest
from werkzeug.test import Client

from wiqa import WiqaWSGIMiddleware

ATTACK_XSS = {"q": "<script>alert(1)</script>"}
SQL_BREAKOUT = "x' OR '1'='1"
PEER = {"REMOTE_ADDR": "203.0.113.7"}


# ---------- Flask ----------

def _flask_app(**options):
    flask = pytest.importorskip("flask")
    app = flask.Flask(__name__)

    @app.get("/search")
    def search():
        return {"q": flask.request.args.get("q", "")}

    @app.post("/login")
    def login():
        body = flask.request.get_json()
        return {"user": body.get("username"), "ok": True}

    @app.post("/form")
    def form():
        return {"name": flask.request.form.get("name", "")}

    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, **options)
    return app


def test_flask_clean_requests_pass_untouched():
    client = Client(_flask_app(mode="block"))
    response = client.get("/search", query_string={"q": "مطبخ خشب"}, environ_base=PEER)
    assert response.status_code == 200 and response.get_json() == {"q": "مطبخ خشب"}
    # the body was read by wiqa and replayed to Flask intact
    response = client.post("/login", json={"username": "أحمد", "password": "x"}, environ_base=PEER)
    assert response.get_json() == {"user": "أحمد", "ok": True}
    response = client.post("/form", data={"name": "O'Brien"}, environ_base=PEER)
    assert response.get_json() == {"name": "O'Brien"}


def test_flask_blocks_xss_nosql_and_form_attacks():
    client = Client(_flask_app(mode="block"))
    xss = client.get("/search", query_string=ATTACK_XSS, environ_base=PEER)
    assert xss.status_code == 403 and xss.get_json()["kind"] == "xss"
    assert len(xss.get_json()["reference"]) == 8
    nosql = client.post("/login", json={"username": "admin", "password": {"$ne": ""}}, environ_base=PEER)
    assert nosql.status_code == 403 and nosql.get_json()["kind"] == "nosql-operator"
    form = client.post("/form", data={"name": "<img src=x onerror=alert(1)>"}, environ_base=PEER)
    assert form.status_code == 403


def test_flask_monitor_mode_only_logs():
    findings: list = []
    client = Client(_flask_app(mode="monitor", on_finding=lambda f, p: findings.append((f.kind, p))))
    assert client.get("/search", query_string=ATTACK_XSS, environ_base=PEER).status_code == 200
    assert findings == [("xss", "/search")]


def test_flask_ban_after_repeated_attacks():
    client = Client(_flask_app(mode="block", ban_after=2))
    for _ in range(2):
        client.get("/search", query_string=ATTACK_XSS, environ_base=PEER)
    banned = client.get("/search", environ_base=PEER)
    assert banned.status_code == 403 and banned.get_json()["error"] == "banned_by_wiqa"
    assert int(banned.headers["Retry-After"]) > 0
    assert client.get("/search", environ_base={"REMOTE_ADDR": "198.51.100.1"}).status_code == 200


def test_flask_sqlalchemy_injection_becomes_403_not_500():
    flask = pytest.importorskip("flask")
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import StaticPool

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (name TEXT)"))
        conn.execute(text("INSERT INTO users VALUES ('a'), ('b')"))
    app = flask.Flask(__name__)

    @app.get("/find")
    def find():
        name = flask.request.args.get("name", "")
        with engine.connect() as conn:
            rows = conn.execute(text(f"SELECT * FROM users WHERE name = '{name}'")).fetchall()
        return {"rows": len(rows)}

    app.wsgi_app = WiqaWSGIMiddleware(app.wsgi_app, mode="block")
    client = Client(app)
    blocked = client.get("/find", query_string={"name": SQL_BREAKOUT}, environ_base=PEER)
    assert blocked.status_code == 403 and blocked.get_json()["kind"] == "sql-injection"
    assert client.get("/find", query_string={"name": "a"}, environ_base=PEER).get_json() == {"rows": 1}


# ---------- Django ----------

def _django_app(**options):
    django = pytest.importorskip("django")
    from django.conf import settings

    if not settings.configured:
        urls = types.ModuleType("wiqa_test_django_urls")
        sys.modules[urls.__name__] = urls
        settings.configure(
            DEBUG=False, SECRET_KEY="wiqa-tests-only", ALLOWED_HOSTS=["*"], ROOT_URLCONF=urls.__name__,
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
            INSTALLED_APPS=[], MIDDLEWARE=[], LOGGING_CONFIG=None,
        )
        django.setup()
        from django.db import connection
        from django.http import JsonResponse
        from django.urls import path

        def raw_find(request):
            name = request.GET.get("name", "")
            with connection.cursor() as cursor:
                cursor.execute(f"SELECT name FROM people WHERE name = '{name}'")  # vulnerable on purpose
                rows = cursor.fetchall()
            return JsonResponse({"rows": len(rows)})

        def safe_find(request):
            with connection.cursor() as cursor:
                cursor.execute("SELECT name FROM people WHERE name = %s", [request.GET.get("name", "")])
                rows = cursor.fetchall()
            return JsonResponse({"rows": len(rows)})

        def swallowed(request):
            try:
                return raw_find(request)
            except Exception:
                return JsonResponse({"error": "something went wrong"}, status=500)

        urls.urlpatterns = [path("raw", raw_find), path("safe", safe_find), path("swallowed", swallowed)]
        with connection.cursor() as cursor:
            cursor.execute("CREATE TABLE people (name TEXT)")
            cursor.execute("INSERT INTO people VALUES ('a'), ('b')")

    from django.core.wsgi import get_wsgi_application

    return WiqaWSGIMiddleware(get_wsgi_application(), **options)


def test_django_raw_sql_injection_is_blocked():
    client = Client(_django_app(mode="block"))
    response = client.get("/raw", query_string={"name": SQL_BREAKOUT}, environ_base=PEER)
    assert response.status_code == 403
    assert response.get_json()["kind"] == "sql-injection"
    assert client.get("/raw", query_string={"name": "a"}, environ_base=PEER).get_json() == {"rows": 1}


def test_django_block_survives_a_catch_all_in_the_view():
    client = Client(_django_app(mode="block"))
    response = client.get("/swallowed", query_string={"name": SQL_BREAKOUT}, environ_base=PEER)
    assert response.status_code == 403


def test_django_parameterized_sql_never_triggers():
    findings: list = []
    client = Client(_django_app(mode="block", on_finding=lambda f, p: findings.append(f)))
    for name in [SQL_BREAKOUT, "1; DROP TABLE people", "محمد", "O'Brien"]:
        assert client.get("/safe", query_string={"name": name}, environ_base=PEER).status_code == 200
    assert findings == []


def test_django_monitor_mode_reports_the_confirmed_injection():
    findings: list = []
    client = Client(_django_app(mode="monitor", on_finding=lambda f, p: findings.append(f)))
    response = client.get("/raw", query_string={"name": SQL_BREAKOUT}, environ_base=PEER)
    assert response.get_json() == {"rows": 2}  # monitor: the injection really ran
    assert [(f.kind, f.location) for f in findings] == [("sql-injection", "sql.sqlite")]


def test_wsgi_app_that_starts_its_response_lazily():
    def lazy_app(environ, start_response):
        def body():
            start_response("200 OK", [("Content-Type", "text/plain")])  # allowed by PEP 3333
            yield b"hello"
        return body()

    response = Client(WiqaWSGIMiddleware(lazy_app, mode="block")).get("/", environ_base=PEER)
    assert response.status_code == 200 and response.data == b"hello"


def test_django_idor_on_model_objects():
    app = _django_app(mode="block")
    from django.db import connection, models
    from django.http import JsonResponse
    from django.urls import clear_url_caches, path

    from wiqa import owned_by, set_user

    urls = sys.modules["wiqa_test_django_urls"]
    if not hasattr(urls, "Note"):
        class Note(models.Model):
            owner_id = models.CharField(max_length=20)

            class Meta:
                app_label = "wiqa_tests"

        with connection.schema_editor() as editor:
            editor.create_model(Note)
        Note.objects.bulk_create([Note(id=1, owner_id="ali"), Note(id=2, owner_id="ali"), Note(id=7, owner_id="sara")])
        owned_by(Note, "owner_id")

        def note(request, note_id):
            set_user(request.headers.get("X-User"))
            return JsonResponse({"id": Note.objects.get(pk=note_id).pk})

        urls.Note = Note
        urls.urlpatterns.append(path("notes/<int:note_id>", note))
        clear_url_caches()

    client = Client(app)
    for note_id in (1, 2):
        assert client.get(f"/notes/{note_id}", headers={"X-User": "ali"}, environ_base=PEER).status_code == 200
    theirs = client.get("/notes/7", headers={"X-User": "ali"}, environ_base=PEER)
    assert theirs.status_code == 403 and theirs.get_json()["kind"] == "idor"
