"""Template injection, and XML that reads files."""
from __future__ import annotations

import io

import pytest

from wiqa import context, install_guards, set_user

install_guards()


def send(name, work, admin=False):
    inputs = context.collect([], {"name": name}, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        if admin:
            set_user("boss", admin=True)
        return work(name)
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


def _flask(source, **values):
    from flask import Flask, render_template_string
    with Flask(__name__).app_context():
        return render_template_string(source, **values)


def _jinja(source, **values):
    from jinja2 import Template
    return Template(source).render(**values)


def _mako(source, **values):
    from mako.template import Template
    return Template(source).render(**values)


@pytest.mark.parametrize("render,attack,value", [
    (_flask, "{{ 7*7 }}", "Hi {{ name|safe }}"), (_jinja, "{{ ''.__class__ }}", "Hi {{ name }}"),
    (_jinja, "{% for x in [1] %}x{% endfor %}", "Hi {{ name }}"),
    (_mako, "${7*7}", "Hi ${name}"),
])
def test_user_text_in_the_code_of_a_template(render, attack, value):
    assert send(attack, lambda n: render("Hi " + n)) == "template-injection"
    assert send(attack, lambda n: render("Hi " + n), admin=True) != "template-injection"
    for text in (attack, "Mohamed", "محمد علي", "O'Brien (sales), 100% & more"):
        assert send(text, lambda n: render(value, name=n)) == "Hi " + text
    assert send("Mohamed (sales)", lambda n: render("Hi " + n)) == "Hi Mohamed (sales)"


def test_django():
    """In a process of its own: Django can be configured once only."""
    import subprocess
    import sys
    code = """
import django
from django.conf import settings
settings.configure(TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates"}])
django.setup()
from tests.test_template import send
from django.template import Context, Template
print(send("{% now 'Y' %}", lambda n: Template("Hi " + n).render(Context({}))))
print(send("{% now %}", lambda n: Template("Hi {{ name }}").render(Context({"name": n}))))
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert out.stdout.splitlines() == ["template-injection", "Hi {% now %}"], out.stderr


def test_a_mail_template_that_names_values():
    assert send("Dear {{ first_name }}", lambda t: _jinja(t, first_name="Ali")) == "Dear Ali"


XXE = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'


def test_xml_with_an_external_entity():
    etree = pytest.importorskip("lxml.etree")
    for data in (XXE, XXE.encode(), XXE.replace('version="1.0"', 'version="1.0" encoding="utf-16"').encode("utf-16")):
        assert send("x", lambda _n, d=data: etree.fromstring(d)) == "xml-external-entity"
    assert send("x", lambda _n: etree.parse(io.BytesIO(XXE.encode()))) == "xml-external-entity"
    assert send("x", lambda _n: etree.fromstring(text=XXE.encode())) == "xml-external-entity"
    assert etree.fromstring(text=b"<a/>").tag == "a" and etree.fromstringlist(strings=["<a/>"]).tag == "a"
    ordinary = b'<!DOCTYPE a [<!ENTITY ns "http://www.w3.org/2000/svg">]><a>text</a>'
    assert send("x", lambda _n: etree.parse(io.BytesIO(ordinary)).getroot().text) == "text"
    assert send("x", lambda _n: etree.fromstring(ordinary).text) == "text"
