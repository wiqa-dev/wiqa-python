"""XML external entities through every way lxml reads a document."""
from __future__ import annotations

import io

import pytest

etree = pytest.importorskip("lxml.etree")
from wiqa import context, template_guard  # noqa: E402

EVIL = b'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'
REFERENCED = b"""<!DOCTYPE a [<!ENTITY % p "<!ENT&#x49;TY x SYSTEM 'file:///etc/passwd'>"> %p;]><a>&x;</a>"""
UTF7 = b"<?xml version='1.0' encoding='UTF-7'?>+ADwAIQ-ENTITY x SYSTEM +ACI-file:///etc/passwd+ACIAPg-<a/>"
SAFE = b'<!DOCTYPE a [<!ENTITY x "text">]><a>ENTITY SYSTEM</a>'


@pytest.fixture(autouse=True)
def _installed():
    template_guard.install()


def judged(work):
    inputs = context.collect([], {}, [], "/", [])
    inputs.mode = "block"
    token = context.activate(inputs)
    try:
        return work()
    except context.WiqaBlocked as blocked:
        return blocked.finding.kind
    finally:
        context.deactivate(token)


def fed(parser_class, data, size):
    def work():
        parser = parser_class()
        for at in range(0, len(data), size):
            parser.feed(data[at:at + size])
        root = parser.close()
        return root.tag
    return work


@pytest.mark.parametrize("name", ["XMLParser", "XMLPullParser", "ETCompatXMLParser"])
@pytest.mark.parametrize("size", [1, 7, 1000])
@pytest.mark.parametrize("evil", [EVIL, EVIL.replace(b" SYSTEM", b"\n" * 200_000 + b"SYSTEM"), EVIL.decode(),
                                  REFERENCED, REFERENCED.replace(b"<!ENT&#x49;", b"&#60;!ENTI"), UTF7])
def test_a_document_fed_in_pieces(name, size, evil):
    if size == 1 and len(evil) > 1000:
        size = 300
    parser_class = getattr(etree, name)
    assert judged(fed(parser_class, evil, size)) == "xml-external-entity"
    assert judged(fed(parser_class, SAFE, size)) == "a"


def test_a_name_that_never_ends_costs_no_time():
    assert judged(fed(etree.XMLParser, b"<!DOCTYPE a [<!ENTITY " + b"x" * 3_000_000, 1000)) == "xml-external-entity"


def test_iterparse_reads_the_file_from_where_it_stood():
    big = b"<a>" + b"<b>text</b>" * 20_000 + b"</a>"
    assert judged(lambda: sum(1 for _ in etree.iterparse(io.BytesIO(big), tag="b"))) == 20_000
    padded = EVIL.replace(b"[", b"[<!--" + b"x" * 65_500 + b"-->")
    for evil in (EVIL, padded, EVIL.decode().encode("utf-16")):
        assert judged(lambda: list(etree.iterparse(io.BytesIO(evil)))) == "xml-external-entity"


def test_the_classes_stay_what_they_were():
    from lxml import objectify

    assert isinstance(objectify.makeparser(), etree.XMLParser)
    assert issubclass(type(etree.XMLParser()), etree.XMLParser)
    assert not isinstance(object(), etree.XMLParser)

    class Mine(etree.XMLParser):
        pass

    assert isinstance(Mine(), Mine) and not isinstance(etree.XMLParser(), Mine)
    assert etree.fromstring(b"<a>x</a>", Mine()).text == "x"
    assert etree.fromstring(b"<a><!--c-->x</a>", etree.XMLParser(remove_comments=True)).text == "x"
    assert [e for e, _ in etree.iterparse(io.BytesIO(b"<a/>"), events=("start", "end"))] == ["start", "end"]


def test_beautifulsoup_still_reads_xml():
    bs4 = pytest.importorskip("bs4")
    assert judged(lambda: bs4.BeautifulSoup("<a><b>x</b></a>", "xml").b.text) == "x"


def test_whole_documents_that_hide_the_declaration():
    for evil in (REFERENCED, UTF7, REFERENCED.decode().encode("utf-16")):
        assert judged(lambda: etree.fromstring(evil)) == "xml-external-entity"
    for fine in (b'<?xml version="1.0" encoding="windows-1256"?><a>&#1605;</a>', b'<!DOCTYPE a [<!ENTITY lt2 "&#38;#60;">]><a>&#65;</a>',
                 b'<!DOCTYPE a [<!ENTITY % p "x"><!ENTITY y "&#65;">]><a>&y;&#65;</a>'):
        assert judged(lambda: etree.fromstring(fine).tag) == "a"
        for size in (1, 7, 1000):
            assert judged(fed(etree.XMLParser, fine, size)) == "a"


def test_a_long_value_in_pieces_is_no_finding():
    long = b'<!DOCTYPE a [<!ENTITY y "' + b"text " * 40_000 + b'">]><a>x</a>'
    assert judged(fed(etree.XMLParser, long, 1000)) == "a"


class OneWay(io.RawIOBase):
    """A network stream: tell() works, seek() does not."""

    def __init__(self, data):
        self._data = io.BytesIO(data)

    def readable(self):
        return True

    def tell(self):
        return self._data.tell()

    def readinto(self, buffer):
        return self._data.readinto(buffer)


def test_a_stream_that_cannot_be_read_twice_is_left_to_the_parser():
    import gzip

    assert judged(lambda: etree.parse(OneWay(b"<a><b/></a>")).getroot().tag) == "a"
    packed = gzip.compress(b"<a><b/></a>")
    assert judged(lambda: etree.parse(gzip.GzipFile(fileobj=OneWay(packed))).getroot().tag) == "a"
    assert judged(lambda: etree.parse(gzip.GzipFile(fileobj=io.BytesIO(gzip.compress(EVIL))))) == "xml-external-entity"
    assert judged(lambda: [e.tag for _, e in etree.iterparse(OneWay(b"<a><b/></a>"))]) == ["b", "a"]


def test_a_parser_that_is_an_abstract_class_too():
    import abc

    class Mixin(abc.ABC):
        pass

    class Both(etree.XMLParser, Mixin):
        pass

    assert isinstance(Both(), Mixin) and isinstance(Both(), etree.XMLParser)
