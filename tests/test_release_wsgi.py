from wiqa import WiqaWSGIMiddleware


def test_release_wsgi_error_response_is_bounded_and_closes():
    made = []
    closed = []

    def pieces():
        try:
            for n in range(20):
                made.append(n)
                yield b'x' * 128_000
        finally:
            closed.append(True)

    def app(environ, start):
        start('500 Internal Server Error', [])
        return pieces()

    result = WiqaWSGIMiddleware(app, mode='block')({'PATH_INFO': '/', 'wsgi.url_scheme': 'http'}, lambda *a: lambda b: None)
    assert len(made) <= 3
    assert sum(map(len, result)) == 20 * 128_000
    result.close()
    assert closed == [True]
