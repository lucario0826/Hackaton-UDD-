from types import SimpleNamespace

from aduana.connectors.croma import CromaConnector, _root_cause, explain_http_error, result_text


def test_errores_http_se_traducen():
    assert "plan_limit_reached" in explain_http_error("HTTPStatusError: 402 Payment Required")
    assert "rate limit" in explain_http_error("429 Too Many Requests")
    assert "CROMA_API_KEY" in explain_http_error("401 Unauthorized")


def test_causa_raiz_desenvuelve_exception_group():
    eg = BaseExceptionGroup("x", [ValueError("402 boom")])
    assert "402 boom" in _root_cause(eg)


def test_result_text_une_contenidos():
    res = SimpleNamespace(content=[SimpleNamespace(text="a"), SimpleNamespace(text="b")])
    assert result_text(res) == "a\nb"


async def test_sin_llave_usa_simulado():
    out = await CromaConnector(offline=False).call("cmf_sanctions_search", {"query": "x"}, None)
    assert "results" in out
