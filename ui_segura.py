"""Representaciones de diagnóstico que no llevan credenciales al traductor."""
from urllib.parse import urlsplit, urlunsplit


def url_publica(url):
    """Oculta userinfo, valores query y fragmento; no modifica la petición."""
    try:
        partes = urlsplit(url)
        host = partes.netloc.rsplit("@", 1)[-1]
        if "@" in partes.netloc:
            host = "***@" + host
        query = "&".join(campo.split("=", 1)[0] + "=***"
                         for campo in partes.query.split("&")) if partes.query else ""
        return urlunsplit((partes.scheme, host, partes.path, query,
                           "***" if partes.fragment else ""))
    except ValueError:
        return "***"
