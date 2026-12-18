#!/usr/bin/env python3
"""LiteLLM 1.107.0 — compromiso de cadena de suministro (Microsoft Security
Blog, 2026-10-23). El wheel publicado en PyPI el 2026-10-21 instalaba
cook.pth («import cook»), cook.py (recolector PRIVCOLLECT) y
sitecustomize.py (cargador remoto Unix) en el directorio lib del entorno
Python, FUERA del directorio de litellm: bastaba ARRANCAR PYTHON para
ejecutar la carga. Exfiltración POST http://www.litellm[.]dev/healthcheck
(octet-stream, cabecera X-SHA256); marcador /tmp/.pc_once_72129118c59f5636c0bb;
cargador con lock /tmp/remote_code_loader.lock y puntero domain.txt → /codepy.

Dos caminos de comprobación, ambos SIN ejecutar el Python sospechoso
(recomendación explícita de Microsoft):
  --url   huella del proxy remoto (LiteLLM responde /health/liveliness y
          /version; un 404 estilo Werkzeug/Flask NO es LiteLLM)
  --ruta  inspección a fichero limpio de un entorno Python (venv montado,
          imagen desempaquetada): busca los tres archivos y sus marcas
  --sistema  lo propio en esta máquina (site-packages conocidos + /tmp)
"""
from i18n import t
from ui_segura import url_publica
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

VERSION_COMPROMETIDA = "1.107.0"
MARCADORES = {
    "cook.pth": [re.compile(r"^\s*import\s+cook", re.I | re.M)],
    "cook.py": [re.compile(r"PRIVCOLLECT", re.I)],
    "sitecustomize.py": [re.compile(r"remote_code_loader|codepy|domain\.txt",
                                    re.I)],
}
MARCAS_TMP = ("/tmp/.pc_once_72129118c59f5636c0bb",
              "/tmp/remote_code_loader.lock")
MAX_WALK = 20000


def _get(url, timeout=10):
    peticion = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (kit-auditoria-claves)"})
    try:
        with urllib.request.urlopen(peticion, timeout=timeout) as r:
            return r.status, r.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096).decode("utf-8", "replace")
    except Exception as e:
        return None, type(e).__name__


def check_url(url, seco):
    if seco:
        print(('Plan: ' + t('litellm.check_url.plan', '3 GETs de huella (/health/liveliness, /version, /) al proxy; veredicto de versión contra la release comprometida {value} (sin impacto)', value=VERSION_COMPROMETIDA)))
        return 0
    base = url.rstrip("/")
    estado, cuerpo = _get(base + "/health/liveliness")
    if estado is None:
        print((t('litellm.check_url.unresponsive', 'INCONCLUYENTE: {value} no responde ({detail})', value=url_publica(base), detail=cuerpo)))
        return 3
    es_litellm = False
    if estado == 200 and "alive" in cuerpo.lower():
        es_litellm = True
    version = None
    estado_v, cuerpo_v = _get(base + "/version")
    if estado_v == 200:
        try:
            version = json.loads(cuerpo_v).get("version")
            es_litellm = True
        except (json.JSONDecodeError, AttributeError):
            m = re.search(r"(\d+\.\d+\.\d+)", cuerpo_v)
            version = m.group(1) if m else None
    if not es_litellm:
        firma = ("Werkzeug/Flask" if "Not Found</title>" in cuerpo
                 else (t('litellm.check_url.non_litellm_response', 'respuesta no-LiteLLM')))
        print((t('litellm.check_url.not_litellm', 'VEREDICTO: NO_ES_LITELLM — {value} no responde como proxy LiteLLM ({detail}, HTTP {extra})', value=url_publica(base), detail=firma, extra=estado)))
        return 1
    if version == VERSION_COMPROMETIDA:
        print((t('litellm.check_url.compromised_release', 'VEREDICTO: RELEASE_COMPROMETIDA — proxy LiteLLM {value}: la release estuvo envenenada en PyPI e imágenes oficiales. Reconstruye el entorno desde artefacto verificado y ROTACIONA las credenciales al alcance del proceso (claves de proveedores, BD del proxy, variables de entorno). Borrar el paquete no basta: los arranques anteriores ya pudieron ejecutar la carga.', value=VERSION_COMPROMETIDA)))
        return 0
    print((t('litellm.check_url.proxy_version', 'VEREDICTO: PROXY_LITELLM version={value} — no es la release {detail}. OJO: si 1.107.0 se llegó a instalar alguna vez en ESTE entorno, cook.pth/cook.py/sitecustomize.py sobreviven fuera del directorio de litellm; pásale --ruta sobre el entorno o --sistema en la máquina.', value=version or t('litellm.check_url.hidden_version', '(oculta)'), detail=VERSION_COMPROMETIDA)))
    return 1


def _marcas_de(ruta, patron):
    try:
        texto = open(ruta, encoding="utf-8", errors="replace").read(200000)
    except OSError:
        return False
    return any(p.search(texto) for p in patron)


def check_ruta(ruta, seco):
    if seco:
        print(('Plan: ' + t('litellm.check_ruta.plan', 'recorrido acotado de {value} buscando cook.pth/cook.py/sitecustomize.py con sus marcas y dist-info de litellm {detail}; SIN ejecutar el python del entorno sospechoso', value=ruta, detail=VERSION_COMPROMETIDA)))
        return 0
    if not os.path.isdir(ruta):
        print((t('litellm.check_ruta.invalid_directory', 'Error: {value} no es un directorio', value=ruta)), file=sys.stderr)
        return 2
    vistos = 0
    hallazgos = []
    dist_litellm = []
    for raiz, dirs, ficheros in os.walk(ruta):
        dirs[:] = [d for d in dirs if d not in ("proc", "sys", ".git")]
        for f in ficheros:
            vistos += 1
            if vistos > MAX_WALK:
                print((t('litellm.check_ruta.truncated', 'AVISO: recorrido truncado; el resultado puede ser parcial')))
                break
            completo = os.path.join(raiz, f)
            if f in MARCADORES and _marcas_de(completo, MARCADORES[f]):
                hallazgos.append(completo)
            elif f == "cook.pth":
                hallazgos.append(completo + (' ' + t('litellm.check_ruta.unmarked_suffix', '(sin marcar)')))
            elif f.startswith("litellm") and ".dist-info" in raiz:
                dist_litellm.append(raiz)
        if vistos > MAX_WALK:
            break
    for marca in MARCAS_TMP:
        if os.path.exists(os.path.join(ruta, marca.lstrip("/"))):
            hallazgos.append(os.path.join(ruta, marca.lstrip("/")))
    if hallazgos:
        print((t('litellm.check_ruta.infected_files', 'VEREDICTO: ARCHIVOS_INFECCADOS —')))
        for h in hallazgos:
            print(f"  {h}")
        print((t('litellm.check_ruta.remediation', 'No arranques el python de este entorno. Reconstruye desde artefacto verificado y rota credenciales al alcance del proceso.')))
        return 0
    if dist_litellm:
        print((t('litellm.check_ruta.no_malicious_files', 'VEREDICTO: ENTORNO_SIN_ARCHIVOS_MALICIOSOS — hay litellm ({value}) pero ni cook.*/sitecustomize marcado ni marcas de /tmp. Aun así, si 1.107.0 se instaló antes, los ficheros pueden estar en OTRO entorno que comparta el intérprete.', value=dist_litellm[0])))
        return 1
    print((t('litellm.check_ruta.absent', 'VEREDICTO: SIN_LITELLM — ni paquete ni archivos de arranque maliciosos bajo esa ruta')))
    return 1


def check_sistema(seco):
    if seco:
        print(('Plan: ' + t('litellm.check_sistema.plan', 'comprobar site-packages de esta máquina y marcas de /tmp (sin importar nada)')))
        return 0
    candidatos = []
    for base in (os.path.expanduser("~/.local/lib"), "/usr/lib",
                 "/usr/local/lib", "/opt"):
        for raiz, dirs, ficheros in os.walk(base):
            if raiz.count(os.sep) - base.count(os.sep) > 4:
                dirs[:] = []
                continue
            if raiz.endswith("site-packages") or raiz.endswith("dist-packages"):
                candidatos.append(raiz)
    hallazgos = []
    for d in candidatos:
        for f, patron in MARCADORES.items():
            completo = os.path.join(d, f)
            if os.path.exists(completo) and _marcas_de(completo, patron):
                hallazgos.append(completo)
    for marca in MARCAS_TMP:
        if os.path.exists(marca):
            hallazgos.append(marca)
    if hallazgos:
        print((t('litellm.check_sistema.infected_files', 'VEREDICTO: ARCHIVOS_INFECCADOS —')))
        for h in hallazgos:
            print(f"  {h}")
        return 0
    print((t('litellm.check_sistema.clean_system', 'VEREDICTO: SISTEMA_LIMPIO — ni cook.pth/cook.py/sitecustomize marcados ni marcas de /tmp en los entornos de esta máquina')))
    return 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="extras_litellm.py")
    sub = ap.add_subparsers(dest="modo", required=True)
    c = sub.add_parser("litellm-check")
    c.add_argument("--url", help=(t('litellm.main.url_help', 'proxy LiteLLM a huellar (http(s)://…)')))
    c.add_argument("--ruta", help=(t('litellm.main.path_help', 'entorno Python a inspeccionar a fichero limpio (venv, imagen desempaquetada)')))
    c.add_argument("--sistema", action="store_true",
                   help=(t('litellm.main.system_help', 'comprobar los site-packages y /tmp de esta máquina')))
    c.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if not (a.url or a.ruta or a.sistema):
        print((t('litellm.main.missing_target', 'Error: indica --url, --ruta o --sistema')), file=sys.stderr)
        return 2
    if a.url and not a.url.startswith(("http://", "https://")):
        print((t('litellm.main.invalid_url', 'Error: --url debe empezar por http(s)://')), file=sys.stderr)
        return 2
    resultados = []
    if a.url:
        resultados.append(check_url(a.url, a.dry_run))
    if a.ruta:
        resultados.append(check_ruta(a.ruta, a.dry_run))
    if a.sistema:
        resultados.append(check_sistema(a.dry_run))
    # cualquier hallazgo manda (0); si no, lo inconcluyente (3); si no, 1
    for prioridad in (0, 3):
        if prioridad in resultados:
            return prioridad
    return 1


if __name__ == "__main__":
    sys.exit(main())
