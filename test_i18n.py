#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests del i18n del kit (v1.43.0): catálogos, respaldo, selector y CLI."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

AQUI = Path(__file__).resolve().parent
AUDITOR = str(AQUI / "auditor_generico.sh")
sys.path.insert(0, str(AQUI))
import i18n  # noqa: E402


def _env_base(td, **extra):
    env = dict(os.environ,
               XDG_CONFIG_HOME=str(Path(td) / "config"),
               XDG_STATE_HOME=str(Path(td) / "state"),
               AUDITORIA_DIR=str(Path(td) / "logs"),
               AUDITOR_MON_SYSTEMD="0")
    env.pop("AUDITOR_IDIOMA", None)
    env.pop("AUDITOR_I18N_DIR", None)
    env.update(extra)
    return env


class Catalogos(unittest.TestCase):
    """Contrato de los ficheros de traducción (colaboradores)."""

    def test_comprobar_ok(self):
        r = subprocess.run([sys.executable, str(AQUI / "i18n.py"),
                            "--comprobar"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_paridad_claves_y_campos(self):
        es = json.loads((AQUI / "i18n" / "es.json").read_text(encoding="utf-8"))
        en = json.loads((AQUI / "i18n" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(es), set(en))
        import re
        for k, v in es.items():
            self.assertRegex(k, r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
            self.assertTrue(v.strip())
            self.assertEqual(sorted(re.findall(
                r"(?<!\{)\{([a-z][a-z0-9_]*)\}(?!\})", v)),
                sorted(re.findall(
                    r"(?<!\{)\{([a-z][a-z0-9_]*)\}(?!\})", en[k])), k)

    def test_duplicados_rechazados(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "es.json").write_text('{"a.b": "x", "a.b": "y"}',
                                       encoding="utf-8")
            os.environ["AUDITOR_I18N_DIR"] = td
            try:
                self.assertIsNone(i18n.leer("es"))
            finally:
                del os.environ["AUDITOR_I18N_DIR"]

    def test_dump_con_marca(self):
        r = subprocess.run([sys.executable, str(AQUI / "i18n.py"), "--dump"],
                           capture_output=True, text=True, check=True)
        registros = r.stdout.split("\0")
        self.assertEqual(registros[-1], "")
        self.assertEqual(registros[-2], "OK\x1fdump\x1fhecho")
        pares = {}
        for rec in registros[:-2]:
            lang, clave, texto = rec.split("\x1f")
            self.assertIn(lang, ("es", "en"))
            pares[(lang, clave)] = texto
        self.assertIn(("en", "menu.main.title"), pares)


class Respaldo(unittest.TestCase):
    """El español manda cuando falta Python, el catálogo o la clave."""

    def setUp(self):
        i18n._CACHE.clear()
        i18n._AVISO.clear()

    def tearDown(self):
        i18n._CACHE.clear()
        for var in ("AUDITOR_IDIOMA", "AUDITOR_I18N_DIR"):
            os.environ.pop(var, None)

    def test_sin_catalogo_usa_literal(self):
        with tempfile.TemporaryDirectory() as td:
            os.environ["AUDITOR_I18N_DIR"] = td
            os.environ["AUDITOR_IDIOMA"] = "en"
            self.assertEqual(i18n.t("menu.main.title", "Auditoría guiada"),
                             "Auditoría guiada")

    def test_clave_ausente_usa_literal(self):
        os.environ["AUDITOR_IDIOMA"] = "en"
        self.assertEqual(i18n.t("no.existe.clave", "literal ES"),
                         "literal ES")

    def test_campos_y_llaves_literales(self):
        os.environ["AUDITOR_IDIOMA"] = "en"
        self.assertEqual(
            i18n.t("menu.main.unknown", "grupo desconocido: {group}",
                   group="7"), "unknown group: 7")
        self.assertEqual(i18n.t("x.y", "sin {campo} ni {otro}", campo="A"),
                         "sin A ni {otro}")
        self.assertEqual(i18n.t("x.y", "literal {{llave}}"), "literal {llave}")

    def test_bash_sin_catalogo_sigue_en_espanol(self):
        # catálogo roto vía AUDITOR_I18N_DIR: el bash cae a sus literales ES
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "i18n"
            d.mkdir()
            (d / "es.json").write_text("{ esto no es json", encoding="utf-8")
            env = _env_base(td, AUDITOR_I18N_DIR=str(d))
            r = subprocess.run(["bash", AUDITOR], input="0\n",
                               capture_output=True, text=True, env=env,
                               timeout=60, check=False)
            self.assertIn("=== Auditoría guiada ===", r.stdout + r.stderr)


class Seleccion(unittest.TestCase):
    """Precedencia --idioma > entorno > preferencia > es; y el selector."""

    def test_default_es(self):
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["bash", AUDITOR], input="0\n",
                               capture_output=True, text=True,
                               env=_env_base(td), timeout=60, check=False)
            self.assertIn("=== Auditoría guiada ===", r.stdout + r.stderr)
            self.assertNotIn("Idioma / Language", r.stdout + r.stderr)

    def test_entorno_en(self):
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["bash", AUDITOR], input="0\n",
                               capture_output=True, text=True,
                               env=_env_base(td, AUDITOR_IDIOMA="en"),
                               timeout=60, check=False)
            self.assertIn("=== Guided audit ===", r.stdout + r.stderr)

    def test_flag_idioma(self):
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(
                ["bash", AUDITOR, "--idioma", "en", "--dry-run", "--tipo",
                 "php-checklist"],
                capture_output=True, text=True, env=_env_base(td),
                timeout=60, check=False)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Plan:", r.stdout + r.stderr)

    def test_flag_invalida_rc2(self):
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["bash", AUDITOR, "--idioma", "fr"],
                               capture_output=True, text=True,
                               env=_env_base(td), timeout=60, check=False)
            self.assertEqual(r.returncode, 2)
            self.assertIn("idioma desconocido", r.stderr)

    def test_entorno_invalido_avisa_y_usa_es(self):
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["bash", AUDITOR], input="0\n",
                               capture_output=True, text=True,
                               env=_env_base(td, AUDITOR_IDIOMA="fr"),
                               timeout=60, check=False)
            self.assertIn("uso español", r.stderr)
            self.assertIn("=== Auditoría guiada ===", r.stdout + r.stderr)

    @unittest.skipUnless(shutil.which("script"), "sin `script`")
    def test_selector_pty_guarda_preferencia(self):
        with tempfile.TemporaryDirectory() as td:
            env = _env_base(td)
            cfg = Path(env["XDG_CONFIG_HOME"]) / "kit-auditoria-claves" / "idioma"
            r = subprocess.run(
                ["script", "-qec", f"bash {AUDITOR}", "/dev/null"],
                input="2\n0\n\n0\n", capture_output=True, text=True, env=env,
                timeout=60, check=False)
            salida = r.stdout + r.stderr
            self.assertIn("Idioma / Language", salida)
            self.assertTrue(cfg.exists(), salida)
            self.assertEqual(cfg.read_text(encoding="utf-8").strip(), "en")
            # segunda sesión: sin pregunta y en inglés
            r2 = subprocess.run(["bash", AUDITOR], input="0\n",
                                capture_output=True, text=True, env=env,
                                timeout=60, check=False)
            self.assertNotIn("Idioma / Language", r2.stdout + r2.stderr)
            self.assertIn("=== Guided audit ===", r2.stdout + r2.stderr)

    def test_pipe_no_dispara_selector(self):
        # consola con stdin pipeado: ni una línea consumida por el selector
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(["bash", AUDITOR], input="9\n0\n",
                               capture_output=True, text=True,
                               env=_env_base(td), timeout=60, check=False)
            self.assertIn("grupo desconocido: 9", r.stderr)


class RespaldosLiterales(unittest.TestCase):
    """Cada t()/tr_() del bash con clave del catálogo debe llevar el literal
    ES idéntico al catálogo (el respaldo duro no puede divergir)."""

    def test_literales_bash_coinciden(self):
        es = json.loads((AQUI / "i18n" / "es.json").read_text(encoding="utf-8"))
        import re
        import shlex
        llamadas = 0
        for ruta in sorted(AQUI.glob("*.sh")):
            texto = ruta.read_text(encoding="utf-8")
            for m in re.finditer(
                    r"\b(?:t\s+[A-Za-z_]\w*|tr_)\s+"
                    r"([a-z][a-z0-9_.]*)\s+(?=['\"])", texto):
                clave = m.group(1)
                lexer = shlex.shlex(texto[m.end():], posix=True,
                                    punctuation_chars=True)
                lexer.whitespace_split = True
                literal = lexer.get_token()
                self.assertIn(clave, es, f"{ruta.name}: {clave}")
                self.assertEqual(literal, es[clave],
                                 f"{ruta.name}: respaldo divergente en {clave}")
                llamadas += 1
        self.assertGreater(llamadas, 0)

    def test_literales_python_coinciden(self):
        import ast
        es = json.loads((AQUI / "i18n" / "es.json").read_text(encoding="utf-8"))
        llamadas = 0
        for ruta in sorted(AQUI.glob("*.py")):
            if ruta.name.startswith("test_") or ruta.name == "i18n.py":
                continue
            for nodo in ast.walk(ast.parse(ruta.read_text(encoding="utf-8"))):
                if not (isinstance(nodo, ast.Call)
                        and isinstance(nodo.func, ast.Name)
                        and nodo.func.id == "t"):
                    continue
                self.assertGreaterEqual(len(nodo.args), 2, ruta.name)
                clave, literal = nodo.args[:2]
                self.assertIsInstance(clave, ast.Constant, ruta.name)
                self.assertIsInstance(literal, ast.Constant, ruta.name)
                assert isinstance(clave, ast.Constant)
                assert isinstance(literal, ast.Constant)
                self.assertIsInstance(clave.value, str, ruta.name)
                self.assertIsInstance(literal.value, str, ruta.name)
                self.assertIn(clave.value, es, f"{ruta.name}:{nodo.lineno}")
                self.assertEqual(literal.value, es[clave.value],
                                 f"{ruta.name}:{nodo.lineno}: {clave.value}")
                llamadas += 1
        self.assertGreater(llamadas, 0)


    def test_literales_python_embebido_coinciden(self):
        import ast
        import re
        es = json.loads((AQUI / "i18n" / "es.json").read_text(encoding="utf-8"))
        llamadas = 0
        for ruta in sorted(AQUI.glob("*.sh")):
            for bloque in re.finditer(r"<<'PY'\n(.*?)^PY$",
                                       ruta.read_text(encoding="utf-8"), re.M | re.S):
                for nodo in ast.walk(ast.parse(bloque.group(1))):
                    if (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name)
                            and nodo.func.id == "t"):
                        clave, literal = nodo.args[:2]
                        assert isinstance(clave, ast.Constant)
                        assert isinstance(literal, ast.Constant)
                        self.assertIn(clave.value, es, ruta.name)
                        self.assertEqual(literal.value, es[clave.value], ruta.name)
                        llamadas += 1
        self.assertGreater(llamadas, 0)


class Integracion(unittest.TestCase):
    def ejecutar(self, args, idioma="en", entrada=None, cwd=None):
        with tempfile.TemporaryDirectory() as td:
            return subprocess.run(
                args, input=entrada, capture_output=True, text=True,
                env=_env_base(td, AUDITOR_IDIOMA=idioma), cwd=cwd or td,
                timeout=60, check=False)

    def test_auxiliares_bash_en_sin_interaccion(self):
        casos = (
            ("run_captura_wifi.sh", ["--interfaz", "wlan0", "--ssid", "Lab",
                                     "--canal", "6", "--dry-run"], "passive scan"),
            ("run_captura_wifi_wps.sh", ["--interfaz", "wlan0", "--bssid",
                                         "02:11:22:33:44:55", "--canal", "6",
                                         "--dry-run"], "passive observation"),
            ("run_reaver_largo.sh", ["--interfaz", "wlan0mon", "--bssid",
                                     "02:11:22:33:44:55", "--canal", "6",
                                     "--dry-run"], "Plan: extended Reaver test"),
            ("osint_url.sh", ["https://example.invalid", "--dry-run"],
             "HTTP chain"),
        )
        for nombre, args, esperado in casos:
            with self.subTest(script=nombre):
                r = self.ejecutar(["bash", str(AQUI / nombre), *args], entrada="")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(esperado, r.stdout)
                self.assertEqual(r.stderr, "")
                self.assertNotIn("Idioma / Language", r.stdout)

    def test_protocolo_wps_identico_en_es_en(self):
        codigo = ("import wps_capture_utils as w; "
                  "print(*w.estado_wps(['02:11:22:33:44:55 6 -40 2.0 No Lab'], "
                  "'02:11:22:33:44:55', 6))")
        salidas = []
        for idioma in ("es", "en"):
            r = self.ejecutar([sys.executable, "-c", codigo], idioma=idioma,
                               cwd=str(AQUI))
            self.assertEqual(r.returncode, 0, r.stderr)
            salidas.append(r.stdout)
        self.assertEqual(salidas, ["2.0 No\n", "2.0 No\n"])

    def test_probe_plan_en_desde_otro_directorio(self):
        r = self.ejecutar([sys.executable, str(AQUI / "wpsplinter_probe.py"),
                           "--interfaz", "wlan0mon", "--ssid", "Lab", "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Plan: 2 strikes", r.stdout)
        self.assertIn("RISK:", r.stdout)
        self.assertEqual(r.stderr, "")

    def test_plan_php_directo_y_despachado_iguales_en(self):
        directo = self.ejecutar([sys.executable, str(AQUI / "extras_php.py"),
                                 "php-checklist", "--dry-run"])
        despachado = self.ejecutar(["bash", AUDITOR, "--idioma", "en",
                                    "--dry-run", "--tipo", "php-checklist"])
        self.assertEqual(directo.returncode, 0, directo.stderr)
        self.assertEqual(despachado.returncode, 0, despachado.stderr)
        self.assertEqual(directo.stdout, despachado.stdout)
        self.assertEqual(directo.stdout,
                         "Plan: print the classic PHP checklist (14 vectors, no network)\n")
        self.assertEqual(directo.stderr + despachado.stderr, "")

    def test_plan_dni_en(self):
        r = self.ejecutar(["bash", AUDITOR, "--dry-run", "--tipo", "dni-utils",
                           "--modo", "comprobar", "--dni", "12345678Z"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "Plan: check the official letter for 12345678Z\n")

    def test_ayuda_en_desde_otro_directorio(self):
        r = self.ejecutar(["bash", AUDITOR, "--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--idioma", r.stdout)
        self.assertNotIn("auditoría guiada de contraseñas", r.stdout)
        self.assertNotIn("Variables de entorno", r.stdout)
        self.assertEqual(r.stderr, "")

    def test_error_propio_python_en(self):
        r = self.ejecutar([sys.executable, str(AQUI / "extras_php.py"),
                           "php-audit", "--url", "invalid", "--dry-run"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("--url", r.stderr)
        self.assertNotIn("debe ser", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_menu_anidado_en(self):
        r = self.ejecutar(["bash", AUDITOR], entrada="2\n4\n0\n0\n0\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WPS", r.stdout)
        self.assertNotIn("Ataque", r.stdout)
        self.assertNotIn("Volver", r.stdout)
        filas = [linea for linea in r.stdout.splitlines()
                 if linea.startswith("  ") and ") " in linea]
        self.assertTrue(filas)
        for fila in filas:
            self.assertRegex(fila, r"^  [0-9]+\) [^\r\n]+$")

    def test_confirmacion_en_no_cambia_consentimiento_es(self):
        # Cargar sólo las definiciones, sin ejecutar main ni operaciones de red.
        texto = (AQUI / "auditor_generico.sh").read_text(encoding="utf-8")
        inicio = texto.index("\nconfirmar(){") + 1
        fin = texto.index("\n}\n", inicio) + 3
        funcion = texto[inicio:fin]
        for idioma, respuesta, esperado in (("es", "yes", 1), ("es", "sí", 0),
                                             ("en", "yes", 0), ("en", "", 1)):
            with self.subTest(idioma=idioma, respuesta=respuesta):
                guion = ("source \"$1/i18n.sh\"; SI=0; UI=consola; "
                         "sesion_condenada_file(){ printf /nonexistent-kit-sentinel; };\n"
                         + funcion + '\nconfirmar "test"')
                r = self.ejecutar(["bash", "-c", guion, "--", str(AQUI)],
                                   idioma=idioma, entrada=respuesta + "\n")
                self.assertEqual(r.returncode, esperado, r.stderr)


# Incluido en la puerta pública test_i18n, además de poder ejecutarse aislado.
from test_revision_i18n import RevisionFinal


if __name__ == "__main__":
    unittest.main()
