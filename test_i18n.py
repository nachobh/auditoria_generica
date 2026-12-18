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
        texto = (AQUI / "auditor_generico.sh").read_text(encoding="utf-8")
        import re
        for m in re.finditer(r"^\s*t \w+ ([a-z][a-z0-9_.]*) '([^']*)'",
                             texto, re.M):
            clave, literal = m.group(1), m.group(2)
            if clave in es:
                self.assertEqual(literal, es[clave],
                                 f"respaldo divergente en {clave}")


if __name__ == "__main__":
    unittest.main()
