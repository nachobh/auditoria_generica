"""Regresiones encontradas en la revisión final de i18n; sin red ni radio."""
from contextlib import redirect_stdout
from email.message import Message
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import extras_java
import extras_litellm
import extras_node
import extras_php
import extras_web
import extras_wifi
from ui_segura import url_publica

AQUI = Path(__file__).resolve().parent


class RevisionFinal(unittest.TestCase):
    def test_url_no_lleva_secretos_al_traductor(self):
        url = 'https://demo:CLAVE_SINTETICA@example.invalid/p?a=TOKEN_SINTETICO#SECRETO'
        self.assertEqual(url_publica(url), 'https://***@example.invalid/p?a=***#***')
        self.assertEqual(url_publica('https://example.invalid/p'), 'https://example.invalid/p')
        for modulo, funcion in ((extras_litellm, extras_litellm.check_url),
                                 (extras_node, extras_node.comprobacion)):
            salida = io.StringIO()
            with patch.object(extras_node, 'brotli', object()), \
                    patch.object(modulo.urllib.request, 'urlopen', side_effect=ValueError(url)), \
                    redirect_stdout(salida), patch.dict(os.environ, AUDITOR_IDIOMA='en'):
                self.assertEqual(funcion(url, False), 3)
            self.assertNotIn('CLAVE_SINTETICA', salida.getvalue())
            self.assertNotIn('TOKEN_SINTETICO', salida.getvalue())

    def test_owasp_conserva_parametro_y_traduce_server_ausente(self):
        cab = Message()
        class Opener:
            def open(self, *args, **kwargs):
                raise extras_web.URLError('offline')
        def consulta(opener, url, *args, **kwargs):
            return 200, cab, b'kitxss9f3<q>' if 'clave AWS=' in url else b''
        salida = io.StringIO()
        with patch.object(extras_web, 'consultar', side_effect=consulta), \
                patch.object(extras_web, 'build_opener', return_value=Opener()), \
                patch.dict(os.environ, AUDITOR_IDIOMA='en'), redirect_stdout(salida):
            extras_web.owasp('http://example.invalid', parametro='clave AWS')
        self.assertIn('server: hidden', salida.getvalue())
        self.assertIn('?clave AWS', salida.getvalue())
        self.assertNotIn('?AWS key', salida.getvalue())

    def test_fuente_php_java_no_imprime_secretos_sin_permiso(self):
        with tempfile.TemporaryDirectory() as td:
            raiz = Path(td)
            (raiz / 'test.php').write_text('<?php $password="SINTETICA"; eval($_GET["x"]);')
            (raiz / 'Test.java').write_text('String password="SINTETICA"; Base64.getDecoder().decode(input);')
            for mostrar in ('0', '1'):
                for funcion in (extras_php.php_static, extras_java.scan_project):
                    salida = io.StringIO()
                    with patch.dict(os.environ, AUDITOR_IDIOMA='en', AUDITOR_MOSTRAR_SECRETOS=mostrar), \
                            redirect_stdout(salida):
                        funcion(raiz)
                    self.assertEqual('SINTETICA' in salida.getvalue(), mostrar == '1')
                    self.assertNotIn('ALTA ', salida.getvalue())

    def test_timeout_psk_no_propaga_argv(self):
        def ejecutar(cmd, **kwargs):
            if 'add_network' in cmd:
                return subprocess.CompletedProcess(cmd, 0, '0\n', '')
            if 'psk' in cmd:
                raise subprocess.TimeoutExpired(cmd, 15)
            return subprocess.CompletedProcess(cmd, 0, '', '')
        salida = io.StringIO()
        with patch.object(extras_wifi.shutil, 'which', return_value='/fake/wpa_cli'), \
                patch.object(extras_wifi.subprocess, 'run', side_effect=ejecutar), \
                redirect_stdout(salida), patch.dict(os.environ, AUDITOR_IDIOMA='en'):
            self.assertEqual(extras_wifi._conectar_wpa('Lab', 'PSK_SINTETICA', 'wlan0', 5), 3)
        self.assertNotIn('PSK_SINTETICA', salida.getvalue())
        self.assertIn('does not respond', salida.getvalue())

    def test_pin_no_aparece_en_ruta_ni_candidatos_probados(self):
        for encontrado in (False, True):
            with tempfile.TemporaryDirectory() as td:
                raiz = Path(td)
                (raiz / 'wordlists').mkdir()
                (raiz / 'wordlists/wps_pins_fabricante.txt').write_text('87654321\n')
                def ejecutar(cmd, **kwargs):
                    if encontrado:
                        kwargs['stdout'].write('PIN Verified\n')
                    return subprocess.CompletedProcess(cmd, 0)
                salida = io.StringIO()
                with patch.object(extras_wifi, '__file__', str(raiz / 'extras_wifi.py')), \
                        patch.object(extras_wifi, 'validar_objetivo', return_value='02:11:22:33:44:55'), \
                        patch.object(extras_wifi.os, 'geteuid', return_value=0), \
                        patch.object(extras_wifi, 'binario', return_value='/fake/reaver'), \
                        patch.object(extras_wifi, '_carpeta_capturas', return_value=raiz), \
                        patch.object(extras_wifi, '_ceder'), \
                        patch.object(extras_wifi.subprocess, 'run', side_effect=ejecutar), \
                        patch.dict(os.environ, AUDITOR_MOSTRAR_SECRETOS='0'), redirect_stdout(salida):
                    self.assertEqual(extras_wifi.wps_pins('wlan0', '02:11:22:33:44:55', 6, 1), 0 if encontrado else 1)
                self.assertNotIn('87654321', salida.getvalue())
                self.assertNotIn('87**21', salida.getvalue())
                self.assertTrue((raiz / 'pin_1.log').is_file())

    def test_smoke_en_otro_cwd_sin_pythonpath_y_sin_campos_literales(self):
        casos = [([], 'Guided audit'),
                 (['--dry-run', '--tipo', 'wifi'], 'Guided audit'),
                 (['--dry-run', '--tipo', 'php-checklist'], 'Plan: print'),
                 (['--dry-run', '--tipo', 'wps-pins', '--interfaz', 'wlan0', '--bssid',
                   '02:11:22:33:44:55', '--canal', '6'], 'Plan:')]
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, XDG_STATE_HOME=td, XDG_CONFIG_HOME=td,
                       AUDITORIA_DIR=td, AUDITOR_MON_SYSTEMD='0')
            env.pop('PYTHONPATH', None)
            for args, esperado in casos:
                r = subprocess.run(['bash', str(AQUI / 'auditor_generico.sh'), '--idioma', 'en', *args],
                                   cwd='/tmp', env=env, input='2\n4\n0\n0\n0\n',
                                   text=True, capture_output=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(esperado, r.stdout + r.stderr)
                self.assertNotIn('{', r.stdout + r.stderr)
                self.assertNotIn('Idioma / Language', r.stdout + r.stderr)

    def test_bash_t_porcentaje_y_valores_con_llaves_no_se_reinterpretan(self):
        codigo = ('set -u; SCRIPT_DIR=$1; source "$1/i18n.sh"; '
                  't salida x.y "100% {campo}" campo "{dato}%"; printf "%s" "$salida"')
        r = subprocess.run(['bash', '-c', codigo, '--', str(AQUI)],
                           capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout, '100% {dato}%')
