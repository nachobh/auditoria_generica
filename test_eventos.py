"""Diario de eventos del kit: el post-mortem que sobrevive al reinicio.

Las placas de pruebas (Orange Pi Zero) se caen duro a mitad de operación;
el diario en disco con fsync es lo único que permite saber después qué
pasó (quién cambió la MAC, si wpa_cli reasoció, qué devolvió el DHCP).
"""
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
import io
from pathlib import Path
from unittest.mock import MagicMock, patch

import extras_wifi

SCRIPT = Path(__file__).resolve().parent / "auditor_generico.sh"



def _extraer_funcion(nombre):
    """Saca del script la función de shell `nombre` (de su def hasta el })."""
    extracto = subprocess.run(
        ["bash", "-c",
         "sed -n '/^%s()/,/^}/p' '%s'" % (nombre, SCRIPT)],
        capture_output=True, text=True, check=True).stdout
    assert extracto.strip(), "función %s no encontrada" % nombre
    return extracto


class DirBaseBajoSudoTests(unittest.TestCase):
    # bajo sudo, $HOME es /root y los trabajos (con su password.txt) acababan
    # en /root/auditoria_logs, ilegibles para el usuario que invoca

    def test_root_con_sudo_user_usa_la_casa_del_invocador(self):
        fn = _extraer_funcion("dir_base_defecto")
        entorno = dict(os.environ)
        entorno.pop("AUDITORIA_DIR", None)
        entorno.pop("AUDITOR_LOGS", None)
        proceso = subprocess.run(
            ["bash", "-c",
             'SUDO_USER=$(id -un); id(){ echo 0; }; HOME=/root; '
             'eval "$FN"; dir_base_defecto'],
            capture_output=True, text=True, check=True,
            env=dict(entorno, FN=fn))
        self.assertEqual(proceso.stdout.strip(),
                         os.path.expanduser("~") + "/auditoria_logs")

    def test_auditoria_dir_manda_sobre_todo(self):
        fn = _extraer_funcion("dir_base_defecto")
        proceso = subprocess.run(
            ["bash", "-c",
             'SUDO_USER=$(id -un); id(){ echo 0; }; HOME=/root; '
             'export AUDITORIA_DIR=/tmp/mis_logs; eval "$FN"; dir_base_defecto'],
            capture_output=True, text=True, check=True,
            env=dict(os.environ, FN=fn))
        self.assertEqual(proceso.stdout.strip(), "/tmp/mis_logs")


class DiarioEventosTests(unittest.TestCase):
    def test_cli_muestra_diario_y_respeta_lineas(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "eventos.log").write_text("linea1\nlinea2\nlinea3\n")
            entorno = dict(os.environ, AUDITORIA_DIR=td, XDG_STATE_HOME=td)
            proceso = subprocess.run(
                ["bash", str(SCRIPT), "--tipo", "eventos", "--lineas", "2"],
                capture_output=True, text=True, timeout=30, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("linea3", proceso.stdout)
            self.assertIn("linea2", proceso.stdout)
            self.assertNotIn("linea1", proceso.stdout)

    def test_cli_sin_diario_lo_dice(self):
        with tempfile.TemporaryDirectory() as td:
            entorno = dict(os.environ, AUDITORIA_DIR=td, XDG_STATE_HOME=td)
            proceso = subprocess.run(
                ["bash", str(SCRIPT), "--tipo", "eventos"],
                capture_output=True, text=True, timeout=30, env=entorno)
            self.assertEqual(proceso.returncode, 0, proceso.stderr)
            self.assertIn("sin eventos", proceso.stdout + proceso.stderr)

    def test_wifi_mac_deja_rastro_en_el_diario(self):
        # tras el batacazo el diario es la única evidencia: debe registrar
        # el cambio de MAC y cada intento de reconexión wpa_cli
        llamadas = []

        def fake_run(cmd, *a, **k):
            llamadas.append(list(cmd))

            if "status" in cmd:
                out = "wpa_state=COMPLETED\n"
            elif "addr" in cmd:
                out = " inet 192.168.1.74/24 scope global wlan0\n"
            else:
                out = "OK\n"

            class R:
                returncode = 0
                stdout = out
            return R()

        def fake_which(c):
            return f"/usr/bin/{c}" if c in ("wpa_cli", "dhcpcd", "ip") else None

        with tempfile.TemporaryDirectory() as td:
            addr = MagicMock()
            addr.read_text.return_value = "12:42:3e:2f:24:02\n"
            RutaReal = extras_wifi.Path

            def fake_path(p):
                return addr if str(p).startswith("/sys/class/net") else RutaReal(p)

            with patch.dict(os.environ, {"AUDITORIA_DIR": td}), \
                 patch.object(extras_wifi, "Path", new=fake_path), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_modo_interfaz", return_value="managed"), \
                 patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
                 patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
                 patch.object(extras_wifi.time, "sleep"), \
                 patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
                with redirect_stdout(io.StringIO()):
                    rc = extras_wifi.wifi_mac("wlan0", "random")
            self.assertEqual(rc, 0)
            self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "reassociate"],
                          llamadas)
            diario = (Path(td) / "eventos.log").read_text()
            self.assertIn("wifi-mac wlan0: 12:42:3e:2f:24:02 → ", diario)
            self.assertIn("reconectar wlan0: wpa_cli reassociate rc=0", diario)
            self.assertIn("dhcp wlan0: dhcpcd", diario)


if __name__ == "__main__":
    unittest.main()
