"""Pruebas del modo wifi-conectar: guion .sh de reconexión + nmcli simulado."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import extras_wifi


def _stub_nmcli(td, ok=True, perfil="MiCasa"):
    ruta = Path(td) / "nmcli"
    ruta.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        '  *"device wifi connect"*) exit %d;;\n'
        '  *"GENERAL.CONNECTION"*) echo "GENERAL.CONNECTION:%s";;\n'
        "esac\n"
        "exit 0\n" % (0 if ok else 1, perfil if ok else "--"))
    ruta.chmod(0o755)
    return str(ruta)


class WifiConectarTests(unittest.TestCase):
    def test_plan_dry_run_sin_radio(self):
        # sin interfaces WiFi el plan sigue siendo válido (no toca nada)
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=[]):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                              seco=True, script="/tmp/x.sh")
            self.assertEqual(rc, 0)
            self.assertIn("Plan:", salida.getvalue())

    def test_rechaza_modo_monitor(self):
        with patch.object(extras_wifi, "_modo_interfaz",
                          return_value="monitor"):
            with self.assertRaisesRegex(ValueError, "modo monitor"):
                extras_wifi.wifi_connect("MiCasa", "secreta", "wlan0",
                                         seco=True)

    def test_rechaza_espera_descabellada(self):
        with self.assertRaisesRegex(ValueError, "--espera"):
            extras_wifi.wifi_connect("MiCasa", "secreta", "wlan0",
                                     espera=9999, seco=True)

    def test_conecta_graba_guion_y_verifica(self):
        with tempfile.TemporaryDirectory() as td:
            guion = Path(td) / "wifi-MiCasa.sh"
            with patch.object(extras_wifi.shutil, "which",
                              return_value=_stub_nmcli(td)), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_interfaz_predeterminada",
                              return_value="wlan9"):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                                  "wlan0", str(guion))
            self.assertEqual(rc, 0, salida.getvalue())
            self.assertIn("conectado a «MiCasa»", salida.getvalue())
            texto = guion.read_text()
            self.assertIn('nmcli device wifi connect "$SSID" password '
                          '"$PASS" ifname "$IFACE"', texto)
            self.assertEqual(stat.S_IMODE(guion.stat().st_mode), 0o700)
            # el guion generado debe ser bash válido
            subprocess.run(["bash", "-n", str(guion)], check=True)

    def test_avisa_si_la_sesion_vive_por_esa_interfaz(self):
        with tempfile.TemporaryDirectory() as td:
            guion = Path(td) / "wifi-MiCasa.sh"
            with patch.object(extras_wifi.shutil, "which",
                              return_value=_stub_nmcli(td)), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_interfaz_predeterminada",
                              return_value="wlan0"):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    extras_wifi.wifi_connect("MiCasa", "secreta", "wlan0",
                                             str(guion))
            self.assertIn("SSH caerá", salida.getvalue())

    def test_nmcli_rechazado_deja_guion_y_rc1(self):
        with tempfile.TemporaryDirectory() as td:
            guion = Path(td) / "wifi-MiCasa.sh"
            with patch.object(extras_wifi.shutil, "which",
                              return_value=_stub_nmcli(td, ok=False)), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_interfaz_predeterminada",
                              return_value="wlan9"):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                                  "wlan0", str(guion))
            self.assertEqual(rc, 1)
            self.assertTrue(guion.exists())
            self.assertIn("nmcli rechazó", salida.getvalue())

    def test_perfil_distinto_no_da_conexion_buena(self):
        with tempfile.TemporaryDirectory() as td:
            guion = Path(td) / "wifi-MiCasa.sh"
            with patch.object(extras_wifi.shutil, "which",
                              return_value=_stub_nmcli(td, perfil="OtraRed")), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_interfaz_predeterminada",
                              return_value="wlan9"):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                                  "wlan0", str(guion))
            self.assertEqual(rc, 1)
            self.assertIn("OtraRed", salida.getvalue())

    def test_guion_escapa_caracteres_especiales(self):
        with tempfile.TemporaryDirectory() as td:
            guion = Path(td) / "wifi-raro.sh"
            with patch.object(extras_wifi.shutil, "which",
                              return_value=_stub_nmcli(td, perfil="Mi; Casa")), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi, "_interfaz_predeterminada",
                              return_value="wlan9"):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("Mi; Casa", 'p"a$s',
                                                  "wlan0", str(guion))
            self.assertEqual(rc, 0, salida.getvalue())
            subprocess.run(["bash", "-n", str(guion)], check=True)
            # el guion debe poder evaluarse sin ejecutar nmcli real: solo sintaxis
            texto = guion.read_text()
            self.assertIn("'Mi; Casa'", texto)
            self.assertIn("'p\"a$s'", texto)

    def test_cli_dry_run_por_el_auditor(self):
        proceso = subprocess.run(
            ["bash", "auditor_generico.sh", "--tipo", "wifi-conectar",
             "--ssid", "Red Ficticia", "--pass", "secreta123", "--dry-run"],
            capture_output=True, text=True, timeout=15, cwd=os.path.dirname(
                os.path.abspath(extras_wifi.__file__)))
        self.assertEqual(proceso.returncode, 0, proceso.stderr)
        self.assertIn("Plan:", proceso.stdout)


if __name__ == "__main__":
    unittest.main()


class WifiConectarWpaTests(unittest.TestCase):
    """Rama sin NetworkManager: wpa_supplicant pelado (imágenes Armbian)."""

    def _fake(self, estado="COMPLETED", red="3"):
        llamadas = []

        def fake_run(cmd, *a, **k):
            llamadas.append(list(cmd))
            if "network" in cmd and "add" in cmd:
                out = red + "\n"
            elif "status" in cmd:
                out = (f"wpa_state={estado}\n"
                       + ("ssid=MiCasa\n" if estado == "COMPLETED" else ""))
            else:
                out = "OK\n"

            class R:
                returncode = 0
                stdout = out
            return R()

        def fake_which(c):
            if c == "nmcli":
                return None
            return f"/usr/bin/{c}" if c in ("wpa_cli", "dhcpcd") else None
        return llamadas, fake_run, fake_which

    def test_sin_nmcli_conecta_por_wpa(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            llamadas, fake_run, fake_which = self._fake()
            with patch.object(extras_wifi.shutil, "which",
                              side_effect=fake_which), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi.time, "sleep"), \
                 patch.object(extras_wifi.subprocess, "run",
                              side_effect=fake_run):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                                  "wlan0", espera=6,
                                                  script=str(Path(td) / "g.sh"))
            self.assertEqual(rc, 0, salida.getvalue())
            self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "set_network",
                           "3", "psk", '"secreta"'], llamadas)
            self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0",
                           "select_network", "3"], llamadas)
            self.assertIn(["/usr/bin/dhcpcd", "-n", "wlan0"], llamadas)
            self.assertIn("wpa_supplicant", salida.getvalue())
            # el guion debe ser dual (nmcli si existe, wpa_cli si no)
            guion = (Path(td) / "g.sh").read_text()
            self.assertIn("nmcli", guion)
            self.assertIn("wpa_cli", guion)
            subprocess.run(["bash", "-n", str(Path(td) / "g.sh")],
                           check=True)

    def test_sin_nmcli_ni_wpa_cli_falla(self):
        with patch.object(extras_wifi.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "wpasupplicant"):
                extras_wifi.wifi_connect("MiCasa", "secreta", "wlan0",
                                         script="/tmp/x.sh")

    def test_wpa_no_llega_a_completed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            _llamadas, fake_run, fake_which = self._fake(estado="SCANNING")
            with patch.object(extras_wifi.shutil, "which",
                              side_effect=fake_which), \
                 patch.object(extras_wifi.os, "geteuid", return_value=0), \
                 patch.object(extras_wifi.subprocess, "run",
                              side_effect=fake_run):
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_connect("MiCasa", "secreta",
                                                  "wlan0", espera=5,
                                                  script=str(Path(td) / "g.sh"))
            self.assertEqual(rc, 1)
            self.assertIn("no conectado", salida.getvalue())
