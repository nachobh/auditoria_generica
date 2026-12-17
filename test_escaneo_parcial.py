"""Vuelco periódico e inmediato de la lista de escaneo (caída de SSH)."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import extras_wifi

STUB_AIRODUMP = (
    '#!/bin/sh\n'
    'prev=""\n'
    'for a in "$@"; do [ "$prev" = "-w" ] && w="$a"; prev="$a"; done\n'
    '{\n'
    "echo 'BSSID, First time seen, Last time seen, channel, Speed, Privacy,"
    " Cipher, ID, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key'\n"
    "echo 'AA:BB:CC:DD:EE:FF, 2026-01-01 00:00:00, 2026-01-01 00:00:01, 6,"
    " 54, IS, WPA2, 0, -40, 10, 0, 0.0.0.0, 0, PruebaParcial,'\n"
    "} > \"$w-01.csv\"\n"
    '[ -n "${MATAR_INT:-}" ] && kill -INT $PPID\n'
    'sleep 30\n')


class EscaneoParcialTests(unittest.TestCase):
    def _mocks(self, td):
        stub = Path(td) / "airodump-ng"
        stub.write_text(STUB_AIRODUMP)
        stub.chmod(0o755)
        return (patch.object(extras_wifi.shutil, "which", return_value=str(stub)),
                patch.object(extras_wifi.os, "geteuid", return_value=0),
                patch.object(extras_wifi, "_modo_interfaz",
                             return_value="monitor"),
                patch.object(extras_wifi, "limitar_captura",
                             new=MagicMock()))

    def test_vuelco_periodico_a_guardar_en(self):
        with tempfile.TemporaryDirectory() as td:
            guardado = Path(td) / "guardado.log"
            parches = self._mocks(td)
            with parches[0], parches[1], parches[2], parches[3]:
                salida = io.StringIO()
                with redirect_stdout(salida):
                    rc = extras_wifi.wifi_escanear(
                        "wlan0", segundos=5, forzar=True,
                        guardar_en=str(guardado))
            self.assertEqual(rc, 0, salida.getvalue())
            texto = guardado.read_text()
            self.assertIn("MONITOR wlan0", texto)
            self.assertIn("AP 1 AA:BB:CC:DD:EE:FF 6 -40 PruebaParcial", texto)

    def test_sigint_interrumpe_y_guarda_parcial(self):
        # el stub manda SIGINT al módulo nada más escribir el CSV: el escaneo
        # debe parar en ~1 s, avisar y dejar la lista parcial en disco
        with tempfile.TemporaryDirectory() as td:
            guardado = Path(td) / "guardado.log"
            parches = self._mocks(td)
            os.environ["MATAR_INT"] = "1"
            try:
                with parches[0], parches[1], parches[2], parches[3]:
                    salida = io.StringIO()
                    inicio = time.time()
                    with redirect_stdout(salida):
                        rc = extras_wifi.wifi_escanear(
                            "wlan0", segundos=600, forzar=True,
                            guardar_en=str(guardado))
            finally:
                os.environ.pop("MATAR_INT", None)
            duracion = time.time() - inicio
            self.assertEqual(rc, 0, salida.getvalue())
            self.assertLess(duracion, 15, "el SIGINT no interrumpió rápido")
            self.assertIn("interrumpido", salida.getvalue())
            self.assertIn("AP 1 AA:BB:CC:DD:EE:FF", guardado.read_text())

    def test_lista_parcial_es_reelegible_por_la_opcion_3(self):
        # el nombre por defecto (wifi-escanear_parcial_*.log) debe casar con
        # el glob que usa escanear_ultima_lista en el auditor
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"AUDITORIA_DIR": td}):
                d = extras_wifi._dir_listas()
            self.assertEqual(d, Path(td) / "monitor_diferido")
            d.mkdir(parents=True)
            f = d / f"wifi-escanear_parcial_{int(time.time())}.log"
            f.write_text("MONITOR wlan0\nAP 1 AA:BB:CC:DD:EE:FF 6 -40 X\n")
            import glob
            self.assertTrue(glob.glob(str(d / "wifi-escanear_*.log")))


if __name__ == "__main__":
    unittest.main()
