from contextlib import redirect_stdout
import io
import unittest
from unittest.mock import patch

import extras_wifi


class WifiMonitorTests(unittest.TestCase):
    def test_rechaza_interfaz_desconocida(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]):
            with self.assertRaisesRegex(ValueError, "no aparece como interfaz WiFi"):
                extras_wifi.wifi_monitor("wlan1", "activar", seco=True)

    def test_rechaza_accion_invalida(self):
        with self.assertRaisesRegex(ValueError, "--accion"):
            extras_wifi.wifi_monitor("wlan0", "freir-huevos")

    def test_niega_activar_sobre_ruta_por_defecto_sin_forzar(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan0"):
            with self.assertRaisesRegex(ValueError, "ruta por defecto"):
                extras_wifi.wifi_monitor("wlan0", "activar", forzar=False, seco=True)
            # con --forzar sí deja pasar hasta el plan (dry-run no toca nada)
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0", "activar", forzar=True, seco=True)
            self.assertEqual(rc, 0)
            self.assertIn("desconectará", salida.getvalue())

    def test_desactivar_sobre_ruta_por_defecto_no_requiere_forzar(self):
        # sólo "activar" sobre la interfaz de la ruta por defecto es arriesgado
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan0"):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0", "desactivar", seco=True)
            self.assertEqual(rc, 0)

    def test_listar_sin_interfaces(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=[]):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.listar_interfaces_wifi()
            self.assertEqual(rc, 1)
            self.assertIn("No se detectaron", salida.getvalue())

    def test_listar_marca_la_interfaz_predeterminada(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0", "wlan1"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan0"), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.listar_interfaces_wifi()
            self.assertEqual(rc, 0)
            lineas = salida.getvalue().splitlines()
            fila_wlan0 = next(l for l in lineas if l.startswith("wlan0"))
            fila_wlan1 = next(l for l in lineas if l.startswith("wlan1"))
            self.assertIn("cuidado", fila_wlan0)
            self.assertNotIn("cuidado", fila_wlan1)

    def test_activar_imprime_linea_monitor(self):
        # el ciclo diferido del bash parsea MONITOR=<nombre> (estilo ARTEFACTO=)
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan9"), \
             patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "activar_monitor", return_value="wlan0mon"):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0", "activar", forzar=True)
            self.assertEqual(rc, 0)
            self.assertIn("MONITOR=wlan0mon", salida.getvalue())

    def test_desactivar_no_afirma_exito_si_sigue_en_monitor(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0mon"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan9"), \
             patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "desactivar_monitor", return_value="wlan0"), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="monitor"):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
            self.assertEqual(rc, 3)
            self.assertIn("AVISO", salida.getvalue())
            self.assertNotIn("ya puedes", salida.getvalue())

    def test_desactivar_confirma_gestionada(self):
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0mon"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan9"), \
             patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "desactivar_monitor", return_value="wlan0"), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
            self.assertEqual(rc, 0)
            self.assertIn("vuelve a gestionada", salida.getvalue())

    def test_desactivar_sin_confirmacion_es_inconcluyente(self):
        # sin 'iw' o con la interfaz desaparecida no se puede AFIRMAR éxito:
        # código 3 (inconcluyente), no 0
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0mon"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan9"), \
             patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "desactivar_monitor", return_value="wlan0"), \
             patch.object(extras_wifi, "_modo_interfaz", return_value=None):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
            self.assertEqual(rc, 3)
            self.assertIn("SIN verificar", salida.getvalue())

    def test_desactivar_sin_nmcli_lo_declara(self):
        # gestionada confirmada pero sin nmcli: no se puede afirmar que se
        # pidió la reconexión — el mensaje debe decirlo
        with patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0mon"]), \
             patch.object(extras_wifi, "_interfaz_predeterminada", return_value="wlan9"), \
             patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "desactivar_monitor", return_value="wlan0"), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"), \
             patch.object(extras_wifi.shutil, "which", return_value=None):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
            self.assertEqual(rc, 0)
            self.assertIn("sin 'nmcli'", salida.getvalue())


if __name__ == "__main__":
    unittest.main()
