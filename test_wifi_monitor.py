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

    def test_desactivar_sin_nmcli_reasocia_por_wpa(self):
        # imágenes Armbian legacy (Orange Pi Zero): sin NetworkManager la
        # reconexión tras desactivar monitor debe hacerla wpa_cli reassociate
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
            return f"/usr/bin/{c}" if c in ("wpa_cli", "dhcpcd", "ip", "iw") else None

        llamadas_modo = {"n": 0}

        def fake_modo(i):
            if i == "wlan0mon":
                # monitor durante el guard y el chequeo de desactivar (sin
                # airmon-ng el primer `if airmon and ...` hace cortocircuito);
                # tras el down/up la monitora desaparece (None)
                llamadas_modo["n"] += 1
                return "monitor" if llamadas_modo["n"] <= 2 else None
            return "managed"

        with patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "_modo_interfaz", side_effect=fake_modo), \
             patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.time, "sleep"), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
        self.assertEqual(rc, 0, salida.getvalue())
        self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "reassociate"],
                      llamadas)
        self.assertIn(["/usr/bin/dhcpcd", "-n", "wlan0"], llamadas)
        self.assertIn("reasociado", salida.getvalue())

    def test_reconectar_sin_cliente_dhcp_usa_networkctl(self):
        # Armbian con systemd-networkd: no hay dhcpcd/dhclient sueltos, el
        # empujón de IP lo da networkctl renew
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
            return f"/usr/bin/{c}" if c in ("wpa_cli", "networkctl") else None

        with patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.time, "sleep"), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
            self.assertTrue(extras_wifi._reconectar_wpa("wlan0"))
        self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "reassociate"],
                      llamadas)
        self.assertIn(["/usr/bin/networkctl", "renew", "wlan0"], llamadas)

    def test_reiniciar_supplicant_descubre_unidad_netplan(self):
        # Armbian con netplan: la unidad viva es netplan-wpa-<iface>; el kit
        # debe descubrirla con list-units y reiniciarla (no a ciegas
        # wpa_supplicant@, que en esas imágenes ni existe)
        llamadas = []

        def fake_run(cmd, *a, **k):
            llamadas.append(list(cmd))
            if "list-units" in cmd:
                out = ("netplan-wpa-wlan0.service loaded active running\n"
                       "wpa_supplicant.service loaded active running\n")
            elif "addr" in cmd:
                out = " inet 192.168.1.51/24 scope global wlan0\n"
            else:
                out = ""

            class R:
                returncode = 0
                stdout = out
            return R()

        def fake_which(c):
            return f"/usr/bin/{c}" if c in ("systemctl", "ip") else None

        with patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.time, "sleep"), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
            self.assertTrue(extras_wifi.reiniciar_supplicant("wlan0"))
        self.assertIn(["/usr/bin/systemctl", "restart", "netplan-wpa-wlan0.service"],
                      llamadas)

    def test_reconectar_no_confia_en_ok_sin_completed(self):
        # el fallo de hoy en el banco: reauthenticate responde «OK» pero no
        # completa la asociación; la cadena no debe pararse ahí y debe
        # llegar hasta reconnect, que es el que reconecta de verdad
        llamadas = []
        estado = {"wpa": "DISCONNECTED"}

        def fake_run(cmd, *a, **k):
            llamadas.append(list(cmd))
            if "status" in cmd:
                out = f"wpa_state={estado['wpa']}\n"
            elif "reconnect" in cmd:
                estado["wpa"] = "COMPLETED"
                out = "OK\n"
            elif "reauthenticate" in cmd:
                out = "OK\n"  # OK mentiroso: no asocia
            else:
                out = "FAIL\n"

            class R:
                returncode = 0
                stdout = out
            return R()

        def fake_which(c):
            return f"/usr/bin/{c}" if c in ("wpa_cli", "dhcpcd") else None

        with patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run), \
             patch.object(extras_wifi.time, "sleep"):
            self.assertTrue(extras_wifi._reconectar_wpa("wlan0"))
        self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "reconnect"],
                      llamadas)
        self.assertIn(["/usr/bin/dhcpcd", "-n", "wlan0"], llamadas)

    def test_wifi_mac_detiene_supplicant_antes_del_cambio(self):
        # XR819 entra en pánico con cambios de MAC con el supplicant vivo:
        # la unidad netplan-wpa debe PARARSE antes de tocar la MAC
        from unittest.mock import MagicMock
        llamadas = []

        def fake_run(cmd, *a, **k):
            llamadas.append(list(cmd))
            if "list-units" in cmd:
                out = "netplan-wpa-wlan0.service loaded active running\n"
            elif "status" in cmd:
                out = "wpa_state=COMPLETED\n"
            elif "addr" in cmd:
                out = " inet 192.168.1.51/24 scope global wlan0\n"
            else:
                out = "OK\n"

            class R:
                returncode = 0
                stdout = out
            return R()

        def fake_which(c):
            return f"/usr/bin/{c}" if c in ("wpa_cli", "dhcpcd", "ip",
                                            "systemctl") else None

        addr = MagicMock()
        addr.read_text.return_value = "12:42:28:96:72:c9\n"
        with patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"), \
             patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi, "Path", return_value=addr), \
             patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.time, "sleep"), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_mac("wlan0", "random")
        self.assertEqual(rc, 0, salida.getvalue())
        paradas = [i for i, c in enumerate(llamadas)
                   if c == ["/usr/bin/systemctl", "stop",
                            "netplan-wpa-wlan0.service"]]
        cambios = [i for i, c in enumerate(llamadas) if "address" in c]
        self.assertTrue(paradas and cambios,
                        f"faltan stop/cambio en {llamadas}")
        self.assertLess(paradas[0], cambios[0],
                        "el supplicant debe pararse ANTES de cambiar la MAC")

    def test_wifi_mac_sin_nmcli_reasocia_por_wpa(self):
        # cambiar la MAC de la interfaz que sostiene el SSH sin nmcli debe
        # terminar en wpa_cli reassociate, no dejar la placa aislada
        from unittest.mock import MagicMock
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

        addr = MagicMock()
        addr.read_text.return_value = "12:42:3e:2f:24:02\n"
        with patch.object(extras_wifi.os, "geteuid", return_value=0), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"), \
             patch.object(extras_wifi, "_interfaces_wifi", return_value=["wlan0"]), \
             patch.object(extras_wifi, "Path", return_value=addr), \
             patch.object(extras_wifi.shutil, "which", side_effect=fake_which), \
             patch.object(extras_wifi.time, "sleep"), \
             patch.object(extras_wifi.subprocess, "run", side_effect=fake_run):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_mac("wlan0", "random")
        self.assertEqual(rc, 0, salida.getvalue())
        self.assertIn(["/usr/bin/wpa_cli", "-i", "wlan0", "reassociate"],
                      llamadas)
        self.assertIn("reasociado", salida.getvalue())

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
             patch.object(extras_wifi, "desactivar_monitor",
                          return_value=("wlan0", "se ha pedido a NetworkManager que la reconecte")), \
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
             patch.object(extras_wifi, "desactivar_monitor",
                          return_value=("wlan0", "se ha pedido a NetworkManager que la reconecte")), \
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
             patch.object(extras_wifi, "desactivar_monitor",
                          return_value=("wlan0", "se ha pedido a NetworkManager que la reconecte")), \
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
             patch.object(extras_wifi, "desactivar_monitor",
                          return_value=("wlan0", "sin 'nmcli' ni 'wpa_cli' NO se ha podido pedir la reconexión")), \
             patch.object(extras_wifi, "_modo_interfaz", return_value="managed"), \
             patch.object(extras_wifi.shutil, "which", return_value=None):
            salida = io.StringIO()
            with redirect_stdout(salida):
                rc = extras_wifi.wifi_monitor("wlan0mon", "desactivar")
            self.assertEqual(rc, 0)
            self.assertIn("sin 'nmcli'", salida.getvalue())


if __name__ == "__main__":
    unittest.main()
