"""Tests de extras_bluetooth.py con herramientas BT stubbeadas.

Nada toca radio real: los binarios (bluetoothctl, hcitool, sdptool,
l2ping, gatttool) se sustituyen por guiones en un PATH temporal y las
sondeas de sistema (versiones, main.conf, adaptador) se parchean.
"""
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import extras_bluetooth as bt

AUDITOR = Path(__file__).with_name("auditor_generico.sh")


def _stub(dirpath, nombre, cuerpo):
    p = dirpath / nombre
    p.write_text("#!/bin/sh\n" + cuerpo, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP)


def _args(**kw):
    class A:
        pass
    a = A()
    for k, v in kw.items():
        setattr(a, k, v)
    return a


class Audit(unittest.TestCase):
    def _run(self, conf, mostrar, emparejados=(), kernel=(7, 1)):
        out = io.StringIO()
        with patch.object(bt, "_binario", lambda n: "/usr/bin/bluetoothctl"), \
             patch.object(bt, "_version_bluez", lambda: (5, 82)), \
             patch.object(bt, "_version_kernel", lambda: kernel), \
             patch.object(bt, "_main_conf", lambda: conf), \
             patch.object(bt, "_obex_vivo", lambda: False), \
             patch.object(bt, "_controladores", lambda: ["hci0"]), \
             patch.object(bt, "_hciconfig", lambda hci: "LMP Version 5.4 (0xd)"), \
             patch.object(bt, "_mostrar", lambda hci=None: mostrar), \
             patch.object(bt, "_emparejados", lambda: emparejados):
            with redirect_stdout(out):
                rc = bt.bt_audit(_args(dry_run=False))
        return rc, out.getvalue()

    def test_dry_run_no_toca_nada(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_audit(_args(dry_run=True))
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue().startswith("Plan: "))

    def test_sin_sc_degrada_a_1_y_avisa_knob(self):
        rc, texto = self._run({}, "  Name: Equipo\n  Address: AA:BB:CC:DD:EE:01\n"
                              "  Discoverable: no\n  Pairable: no\n")
        self.assertEqual(rc, 1)
        self.assertIn("KNOB", texto)
        self.assertIn("Equipo", texto)

    def test_sc_activado_menciona_mitigacion(self):
        rc, texto = self._run({"SecureConnections": "true"},
                              "  Name: x\n  Address: AA:BB:CC:DD:EE:01\n")
        self.assertIn("SecureConnections=true", texto)

    def test_kernel_viejo_bleedingtooth(self):
        rc, texto = self._run({}, "  Name: x\n", kernel=(4, 19))
        self.assertIn("BleedingTooth", texto)

    def test_descubrible_es_hallazgo(self):
        rc, texto = self._run({}, "  Name: x\n  Discoverable: yes\n  Pairable: yes\n")
        self.assertEqual(rc, 1)
        self.assertIn("descubrible", texto.lower())

    def test_pincho_lmp_viejo_es_hallazgo(self):
        out = io.StringIO()
        with patch.object(bt, "_binario", lambda n: "/usr/bin/bluetoothctl"), \
             patch.object(bt, "_version_bluez", lambda: (5, 82)), \
             patch.object(bt, "_version_kernel", lambda: (7, 1)), \
             patch.object(bt, "_main_conf", lambda: {"SecureConnections": "true"}), \
             patch.object(bt, "_obex_vivo", lambda: False), \
             patch.object(bt, "_controladores", lambda: ["hci0", "hci1"]), \
             patch.object(bt, "_hciconfig",
                          lambda hci: "LMP Version 1.2 (0x2)" if hci == "hci1" else "LMP Version 5.4"), \
             patch.object(bt, "_mostrar", lambda hci=None: "  Name: x\n"), \
             patch.object(bt, "_emparejados", lambda: []):
            with redirect_stdout(out):
                rc = bt.bt_audit(_args(dry_run=False))
        self.assertEqual(rc, 1)
        self.assertIn("hci1", out.getvalue())

    def test_sin_bluetoothctl_es_2(self):
        with patch.object(bt, "_binario", lambda n: None):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = bt.bt_audit(_args(dry_run=False))
        self.assertEqual(rc, 2)


class Scan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        _stub(self.dir, "hcitool", 'echo "Inquiry completed"; echo "AA:BB:CC:DD:EE:FF"\n')
        _stub(self.dir, "bluetoothctl",
              'if [ "$1" = "--timeout" ]; then exit 0; fi\n'
              'echo "Device C0:11:22:33:44:55 LlaveroBLE"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def _scan(self, segundos=5, extra=None):
        destino = str(self.dir / "lista.log")
        out = io.StringIO()
        env = {"PATH": str(self.dir) + os.pathsep + os.environ["PATH"]}
        with patch.dict(os.environ, env), \
             patch.object(bt, "_adaptador", lambda: True):
            with redirect_stdout(out):
                rc = bt.bt_scan(_args(dry_run=False, segundos=segundos,
                                      guardar_en=destino))
        return rc, out.getvalue(), destino

    def test_artefacto_y_clasificacion(self):
        rc, texto, destino = self._scan()
        self.assertEqual(rc, 0)
        lineas = (Path(destino).read_text(encoding="utf-8")).splitlines()
        self.assertIn("DISPOSITIVO AA:BB:CC:DD:EE:FF publica", " ".join(lineas)[:200])
        self.assertTrue(any(l.startswith("DISPOSITIVO C0:11:22:33:44:55 static-random")
                            for l in lineas))
        self.assertIn("ARTEFACTO=", texto)

    def test_segundos_fuera_de_rango(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_scan(_args(dry_run=False, segundos=400, guardar_en=None))
        self.assertEqual(rc, 3)

    def test_sin_adaptador_es_2(self):
        env = {"PATH": str(self.dir) + os.pathsep + os.environ["PATH"]}
        with patch.dict(os.environ, env), patch.object(bt, "_adaptador", lambda: False):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = bt.bt_scan(_args(dry_run=False, segundos=5, guardar_en=None))
        self.assertEqual(rc, 2)

    def test_dry_run(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_scan(_args(dry_run=True, segundos=30, guardar_en=None))
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue().startswith("Plan: "))


class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        _stub(self.dir, "bluetoothctl",
              'echo "Name: AltavozTest"; echo "UUID: Audio Remote (0000110c-0000-1000-8000-00805f9b34fb)"\n')
        _stub(self.dir, "hcitool", 'echo "LMP version 8"; echo "LMP features: 0x00 EDR"\n')
        _stub(self.dir, "sdptool",
              'echo "Service Name: OBEX Phonebook Access Server"\n')
        _stub(self.dir, "l2ping", 'echo "1 bytes from AA:BB:CC:DD:EE:FF: time=12.3 ms"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def _probe(self, mac="AA:BB:CC:DD:EE:FF"):
        out = io.StringIO()
        env = {"PATH": str(self.dir) + os.pathsep + os.environ["PATH"]}
        with patch.dict(os.environ, env), patch.object(bt, "_adaptador", lambda: True):
            with redirect_stdout(out):
                rc = bt.bt_probe(_args(dry_run=False, mac=mac))
        return rc, out.getvalue()

    def test_superficie_y_knob(self):
        rc, texto = self._probe()
        self.assertEqual(rc, 0)
        self.assertIn("PBAP", texto)
        self.assertIn("KNOB", texto)
        self.assertIn("l2ping OK", texto)

    def test_mac_invalida(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_probe(_args(dry_run=False, mac="no-es-mac"))
        self.assertEqual(rc, 3)

    def test_inalcanzable_es_1(self):
        _stub(self.dir, "hcitool", "exit 1\n")
        _stub(self.dir, "sdptool", "exit 1\n")
        _stub(self.dir, "l2ping", "exit 1\n")
        _stub(self.dir, "bluetoothctl", "exit 1\n")
        rc, texto = self._probe()
        self.assertEqual(rc, 1)
        self.assertIn("ninguna sonda", texto)

    def test_dry_run(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_probe(_args(dry_run=True, mac="AA:BB:CC:DD:EE:FF"))
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue().startswith("Plan: "))


class Gatt(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        _stub(self.dir, "gatttool", """case "$*" in
*--primary*)
  echo "handle 0x0001 - handle 0x0007 uuid 00001800-0000-1000-8000-00805f9b34fb"
  echo "handle 0x0008 - handle 0x0012 uuid 0000180a-0000-1000-8000-00805f9b34fb"
  ;;
*--secondary*)
  echo "handle 0x0003 - handle 0x0004 uuid 00002a00-0000-1000-8000-00805f9b34fb"
  ;;
*--char-read-hnd*)
  echo "characteristic value handle: 0x0004, value: 48 6f 6c 61"
  ;;
esac
""")

    def tearDown(self):
        self.tmp.cleanup()

    def test_lee_nombre_sin_emparejar(self):
        out = io.StringIO()
        env = {"PATH": str(self.dir) + os.pathsep + os.environ["PATH"]}
        with patch.dict(os.environ, env), patch.object(bt, "_adaptador", lambda: True):
            with redirect_stdout(out):
                rc = bt.bt_gatt(_args(dry_run=False, mac="AA:BB:CC:DD:EE:FF",
                                      max_attrs=20))
        self.assertEqual(rc, 0)
        texto = out.getvalue()
        self.assertIn("Device Name", texto)
        self.assertIn("Hola", texto)

    def test_sin_respuesta_es_1(self):
        _stub(self.dir, "gatttool", "exit 1\n")
        out = io.StringIO()
        env = {"PATH": str(self.dir) + os.pathsep + os.environ["PATH"]}
        with patch.dict(os.environ, env), patch.object(bt, "_adaptador", lambda: True):
            with redirect_stdout(out):
                rc = bt.bt_gatt(_args(dry_run=False, mac="AA:BB:CC:DD:EE:FF",
                                      max_attrs=20))
        self.assertEqual(rc, 1)

    def test_dry_run(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bt.bt_gatt(_args(dry_run=True, mac="AA:BB:CC:DD:EE:FF", max_attrs=20))
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue().startswith("Plan: "))


class Tipos(unittest.TestCase):
    def test_clasificacion_direcciones(self):
        self.assertEqual(bt._tipo_direccion("C0:11:22:33:44:55"), "static-random")
        self.assertEqual(bt._tipo_direccion("40:11:22:33:44:55"), "resolvable-pvt")
        self.assertEqual(bt._tipo_direccion("AA:BB:CC:DD:EE:FF"), "publica")

    def test_parseo_lmp(self):
        lmp, ssp, sc = bt._parsea_lmp("LMP version 8\nLMP features: Secure Connections\n")
        self.assertEqual((lmp, ssp, sc), (8, True, True))
        lmp, ssp, sc = bt._parsea_lmp("nada")
        self.assertEqual((lmp, ssp, sc), (None, False, False))
        lmp, ssp, sc = bt._parsea_lmp(
            "LMP Version: 1.2 (0x2) LMP Subversion: 0x309\n"
            "Features: 0xff 0xfe 0x0d 0x38\n")
        self.assertEqual((lmp, ssp, sc), (2, False, False))
        lmp, ssp, sc = bt._parsea_lmp(
            "LMP Version: 11.0 (0xb)\n\t\t<Secure Connections>\n")
        self.assertEqual((lmp, ssp, sc), (11, True, True))


class Despacho(unittest.TestCase):
    def test_kit_enruta_bt_auditoria(self):
        p = subprocess.run(["bash", str(AUDITOR), "--tipo", "bt-audit", "--dry-run"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Plan:", p.stdout)


if __name__ == "__main__":
    unittest.main()
