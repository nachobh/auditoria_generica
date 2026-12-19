#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests de wifi-multi (multi-ataque captura+deauth, v1.44.0): planes,
validaciones y ejecución con stubs de airodump-ng/hcxpcapngtool/iw."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ))
import extras_multi  # noqa: E402

B = "02:11:22:33:44:55"


def _bin(stub_dir, nombre, contenido):
    ruta = stub_dir / nombre
    ruta.write_text(contenido, encoding="utf-8")
    ruta.chmod(0o755)


STUB_AIRODUMP = """#!/usr/bin/env bash
w=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-w" ]]; then w="$2"; shift 2; else shift; fi
done
head -c 4096 /dev/zero | tr '\\0' 'x' > "$w-01.pcap"
printf 'BSSID, First seen, ESSID\\n%s, 1, Ficticia\\n' "%s" > "$w-01.csv"
sleep 300
"""
STUB_HCX_OK = """#!/usr/bin/env bash
prev=""; out=""
for a in "$@"; do
  [[ "$prev" == "-o" ]] && out="$a"
  prev="$a"
done
[[ -n "$out" ]] && echo 'WPA*02*d3d271caef415a1d528c34cf036ed18a*0200000003*001122334455*66778899aabb*4d69*resto' > "$out"
exit 0
"""
STUB_HCX_VACIO = """#!/usr/bin/env bash
prev=""; out=""
for a in "$@"; do
  [[ "$prev" == "-o" ]] && out="$a"
  prev="$a"
done
[[ -n "$out" ]] && : > "$out"
exit 0
"""
STUB_IW = """#!/usr/bin/env bash
echo "Interface wlanX
	type monitor
"
"""


def _correr(argv, entorno=None):
    env = dict(os.environ, AUDITOR_IDIOMA="es")
    env.update(entorno or {})
    return subprocess.run([sys.executable, str(RAIZ / "extras_multi.py")]
                          + argv, capture_output=True, text=True,
                          timeout=60, env=env)


class Planes(unittest.TestCase):
    def _args(self, **kw):
        base = dict(interfaz="wlan0mon", bssid=B, canal=6, cliente=None,
                    inyector=None, remoto=None,
                    remoto_ruta="/root/auditoria_generica/auditor_generico.sh",
                    remoto_interfaz="wlan0", golpes=8, rafaga=4,
                    intervalo=10, segundos=120)
        base.update(kw)
        return mock.Mock(**base)

    def test_plan_local_y_remoto(self):
        local = extras_multi.wifi_multi(self._args(inyector="wlan1mon"),
                                        seco=True)
        self.assertEqual(local, 0)
        remoto = extras_multi.wifi_multi(self._args(remoto="root@10.0.0.9"),
                                         seco=True)
        self.assertEqual(remoto, 0)

    def test_dos_planos_rechazados(self):
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(inyector="wlan1mon",
                                               remoto="root@h"), seco=True)
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(), seco=True)

    def test_bssid_canal_y_misma_interfaz(self):
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(inyector="wlan1mon",
                                               bssid="02:11:22"), seco=True)
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(inyector="wlan1mon",
                                               canal=999), seco=True)
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(inyector="wlan0mon"),
                                    seco=True)



class HomeBajoSudo(unittest.TestCase):
    # bajo sudo, Path.home() es /root y las capturas acababan en
    # /root/capturas_wifi, fuera de la vista del usuario que invoca

    def test_con_sudo_usa_el_home_del_invocador(self):
        with mock.patch.object(extras_multi.os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"SUDO_USER": "ignacia"}), \
                mock.patch("pwd.getpwnam",
                           return_value=type("P", (),
                                             {"pw_dir": "/home/ignacia"})()):
            self.assertEqual(str(extras_multi._home_usuario()),
                             "/home/ignacia")

    def test_sin_sudo_es_path_home(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(extras_multi._home_usuario(), Path.home())


class ListasObjetivos(Planes):
    # v1.46.0: --bssid/--canal admiten listas por comas (espacios ignorados)
    def test_lista_comas_espacios_y_pares(self):
        vistos = []

        def fake_uno(sub, seco):
            vistos.append((sub.bssid, sub.canal))
            return 3

        args = self._args(inyector="wlan1mon",
                          bssid="02:11:22:33:44:55, aa:bb:cc:dd:ee:ff",
                          canal=" 6 , 40 ")
        with mock.patch.object(extras_multi, "_multi_uno", fake_uno):
            rc = extras_multi.wifi_multi(args, seco=True)
        self.assertEqual(rc, 3)
        self.assertEqual(vistos, [("02:11:22:33:44:55", 6),
                                  ("AA:BB:CC:DD:EE:FF", 40)])

    def test_un_canal_difundido_y_rc0_si_alguno_triunfa(self):
        vistos = []

        def fake_uno(sub, seco):
            vistos.append(sub.bssid)
            return 0 if len(vistos) == 2 else 3

        args = self._args(inyector="wlan1mon",
                          bssid="02:11:22:33:44:55,AA:BB:CC:DD:EE:FF",
                          canal=6)
        with mock.patch.object(extras_multi, "_multi_uno", fake_uno):
            rc = extras_multi.wifi_multi(args, seco=True)
        self.assertEqual(rc, 0)
        self.assertEqual(len(vistos), 2)

    def test_listas_de_longitud_distinta_se_rechazan(self):
        with self.assertRaises(ValueError):
            extras_multi.wifi_multi(self._args(
                inyector="wlan1mon",
                bssid="02:11:22:33:44:55,AA:BB:CC:DD:EE:FF",
                canal="6,40,100"), seco=True)

    def test_orden_remoto_sshpass_sin_clave(self):
        args = self._args(remoto="root@10.0.0.9")
        with mock.patch.dict(os.environ, {}, clear=True):
            orden, _, _ = extras_multi._orden_inyector(
                args, RAIZ)
        self.assertEqual(orden[0], "ssh")
        self.assertIn("--tipo wifi-deauth", orden[-1])
        with mock.patch.dict(os.environ, {"SSHPASS": "secreta"},
                             clear=True), \
                mock.patch("shutil.which",
                           lambda n, **k: "/usr/bin/sshpass"
                           if n == "sshpass" else None):
            orden, _, _ = extras_multi._orden_inyector(args, RAIZ)
        self.assertTrue(orden[0].endswith("sshpass"))
        self.assertEqual(orden[1], "-e")
        self.assertNotIn("secreta", json.dumps(orden))


class Ejecucion(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        _bin(self.bin, "airodump-ng", STUB_AIRODUMP % (B, B))
        _bin(self.bin, "iw", STUB_IW)

    def _entorno(self):
        return dict(HOME=str(self.home), PATH=f"{self.bin}:"
                    + os.environ.get("PATH", ""))

    def _correr_parcheado(self, hcx):
        _bin(self.bin, "hcxpcapngtool", hcx)
        argv = ["wifi-multi", "--interfaz", "wlan0mon", "--bssid", B,
                "--canal", "6", "--inyector", "wlan1mon", "--golpes", "1",
                "--rafaga", "1", "--intervalo", "1", "--segundos", "10"]
        with mock.patch.dict(os.environ, dict(AUDITOR_IDIOMA="es",
                                              **self._entorno())), \
                mock.patch.object(extras_multi, "_modo_monitor",
                                  lambda i: "monitor"), \
                mock.patch.object(extras_multi, "_orden_inyector",
                                  return_value=(["/bin/true"], None,
                                                "stub")):
            return extras_multi.main(argv)

    def test_handshake_detectado_rc0(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self._correr_parcheado(STUB_HCX_OK)
        salida = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("ARTEFACTO=", salida)
        self.assertIn("handshake capturado", salida)

    def test_sin_handshake_rc3(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self._correr_parcheado(STUB_HCX_VACIO)
        self.assertEqual(rc, 3)
        self.assertIn("inconcluyente", buf.getvalue())

    def test_golpes_cero_repite_hasta_el_final(self):
        # --golpes 0: las tandas se repiten cada intervalo hasta que la
        # captura llega a su tope (--segundos manda)
        _bin(self.bin, "hcxpcapngtool", STUB_HCX_VACIO)
        contador = Path(self.tmp.name) / "golpes.txt"
        _bin(self.bin, "cuenta",
             "#!/usr/bin/env bash\necho x >> '%s'\n" % contador)
        argv = ["wifi-multi", "--interfaz", "wlan0mon", "--bssid", B,
                "--canal", "6", "--inyector", "wlan1mon", "--golpes", "0",
                "--rafaga", "1", "--intervalo", "2", "--segundos", "10"]
        with mock.patch.dict(os.environ, dict(AUDITOR_IDIOMA="es",
                                              **self._entorno())), \
                mock.patch.object(extras_multi, "_modo_monitor",
                                  lambda i: "monitor"), \
                mock.patch.object(extras_multi, "_orden_inyector",
                                  return_value=([str(self.bin / "cuenta")],
                                                None, "stub")):
            rc = extras_multi.main(argv)
        self.assertEqual(rc, 3)
        n = len(contador.read_text().splitlines()) if contador.exists() else 0
        self.assertGreaterEqual(n, 3)

    def test_pmkid_solo_no_es_handshake(self):
        stub = self.bin / "hcx_pmkid"
        stub.write_text("#!/bin/sh\n"
                        "out=\"$2\"\n"
                        "[[ -n \"$out\" ]] && "
                        "echo 'WPA*01*abc*001122334455*66778899aabb*4d69*0' "
                        "> \"$out\"\n",
                        encoding="utf-8")
        stub.chmod(0o755)
        base = self.base / "wifi-multi_x"
        (base.parent / (base.name + "-02.cap")).write_bytes(b"x" * 200)
        self.assertFalse(extras_multi._handshake(
            base, str(stub), base.parent / (base.name + ".22000")))

    def test_inyector_fallonoes_corta_sondeo(self):
        import io
        from contextlib import redirect_stdout
        _bin(self.bin, "hcxpcapngtool", STUB_HCX_VACIO)
        argv = ["wifi-multi", "--interfaz", "wlan0mon", "--bssid", B,
                "--canal", "6", "--inyector", "wlan1mon", "--golpes", "2",
                "--rafaga", "1", "--intervalo", "1", "--segundos", "10"]
        buf = io.StringIO()
        with mock.patch.dict(os.environ, dict(AUDITOR_IDIOMA="es",
                                              **self._entorno())), \
                mock.patch.object(extras_multi, "_modo_monitor",
                                  lambda i: "monitor"), \
                mock.patch.object(extras_multi, "_orden_inyector",
                                  return_value=(["/usr/bin/false"], None,
                                                "stub")):
            with redirect_stdout(buf):
                rc = extras_multi.main(argv)
        salida = buf.getvalue()
        self.assertEqual(rc, 3)
        self.assertIn("rc=1", salida)
        self.assertIn("inconcluyente", salida)

    def test_sin_herramientas_rc2(self):
        vacio = self.base / "vacio"
        vacio.mkdir()
        proc = _correr(["wifi-multi", "--interfaz", "wlan0mon",
                        "--bssid", B, "--canal", "6", "--inyector",
                        "wlan1mon"],
                       dict(HOME=str(self.home), PATH=str(vacio)))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("airodump-ng", proc.stderr)


class Menu(unittest.TestCase):
    def test_ayuda_menciona_wifi_multi(self):
        proc = subprocess.run(["bash", str(RAIZ / "auditor_generico.sh"),
                               "--help"], capture_output=True, text=True,
                              timeout=30,
                              env=dict(os.environ, AUDITOR_IDIOMA="es"))
        self.assertIn("wifi-multi", proc.stdout)


if __name__ == "__main__":
    unittest.main()
