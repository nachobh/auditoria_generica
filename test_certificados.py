"""Tests del submenú «Certificados y claves cifradas» (v1.14.0).

Genera fixtures reales con OpenSSL/ssh-keygen/keytool y navega el menú
guiado real (grupo 1 → opción 8) con stdin pipeado. La contraseña manual
requiere tty y queda fuera; diccionario y fuerza bruta se prueban enteros.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

AUDITOR = Path(__file__).with_name("auditor_generico.sh")
PASS = "secreta123"


def sh(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120)


def menu(entradas, env=None, timeout=60):
    entorno = dict(os.environ, **(env or {}))
    # Estos casos verifican la contraseña hallada con consentimiento explícito.
    return subprocess.run(["bash", str(AUDITOR), "--mostrar-secretos"], input=entradas,
                          capture_output=True, text=True, timeout=timeout,
                          env=entorno)


_GPU_ESTADO = {"bin": None, "intentado": False}


def gpu_binario():
    """Ruta del motor GPU HIP compilado, o None si no hay ROCm o la GPU está
    ocupada. Compila gpu/pkcs12_bf.hip una sola vez por ejecución de tests;
    con AUDITOR_GPU_CRACK definido se usa ese binario directamente.

    Si la GPU está por encima del 50 % de uso (inferencia u otra tarea) se
    salta el test: no queremos pelearnos con el trabajo en curso.
    """
    if _GPU_ESTADO["intentado"]:
        return _GPU_ESTADO["bin"]
    _GPU_ESTADO["intentado"] = True
    if os.environ.get("AUDITOR_GPU_CRACK"):
        _GPU_ESTADO["bin"] = os.environ["AUDITOR_GPU_CRACK"]
        return _GPU_ESTADO["bin"]
    hip = Path(__file__).with_name("gpu") / "pkcs12_bf.hip"
    if not hip.exists() or shutil.which("hipcc") is None:
        return None
    try:
        import re
        uso = subprocess.run(["rocm-smi", "--showuse"], capture_output=True,
                             text=True, timeout=15).stdout
        m = re.search(r"^\s*0\s+(\d+)", uso, re.M)
        if m and int(m.group(1)) > 50:
            return None
    except Exception:
        pass
    destino = Path(tempfile.gettempdir()) / "pkcs12_bf_test"
    if not (destino.exists()
            and destino.stat().st_mtime >= hip.stat().st_mtime):
        import re
        gfx = None
        try:
            ri = subprocess.run(["rocminfo"], capture_output=True,
                                text=True, timeout=30)
            m = re.search(r"gfx[0-9a-z]+", ri.stdout)
            if m:
                gfx = m.group(0)
        except Exception:
            pass
        cmd = ["hipcc", "-O2"]
        if gfx:
            cmd.append("--offload-arch=" + gfx)
        cmd += ["-Wl,-rpath,/opt/rocm/lib", "-o", str(destino), str(hip)]
        if subprocess.run(cmd, capture_output=True, text=True).returncode != 0:
            return None
    _GPU_ESTADO["bin"] = str(destino)
    return _GPU_ESTADO["bin"]


class CertificadosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        d = Path(cls.td.name)
        assert sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                   str(d / "k.pem"), "-out", str(d / "c.pem"), "-days", "1",
                   "-nodes", "-subj", "/CN=test"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t.p12"),
                   "-passout", f"pass:{PASS}"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t42.p12"),
                   "-passout", "pass:42"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "tB.p12"),
                   "-passout", "pass:B"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t_nomac.p12"),
                   "-passout", f"pass:{PASS}", "-nomac"]).returncode == 0
        cls.con_legacy = sh(["openssl", "pkcs12", "-export", "-legacy",
                             "-inkey", str(d / "k.pem"), "-in",
                             str(d / "c.pem"), "-out", str(d / "t_legacy.p12"),
                             "-passout", f"pass:{PASS}"]).returncode == 0
        cls.con_pbmac1 = sh(["openssl", "pkcs12", "-export", "-pbmac1_pbkdf2",
                             "-inkey", str(d / "k.pem"), "-in",
                             str(d / "c.pem"), "-out", str(d / "t_pbmac.p12"),
                             "-passout", f"pass:{PASS}"]).returncode == 0
        cls.con_legacy_dig42 = sh(["openssl", "pkcs12", "-export", "-legacy",
                                   "-inkey", str(d / "k.pem"), "-in",
                                   str(d / "c.pem"), "-out",
                                   str(d / "t42_legacy.p12"),
                                   "-passout", "pass:42"]).returncode == 0
        assert sh(["openssl", "pkcs8", "-topk8", "-in", str(d / "k.pem"),
                   "-out", str(d / "k8enc.pem"),
                   "-passout", f"pass:{PASS}"]).returncode == 0
        assert sh(["openssl", "x509", "-in", str(d / "c.pem"), "-outform",
                   "DER", "-out", str(d / "t.cer")]).returncode == 0
        assert sh(["openssl", "crl2pkcs7", "-nocrl", "-certfile", str(d / "c.pem"),
                   "-out", str(d / "t.p7b")]).returncode == 0
        (d / "wl.txt").write_text(f"mala\notra\n{PASS}\n")
        (d / "wl_mala.txt").write_text("falsa1\nfalsa2\n")
        if shutil.which("ssh-keygen"):
            assert sh(["ssh-keygen", "-t", "ed25519", "-N", PASS, "-f",
                       str(d / "k_openssh"), "-q"]).returncode == 0
        if shutil.which("keytool"):
            assert sh(["keytool", "-genkeypair", "-alias", "t", "-keyalg", "RSA",
                       "-keystore", str(d / "t.jks"), "-storepass", PASS,
                       "-keypass", PASS, "-dname", "CN=t", "-validity",
                       "1"]).returncode == 0
        cls.d = d

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def setUp(self):
        self.proceso = None

    def tearDown(self):
        if self.proceso is not None:
            self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)

    def navega(self, teclas, env=None):
        with tempfile.TemporaryDirectory() as estado:
            base = dict(XDG_STATE_HOME=estado)
            self.proceso = menu(f"1\n8\n{teclas}", env={**base, **(env or {})})

    def test_menu_ficheros_ofrece_apartado_8(self):
        self.navega("0\n")
        self.assertIn("Certificados y claves cifradas", self.proceso.stdout)

    def test_cli_cpu_respeta_consentimiento_secretos(self):
        for mostrar in (False, True):
            with tempfile.TemporaryDirectory() as estado:
                env = dict(os.environ, XDG_STATE_HOME=estado,
                           XDG_CONFIG_HOME=estado, AUDITOR_IDIOMA="en",
                           AUDITOR_MOSTRAR_SECRETOS="0")
                args = ["bash", str(AUDITOR), "--tipo", "cert-crack", "--modo",
                        "dictionary", "--ruta", str(self.d / "t.p12"),
                        "--wl", str(self.d / "wl.txt")]
                if mostrar:
                    args.append("--mostrar-secretos")
                r = subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("Password found at candidate 3", r.stderr)
                self.assertEqual(PASS in r.stdout + r.stderr, mostrar)

    def test_diccionario_pkcs12_hallada(self):
        self.navega(f"1\n{self.d / 't.p12'}\n2\n{self.d / 'wl.txt'}\n")
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}",
                      self.proceso.stdout + self.proceso.stderr)

    def test_diccionario_pkcs12_no_hallada(self):
        self.navega(f"1\n{self.d / 't.p12'}\n2\n{self.d / 'wl_mala.txt'}\n")
        self.assertIn("Ninguna de las 2 contraseñas probadas coincide",
                      self.proceso.stdout + self.proceso.stderr)

    def test_tope_de_intentos_acotado(self):
        self.navega(f"1\n{self.d / 't.p12'}\n2\n{self.d / 'wl.txt'}\n",
                    env={"AUDITOR_CERT_MAX": "2"})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertIn("Límite de 2 intentos alcanzado", salida)
        self.assertNotIn("hallada", salida)

    def test_diccionario_clave_pem_cifrada(self):
        self.navega(f"5\n{self.d / 'k8enc.pem'}\n2\n{self.d / 'wl.txt'}\n")
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}",
                      self.proceso.stdout + self.proceso.stderr)

    def test_fuerza_bruta_hallada(self):
        self.navega(f"1\n{self.d / 't42.p12'}\n3\n1\n3\n")
        self.assertIn("Contraseña hallada al candidato 53: 42",
                      self.proceso.stdout + self.proceso.stderr)

    def test_fuerza_bruta_juego_mayusculas(self):
        self.navega(f"1\n{self.d / 'tB.p12'}\n3\n4\n1\n")
        self.assertIn("Contraseña hallada al candidato 2: B",
                      self.proceso.stdout + self.proceso.stderr)

    def test_fuerza_bruta_longitud_24_se_muestra_y_se_acota(self):
        # «42» nunca sale con el juego de mayúsculas: se agota el tope de 3
        self.navega(f"1\n{self.d / 't42.p12'}\n3\n4\n24\n",
                    env={"AUDITOR_CERT_MAX": "3"})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertIn("Espacio de búsqueda: 9.47e+33 candidatos (longitudes 1-24)",
                      salida)
        self.assertIn("Se cortará en 3 intentos", salida)
        self.assertIn("Ninguna de las 3 contraseñas probadas coincide", salida)

    def test_cer_der_veredicto_honesto_sin_contraseña(self):
        self.navega(f"3\n{self.d / 't.cer'}\n")
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertIn("Un certificado X.509 es dato público: no lleva contraseña",
                      salida)
        self.assertNotIn("Método ·", self.proceso.stdout)

    def test_p7b_veredicto_honesto_sin_contraseña(self):
        self.navega(f"4\n{self.d / 't.p7b'}\n")
        self.assertIn("sólo contiene certificados",
                      self.proceso.stdout + self.proceso.stderr)

    def test_redeteccion_p12_etiquetado_como_cer(self):
        self.navega(f"3\n{self.d / 't.p12'}\n2\n{self.d / 'wl.txt'}\n")
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertIn("se verificará como tal", salida)
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}", salida)

    def test_driver_paralelo_halla_y_reporta_indice(self):
        driver = Path(__file__).with_name("cert_bucle.py")
        wl = "".join(f"falsa{i}\n" for i in range(500)) + f"{PASS}\n"
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t.p12"), "--par", "16"],
                           input=wl, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), PASS)  # sólo la contraseña por stdout
        self.assertIn("hallada al candidato 501", p.stderr)

    def test_driver_desde_reporta_indice_global(self):
        # modo híbrido: el rango CPU desplaza el índice con --desde
        driver = Path(__file__).with_name("cert_bucle.py")
        wl = "".join(f"falsa{i}\n" for i in range(500)) + f"{PASS}\n"
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t.p12"), "--par", "16",
                            "--desde", "1000"],
                           input=wl, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("hallada al candidato 1501", p.stderr)

    def test_driver_bytes_no_utf8_de_la_wordlist(self):
        # wordlist con «ñ» en Latin-1 (0xf1, no es UTF-8 válido): el
        # candidato debe verificarse con los bytes originales
        # (surrogateescape) y no reventar la charca de procesos
        driver = Path(__file__).with_name("cert_bucle.py")
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(self.d / "k.pem"),
                   "-in", str(self.d / "c.pem"), "-out", str(self.d / "t_n.p12"),
                   "-passout", b"pass:se\xf1or"]).returncode == 0
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t_n.p12"), "--par", "4"],
                           input=b"falsa\nse\xf1or\n", capture_output=True,
                           timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertEqual(p.stdout, b"se\xf1or\n")  # los bytes originales
        self.assertIn(b"hallada al candidato 2", p.stderr)

    def test_driver_fichero_sin_mac_no_verificable(self):
        driver = Path(__file__).with_name("cert_bucle.py")
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t_nomac.p12")],
                           input="x\ny\n", capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("código de integridad (MAC)", p.stderr)

    def test_nativa_pkcs12_se_activa_con_aes(self):
        import cert_bucle
        cert_bucle._P12_NATIVA = None
        cert_bucle._CT_P12 = None
        self.assertEqual(cert_bucle._p12_sonda(str(self.d / "t.p12")), 0)
        self.assertTrue(cert_bucle._CT_P12 is not None
                        or cert_bucle._P12_NATIVA is not None)
        self.assertEqual(cert_bucle.verificar("pkcs12", str(self.d / "t.p12"),
                                              PASS), 0)
        self.assertEqual(cert_bucle.verificar("pkcs12", str(self.d / "t.p12"),
                                              "nope"), 1)
        cert_bucle._CT_P12 = None
        cert_bucle._P12_NATIVA = None

    def test_pbmac1_hallada_por_ruta_nativa(self):
        if not getattr(self, "con_pbmac1", False):
            self.skipTest("openssl sin -pbmac1_pbkdf2")
        import cert_bucle
        cert_bucle._CT_P12 = None
        cert_bucle._P12_NATIVA = None
        self.assertEqual(cert_bucle._p12_sonda(str(self.d / "t_pbmac.p12")), 0)
        self.assertIsNone(cert_bucle._CT_P12)  # PBMAC1 excluye el atajo ctypes
        self.assertIsNotNone(cert_bucle._P12_NATIVA)
        self.assertEqual(cert_bucle.verificar("pkcs12",
                                              str(self.d / "t_pbmac.p12"),
                                              PASS), 0)
        cert_bucle._P12_NATIVA = None

    def test_legacy_rc2_hallada_por_mac_only(self):
        if not self.con_legacy:
            self.skipTest("openssl sin provider legacy")
        driver = Path(__file__).with_name("cert_bucle.py")
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t_legacy.p12")],
                           input=f"mala\n{PASS}\n", capture_output=True,
                           text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("hallada al candidato 2", p.stderr)
        self.assertNotIn(PASS, p.stderr)

    def test_sin_limite_max_cero_mas_alla_del_tope_por_defecto(self):
        driver = Path(__file__).with_name("cert_bucle.py")
        wl = "".join(f"falsa{i}\n" for i in range(150000)) + f"{PASS}\n"
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t.p12"), "--max", "0"],
                           input=wl, capture_output=True, text=True,
                           timeout=300)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("hallada al candidato 150001", p.stderr)

    def test_fuerza_bruta_sin_limite_cero(self):
        # AUDITOR_CERT_MAX=0: el generador no debe cortarse en el primer
        # candidato (regresión del `total >= maxn` con maxn=0)
        self.navega(f"1\n{self.d / 't42.p12'}\n3\n1\n3\n",
                    env={"AUDITOR_CERT_MAX": "0"})
        self.assertIn("Contraseña hallada al candidato 53: 42",
                      self.proceso.stdout + self.proceso.stderr)

    def test_cert_max_no_numerico_cae_a_defecto_sin_romperse(self):
        self.navega(f"1\n{self.d / 't.p12'}\n2\n{self.d / 'wl.txt'}\n",
                    env={"AUDITOR_CERT_MAX": "infinito"})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertIn("no es un entero", salida)
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}", salida)

    def test_wordlist_listar_usa_directorio_del_kit(self):
        with tempfile.TemporaryDirectory() as wls:
            (Path(wls) / "pequena.txt").write_text("falsa\n")
            self.navega(f"1\n{self.d / 't.p12'}\n2\nlistar\n1\n",
                        env={"AUDITOR_WORDLISTS": wls})
            salida = self.proceso.stdout + self.proceso.stderr
            self.assertIn("pequena.txt (1 líneas)", salida)
            self.assertIn("Ninguna de las 1 contraseñas probadas coincide", salida)

    def test_wordlist_listar_ofrece_todos_y_concatena(self):
        # la última opción del listado = «Usar todos los diccionarios»:
        # PASS está en la 2ª lista → candidato 2+2 = 4 del stream concatenado
        with tempfile.TemporaryDirectory() as wls:
            (Path(wls) / "a_primera.txt").write_text("falsa1\nfalsa2\n")
            (Path(wls) / "b_segunda.txt").write_text(f"falsa3\n{PASS}\n")
            self.navega(f"1\n{self.d / 't.p12'}\n2\nlistar\n3\n",
                        env={"AUDITOR_WORDLISTS": wls})
            salida = self.proceso.stdout + self.proceso.stderr
            self.assertIn("3) Usar todos los diccionarios", salida)
            self.assertIn("2 listas concatenadas", salida)
            self.assertIn(f"Contraseña hallada al candidato 4: {PASS}", salida)

    def test_wordlist_todos_sin_pasar_por_listar(self):
        with tempfile.TemporaryDirectory() as wls:
            (Path(wls) / "a_primera.txt").write_text("falsa1\nfalsa2\n")
            (Path(wls) / "b_segunda.txt").write_text(f"falsa3\n{PASS}\n")
            self.navega(f"1\n{self.d / 't.p12'}\n2\ntodos\n",
                        env={"AUDITOR_WORDLISTS": wls})
            salida = self.proceso.stdout + self.proceso.stderr
            self.assertIn(f"Contraseña hallada al candidato 4: {PASS}", salida)

    def test_fichero_inexistente_no_rompe_el_menu(self):
        self.navega("1\n/no/existe.p12\n0\n")
        self.assertIn("no existe o no se puede leer",
                      self.proceso.stdout + self.proceso.stderr)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen no instalado")
    def test_diccionario_clave_openssh(self):
        self.navega(f"6\n{self.d / 'k_openssh'}\n2\n{self.d / 'wl.txt'}\n")
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}",
                      self.proceso.stdout + self.proceso.stderr)

    @unittest.skipUnless(shutil.which("keytool"), "keytool no instalado")
    def test_diccionario_jks(self):
        self.navega(f"7\n{self.d / 't.jks'}\n2\n{self.d / 'wl.txt'}\n")
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}",
                      self.proceso.stdout + self.proceso.stderr)


class GpuTests(unittest.TestCase):
    """Fuerza bruta GPU (kernel HIP) sobre PKCS#12. Se salta sin ROCm, sin
    hipcc o con la GPU ocupada (>50 %). Mismo orden de candidatos que CPU:
    «42» es el candidato 53 con dígitos/longitud 3."""

    @classmethod
    def setUpClass(cls):
        cls.bin = gpu_binario()
        if not cls.bin:
            raise unittest.SkipTest("motor GPU no disponible (ROCm/hipcc o GPU ocupada)")
        cls.td = tempfile.TemporaryDirectory()
        d = Path(cls.td.name)
        assert sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                   str(d / "k.pem"), "-out", str(d / "c.pem"), "-days", "1",
                   "-nodes", "-subj", "/CN=test"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t42.p12"),
                   "-passout", "pass:42"]).returncode == 0
        cls.legacy = sh(["openssl", "pkcs12", "-export", "-legacy", "-inkey",
                         str(d / "k.pem"), "-in", str(d / "c.pem"), "-out",
                         str(d / "t42_legacy.p12"),
                         "-passout", "pass:42"]).returncode == 0
        cls.pbmac1 = sh(["openssl", "pkcs12", "-export", "-pbmac1_pbkdf2",
                         "-inkey", str(d / "k.pem"), "-in", str(d / "c.pem"),
                         "-out", str(d / "t_pbmac.p12"),
                         "-passout", "pass:42"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t999.p12"),
                   "-passout", "pass:999"]).returncode == 0
        # contenedor BER de longitud indefinida (exportadores por streaming
        # tipo NSS): reempaqueta t42.p12 con SEQUENCE/[0]/OCTET STRING
        # construidos e indefinidos; el MAC no cambia (mismos octetos de
        # contenido) y sigue siendo la contraseña «42» (candidato 53)
        raw = (d / "t42.p12").read_bytes()

        def _tlv(b, i):
            t = b[i]
            l = b[i + 1]
            o = i + 2
            if l & 0x80:
                nb = l & 0x7f
                l = int.from_bytes(b[o:o + nb], "big")
                o += nb
            return t, o, l

        _, p, L = _tlv(raw, 0)
        ver = raw[p:p + 3]
        _, ci, lci = _tlv(raw, p + 3)
        _, oidp, lo = _tlv(raw, ci)
        oid = raw[ci:oidp + lo]
        _, a0p, _ = _tlv(raw, oidp + lo)
        _, octp, loct = _tlv(raw, a0p)
        content = raw[octp:octp + loct]
        macdata = raw[ci + lci:p + L]
        half = len(content) // 2
        trozos = b""
        for part in (content[:half], content[half:]):
            lb = len(part).to_bytes(max(1, (len(part).bit_length() + 7) // 8), "big")
            trozos += b"\x04" + bytes([0x80 | len(lb)]) + lb + part
        ber = (b"\x30\x80" + ver + b"\x30\x80" + oid + b"\xa0\x80" + b"\x24\x80"
               + trozos + b"\x00\x00" + b"\x00\x00" + b"\x00\x00" + macdata + b"\x00\x00")
        (d / "t42_ber.p12").write_bytes(ber)
        assert sh(["openssl", "pkcs12", "-in", str(d / "t42_ber.p12"), "-nokeys",
                   "-nocerts", "-passin", "pass:42"]).returncode == 0, "BER inválido"
        cls.d = d

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def _lanza(self, ruta, cs, longitud, maxn=None, desde=None):
        cmd = [self.bin, "--ruta", str(ruta), "--cs", cs, "--longitud", str(longitud)]
        if maxn is not None:
            cmd += ["--max", str(maxn)]
        if desde is not None:
            cmd += ["--desde", str(desde)]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=300)

    def test_gpu_halla_sha256(self):
        r = self._lanza(self.d / "t42.p12", "0123456789", 3)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "42")

    def test_gpu_halla_ber_longitud_indefinida(self):
        # BER construido (tag 0x24, longitudes 0x80, trozos con EOC): el MAC
        # se calcula sobre los octetos de contenido reconstruidos
        r = self._lanza(self.d / "t42_ber.p12", "0123456789", 3)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "42")
        self.assertIn("candidato 53", r.stderr)

    CS94 = ('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
            '0123456789 !"#$%&()*+,-./:;<=>?@[]^_{}~')

    def test_gpu_espacio_sobre_64_bits(self):
        # 94 simbolos / longitud 24 (~1.7e47): antes reventaba con
        # «desborda 64 bits»; el indice global es u192 desde v1.24
        r = self._lanza(self.d / "t42.p12", self.CS94, 24, maxn=50)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("Ninguna de las 50", r.stderr)
        # y los decimales gigantes de --desde se parsean e imprimen crudos
        r = self._lanza(self.d / "t42.p12", self.CS94, 24, desde=2 ** 192 - 1)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("Rango vacio", r.stderr)
        self.assertIn(str(2 ** 192 - 1), r.stderr)

    def test_gpu_halla_indice_sobre_64_bits(self):
        # candidato en el indice ~(csN-1)*csN^23, muy mas alla de 2^64
        csN = len(self.CS94)
        pw = self.CS94[-1] + "A" * 22 + "B"
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(self.d / "k.pem"),
                   "-in", str(self.d / "c.pem"), "-out", str(self.d / "t_big.p12"),
                   "-passout", ("pass:" + pw).encode()]).returncode == 0
        rank = (csN - 1) * csN ** 23 + 1
        idx = sum(csN ** l for l in range(1, 24)) + rank  # indice 0-based
        r = self._lanza(self.d / "t_big.p12", self.CS94, 24,
                        maxn=idx + 1, desde=idx)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), pw)
        self.assertIn(f"candidato {idx + 1}", r.stderr)

    def test_driver_cpu_desde_gigante(self):
        # el driver CPU debe reportar el MISMO indice gigante que la GPU
        csN = len(self.CS94)
        pw = self.CS94[-1] + "A" * 22 + "B"
        if not (self.d / "t_big.p12").exists():
            assert sh(["openssl", "pkcs12", "-export", "-inkey", str(self.d / "k.pem"),
                       "-in", str(self.d / "c.pem"), "-out", str(self.d / "t_big.p12"),
                       "-passout", ("pass:" + pw).encode()]).returncode == 0
        rank = (csN - 1) * csN ** 23 + 1
        idx = sum(csN ** l for l in range(1, 24)) + rank
        driver = Path(__file__).with_name("cert_bucle.py")
        p = subprocess.run(["python3", str(driver), "--tipo", "pkcs12",
                            "--ruta", str(self.d / "t_big.p12"), "--par", "4",
                            "--desde", str(idx)],
                           input=pw + "\n", capture_output=True, text=True,
                           timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"hallada al candidato {idx + 1}", p.stderr)

    def test_menu_hibrido_total_sobre_64_bits(self):
        # digitos/21: total 1.1e20 > 2^64; «42» (candidato 53) cae en el
        # rango GPU y la CPU arranca en un indice de 20 digitos
        with tempfile.TemporaryDirectory() as estado:
            self.proceso = menu(
                f"1\n8\n1\n{self.d / 't42.p12'}\n5\n1\n21\n",
                env={"XDG_STATE_HOME": estado, "AUDITOR_GPU_CRACK": self.bin,
                     "AUDITOR_CERT_MAX": "0"})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)
        total = sum(10 ** l for l in range(1, 22))
        x = total * 84 // 100
        self.assertIn(f"partición: GPU candidatos 1..{x}", salida)
        self.assertIn("Contraseña hallada al candidato 53: 42", salida)

    def test_gpu_halla_sha1_legacy(self):
        if not self.legacy:
            self.skipTest("openssl sin provider legacy")
        r = self._lanza(self.d / "t42_legacy.p12", "0123456789", 3)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "42")

    def test_gpu_pbmac1_inconcluyente(self):
        if not self.pbmac1:
            self.skipTest("openssl sin -pbmac1_pbkdf2")
        r = self._lanza(self.d / "t_pbmac.p12", "0123456789", 2)
        self.assertEqual(r.returncode, 2)
        self.assertIn("PBMAC1", r.stderr)

    def test_gpu_no_hallada_devuelve_1(self):
        r = self._lanza(self.d / "t42.p12", "0123456789", 1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("probadas", r.stderr)

    def test_menu_gpu_halla(self):
        with tempfile.TemporaryDirectory() as estado:
            self.proceso = menu(
                f"1\n8\n1\n{self.d / 't42.p12'}\n4\n1\n3\n",
                env={"XDG_STATE_HOME": estado, "AUDITOR_GPU_CRACK": self.bin})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)
        self.assertIn("Contraseña hallada al candidato 53: 42", salida)

    def test_gpu_desde_parte_del_indice(self):
        # «42» es el candidato 53: desde 52 la halla, desde 53 no
        r = self._lanza(self.d / "t42.p12", "0123456789", 3, desde=52)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "42")
        self.assertIn("candidato 53", r.stderr)
        r = self._lanza(self.d / "t42.p12", "0123456789", 3, desde=53)
        self.assertEqual(r.returncode, 1, r.stderr)

    def test_menu_hibrido_halla_en_rango_gpu(self):
        # dígitos/3: total 1110, GPU [1..932] — «42» (53) cae en el rango GPU
        with tempfile.TemporaryDirectory() as estado:
            self.proceso = menu(
                f"1\n8\n1\n{self.d / 't42.p12'}\n5\n1\n3\n",
                env={"XDG_STATE_HOME": estado, "AUDITOR_GPU_CRACK": self.bin})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)
        self.assertIn("partición: GPU candidatos 1..932", salida)
        self.assertIn("Contraseña hallada al candidato 53: 42", salida)

    def test_menu_hibrido_halla_en_rango_cpu(self):
        # «999» es el candidato 1110: cae en el rango CPU [933..1110]
        with tempfile.TemporaryDirectory() as estado:
            self.proceso = menu(
                f"1\n8\n1\n{self.d / 't999.p12'}\n5\n1\n3\n",
                env={"XDG_STATE_HOME": estado, "AUDITOR_GPU_CRACK": self.bin})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)
        self.assertIn("Contraseña hallada al candidato 1110: 999", salida)

    def test_gpu_diccionario_halla_y_reanuda(self):
        # --wl: el kernel lee el diccionario (línea = índice global,
        # comparable con CPU); «42» está en la línea 3 de la wordlist
        (self.d / "wl42.txt").write_text("mala1\nmala2\n42\nmala3\n")
        r = subprocess.run(
            [self.bin, "--ruta", str(self.d / "t42.p12"), "--wl",
             str(self.d / "wl42.txt")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("hallada al candidato 3", r.stderr)
        self.assertNotIn(": 42", r.stderr)
        self.assertEqual(r.stdout.strip(), "42")
        # --desde 3: la respuesta queda atrás → agotada sin falso hallazgo
        r = subprocess.run(
            [self.bin, "--ruta", str(self.d / "t42.p12"), "--wl",
             str(self.d / "wl42.txt"), "--desde", "3"],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 1, r.stderr)

    def test_cli_dictionary_motor_gpu(self):
        # la CLI pasa --motor gpu al binario y el hint conserva el motor
        (self.d / "wl42.txt").write_text("mala1\nmala2\n42\n")
        with tempfile.TemporaryDirectory() as estado:
            r = subprocess.run(
                ["bash", str(AUDITOR), "--mostrar-secretos", "--tipo", "cert-crack", "--modo",
                 "dictionary", "--ruta", str(self.d / "t42.p12"), "--wl",
                 str(self.d / "wl42.txt"), "--motor", "gpu"],
                capture_output=True, text=True, timeout=120,
                env=dict(os.environ, XDG_STATE_HOME=estado,
                         AUDITOR_GPU_CRACK=self.bin))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Contraseña hallada al candidato 3: 42",
                      r.stdout + r.stderr)
        with tempfile.TemporaryDirectory() as estado:
            r = subprocess.run(
                ["bash", str(AUDITOR), "--mostrar-secretos", "--tipo", "cert-crack", "--modo",
                 "dictionary", "--ruta", str(self.d / "t42.p12"), "--wl",
                 str(self.d / "wl42.txt"), "--motor", "gpu"],
                capture_output=True, text=True, timeout=120,
                env=dict(os.environ, XDG_STATE_HOME=estado,
                         AUDITOR_GPU_CRACK=self.bin,
                         AUDITOR_CERT_MAX="2"))
        salida = r.stdout + r.stderr
        self.assertIn("--motor gpu --ultima-palabra 'mala2'", salida)

    def test_cli_brute_gpu_juego8_no_cae_a_menu(self):
        # regresión v1.27.1: «%&» del juego 8 truncaba _juego_a_cs (printf sin
        # «%s» → «falta --juego») y la CLI no pasaba cs/longitud a la GPU
        # (caía al menú interactivo). Con tope 5 el hint debe decir
        # AUDITOR_CERT_MAX=0 (la cota GPU es de índice: repetirla sería no-op).
        with tempfile.TemporaryDirectory() as estado:
            r = subprocess.run(
                ["bash", str(AUDITOR), "--mostrar-secretos", "--tipo", "cert-crack", "--modo",
                 "brute-gpu", "--ruta", str(self.d / "t42.p12"), "--juego",
                 "8", "--longitud", "1"],
                capture_output=True, text=True, timeout=120,
                env=dict(os.environ, XDG_STATE_HOME=estado,
                         AUDITOR_GPU_CRACK=self.bin, AUDITOR_CERT_MAX="5"))
        salida = r.stdout + r.stderr
        self.assertNotIn("falta --juego", salida)
        self.assertNotIn("símbolos", salida)  # no cayó al menú de juegos
        self.assertIn("AUDITOR_CERT_MAX=0", salida)
        self.assertIn("--juego 8 --longitud 1", salida)

    def test_menu_hibrido_gpu_incompatible_cubre_cpu_completo(self):
        # PBMAC1: la GPU no puede; la criba previa debe dar el espacio
        # COMPLETO a la CPU (no solo el 16 %) y hallar «42» (candidato 53)
        if not self.pbmac1:
            self.skipTest("openssl sin -pbmac1_pbkdf2")
        with tempfile.TemporaryDirectory() as estado:
            self.proceso = menu(
                f"1\n8\n1\n{self.d / 't_pbmac.p12'}\n5\n1\n2\n",
                env={"XDG_STATE_HOME": estado, "AUDITOR_GPU_CRACK": self.bin})
        salida = self.proceso.stdout + self.proceso.stderr
        self.assertEqual(self.proceso.returncode, 0, self.proceso.stderr)
        self.assertIn("la CPU recorrerá el espacio completo", salida)
        self.assertIn("CPU recorre el espacio completo 1..110", salida)
        self.assertIn("Contraseña hallada al candidato 53: 42", salida)


class CliCertCrackTests(unittest.TestCase):
    """CLI --tipo cert-crack (v1.25.0): dictionary/brute-cpu/brute-gpu,
    reanudación con --ultima-palabra y espacio DNI. CPU-only salvo el test
    GPU (se salta sin ROCm)."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        d = Path(cls.td.name)
        assert sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                   str(d / "k.pem"), "-out", str(d / "c.pem"), "-days", "1",
                   "-nodes", "-subj", "/CN=test"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t.p12"),
                   "-passout", f"pass:{PASS}"]).returncode == 0
        # 123 % 23 = 8 → letra oficial «P»: DNI 00000123P (índice 123)
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t_dni.p12"),
                   "-passout", "pass:00000123P"]).returncode == 0
        assert sh(["openssl", "pkcs12", "-export", "-inkey", str(d / "k.pem"),
                   "-in", str(d / "c.pem"), "-out", str(d / "t_dnimin.p12"),
                   "-passout", "pass:00000123p"]).returncode == 0
        (d / "wl.txt").write_text(f"mala\notra\n{PASS}\n")
        cls.d = d

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def cli(self, *args, env=None, timeout=120):
        with tempfile.TemporaryDirectory() as estado:
            entorno = dict(os.environ, XDG_STATE_HOME=estado, **(env or {}))
            return subprocess.run(
                ["bash", str(AUDITOR), "--mostrar-secretos", "--tipo", "cert-crack",
                 *[str(a) for a in args]],
                capture_output=True, text=True, timeout=timeout, env=entorno)

    def test_cli_dictionary_hallada(self):
        r = self.cli("--modo", "dictionary", "--ruta", self.d / "t.p12",
                     "--wl", self.d / "wl.txt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}",
                      r.stdout + r.stderr)

    def test_cli_tope_imprime_comando_de_reanudacion(self):
        r = self.cli("--modo", "dictionary", "--ruta", self.d / "t.p12",
                     "--wl", self.d / "wl.txt", env={"AUDITOR_CERT_MAX": "2"})
        salida = r.stdout + r.stderr
        self.assertIn("Límite de 2 intentos alcanzado", salida)
        self.assertIn("--ultima-palabra 'otra'", salida)

    def test_cli_reanuda_tras_ultima_palabra(self):
        r = self.cli("--modo", "dictionary", "--ruta", self.d / "t.p12",
                     "--wl", self.d / "wl.txt", "--ultima-palabra", "otra")
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = r.stdout + r.stderr
        self.assertIn("Reanudando tras la línea 2", salida)
        # el índice sigue siendo el GLOBAL: candidato 3, no 1
        self.assertIn(f"Contraseña hallada al candidato 3: {PASS}", salida)

    def test_cli_dni_cpu_reanuda(self):
        r = self.cli("--modo", "brute-cpu", "--ruta", self.d / "t_dni.p12",
                     "--dni-formato", "mayus", "--ultima-palabra", "00000100T")
        self.assertEqual(r.returncode, 0, r.stderr)
        salida = r.stdout + r.stderr
        self.assertIn("Reanudando desde el índice 101", salida)
        self.assertIn("Contraseña hallada al candidato 124: 00000123P", salida)

    def test_cli_dni_cpu_formato_min(self):
        r = self.cli("--modo", "brute-cpu", "--ruta", self.d / "t_dnimin.p12",
                     "--dni-formato", "min")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Contraseña hallada al candidato 124: 00000123p",
                      r.stdout + r.stderr)

    def test_cli_uso_incorrecto_rc2(self):
        self.assertEqual(self.cli("--modo", "no-existe",
                                  "--ruta", self.d / "t.p12").returncode, 2)
        self.assertEqual(self.cli("--modo", "dictionary",
                                  "--ruta", self.d / "t.p12").returncode, 2)
        self.assertEqual(self.cli(
            "--modo", "brute-cpu", "--ruta", self.d / "t.p12",
            "--dni-formato", "koreano").returncode, 2)

    def test_cli_gpu_dni_reanuda(self):
        bin_gpu = gpu_binario()
        if not bin_gpu:
            self.skipTest("motor GPU no disponible")
        r = self.cli("--modo", "brute-gpu", "--ruta", self.d / "t_dni.p12",
                     "--dni-formato", "mayus", "--ultima-palabra", "00000100T",
                     env={"AUDITOR_GPU_CRACK": bin_gpu})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Contraseña hallada al candidato 124: 00000123P",
                      r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
