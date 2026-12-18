#!/usr/bin/env python3
"""Comprobación en paralelo de candidatos para el submenú de certificados.

Lee candidatos (uno por línea) por stdin y los verifica contra el fichero
según el tipo, con un charco de procesos openssl/ssh-keygen/keytool en
paralelo. GPU no hay: ningún motor tiene kernel para estos formatos
(hashcat 7 carece de modos PKCS#12/JKS/OpenSSH/PKCS#7 y john no los cubre
por OpenCL), así que la aceleración real es el CPU paralelo — el cuello es
el arranque de proceso por candidato, no la cripto.

Salida: la contraseña hallada por stdout (y nada más); los mensajes van por
stderr con el formato del auditor y los candidatos se enmascaran (sólo se
imprime la hallada). El número de candidato es el orden de generación, para
que los mensajes sean deterministas pese al paralelismo. Códigos: 0 hallada
/ 1 agotada o tope / 2 error.
"""
from i18n import t
import argparse
import os
import subprocess
import sys
import time
from collections import deque
from concurrent.futures import CancelledError, ProcessPoolExecutor

NOMAC = "nomac"


def _hhmmss(seg):
    seg = int(seg)
    return f"{seg // 3600:02d}:{seg % 3600 // 60:02d}:{seg % 60:02d}"


def _resume(escribir):
    """Fichero donde dejar el punto de reanudación (env CERT_RESUME_FILE).

    Escribir es una función que recibe el descriptor ya abierto; así el
    auditor puede reconstruir el comando exacto con --ultima-palabra."""
    ruta = os.environ.get("CERT_RESUME_FILE")
    if not ruta:
        return
    try:
        with open(ruta, "w", encoding="utf-8", errors="surrogateescape") as f:
            escribir(f)
    except OSError:
        pass

# OIDs en crudo: RC2-CBC y RC4 (cryptography puede no tener provider legacy
# para DESCIFRAR → esos ficheros van por verificación MAC-only de libcrypto,
# que no necesita el cifrado interno) y PBMAC1 (PKCS12_verify_mac de libcrypto
# antiguas lo desconoce → esos van por cryptography).
_RC_OID = (bytes.fromhex("2a864886f70d0304"),     # RC2-CBC (1.2.840.113549.3.4)
           bytes.fromhex("2a864886f70d0401"),     # arcfour/RC4 (…113549.4.1)
           bytes.fromhex("2a864886f70d010504"))   # pbeWithMD5AndRC2-CBC (…1.5.4)
_OID_PBMAC1 = bytes.fromhex("2a864886f70d01050e")  # 1.2.840.113549.1.5.14
_P12_NATIVA = None  # (modulo pkcs12, bytes del fichero) si la nativa es segura
_CT_P12 = None      # (libcrypto, puntero PKCS12) para MAC-only in-process


def _p12_ctypes_activar(ruta):
    """Verificación PKCS12_verify_mac (la de crackpkcs12) sin salir del driver.
    Sólo mira el MAC: vale también para RC2/RC4 legacy sin provider legacy."""
    global _CT_P12
    try:
        import ctypes
        import ctypes.util
        lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
        data = open(ruta, "rb").read()
    except (OSError, AttributeError):
        return False
    if _OID_PBMAC1 in data:
        return False  # libcrypto antiguas no lo soportan aquí: usa cryptography
    try:
        lib.BIO_new_mem_buf.restype = ctypes.c_void_p
        lib.BIO_new_mem_buf.argtypes = (ctypes.c_char_p, ctypes.c_int)
        lib.BIO_free.argtypes = (ctypes.c_void_p,)
        lib.d2i_PKCS12_bio.restype = ctypes.c_void_p
        lib.d2i_PKCS12_bio.argtypes = (ctypes.c_void_p,
                                       ctypes.POINTER(ctypes.c_void_p))
        lib.PKCS12_verify_mac.restype = ctypes.c_int
        lib.PKCS12_verify_mac.argtypes = (ctypes.c_void_p, ctypes.c_char_p,
                                          ctypes.c_int)
        lib.ERR_clear_error()
        bio = lib.BIO_new_mem_buf(data, len(data))
        if not bio:
            return False
        p12 = lib.d2i_PKCS12_bio(bio, None)
        lib.BIO_free(bio)
        if not p12:
            return False
        _CT_P12 = (lib, p12)
        return True
    except (AttributeError, OSError):
        return False


def _p12_preparar(ruta):
    """Activa la verificación nativa de PKCS#12 si es segura para este fichero."""
    global _P12_NATIVA
    try:
        from cryptography.hazmat.primitives.serialization import pkcs12
    except ImportError:
        return False
    try:
        data = open(ruta, "rb").read()
    except OSError:
        return False
    if any(oid in data for oid in _RC_OID):
        return False
    _P12_NATIVA = (pkcs12, data)
    return True


def _p12_sonda(ruta):
    """Una sola llamada a openssl clasifica el fichero antes de la tanda.
    0 verificable / 2 sin MAC o formato malo; la nativa se activa si procede."""
    rc, s = _run(["openssl", "pkcs12", "-in", ruta, "-noout", "-passin", "pass:"])
    if "MAC is absent" in s:
        return NOMAC
    if rc != 0 and "Mac verify error" not in s and "unsupported" not in s:
        return 2
    if _p12_ctypes_activar(ruta):
        return 0  # MAC-only cubre también los legacy RC2/RC4
    if "unsupported" not in s:
        _p12_preparar(ruta)
    return 0


def _run(cmd, clave=None):
    # surrogateescape: wordlists con bytes que no son UTF-8 válido (Latin-1
    # en wordlists antiguas) llegan como sustitutos; se devuelven crudos
    stdin = (clave + "\n").encode("utf-8", "surrogateescape") if clave is not None else None
    # keytool traduce su salida según el locale: fijar C como hace el auditor
    env = dict(os.environ, LC_ALL="C", LANG="C")
    p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=env)
    s = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    return p.returncode, s


def verificar(tipo, ruta, clave):
    """0 coincide / 1 no coincide / 2 error de formato / NOMAC sin MAC."""
    if tipo == "pkcs12" and _CT_P12 is not None:
        lib, p12 = _CT_P12
        r = lib.PKCS12_verify_mac(p12, clave.encode("utf-8", "surrogateescape"), -1)
        if r == 1:
            return 0
        lib.ERR_clear_error()  # la cola de errores crece en cada fallo
        return 1 if r == 0 else 2
    if tipo == "pkcs12" and _P12_NATIVA is not None:
        pkcs12, data = _P12_NATIVA
        try:
            pkcs12.load_key_and_certificates(data, clave.encode("utf-8", "surrogateescape"))
            return 0
        except ValueError:
            return 1  # sonda inicial validó estructura y MAC: vale por fallo
        except Exception:
            return 2
    if tipo == "pkcs12":
        rc, s = _run(["openssl", "pkcs12", "-in", ruta, "-noout",
                      "-passin", "stdin"], clave)
        if "MAC is absent" in s:
            return NOMAC
        if rc == 0:
            return 0
        if "unsupported" in s:
            rc, s = _run(["openssl", "pkcs12", "-legacy", "-in", ruta,
                          "-noout", "-passin", "stdin"], clave)
            if "MAC is absent" in s:
                return NOMAC
            return 0 if rc == 0 else 1
        if any(m in s for m in ("Mac verify error", "pkcs12 demac",
                                "wrong password")):
            return 1
        return 2
    if tipo == "pemkey":
        for sub in ("pkey", "rsa", "ec"):
            rc, _ = _run(["openssl", sub, "-in", ruta, "-noout",
                          "-passin", "stdin"], clave)
            if rc == 0:
                return 0
        return 1
    if tipo == "openssh":
        rc, s = _run(["ssh-keygen", "-y", "-f", ruta, "-P", clave])
        if rc == 0:
            return 0
        return 1 if "incorrect passphrase" in s else 2
    if tipo == "jks":
        rc, s = _run(["keytool", "-list", "-keystore", ruta,
                      "-storepass", clave])
        if "password was incorrect" in s:
            return 1
        if "Your keystore contains" in s:
            return 0
        return 2
    if tipo == "pkcs7":
        for extra in ([], ["-inform", "DER"]):
            rc, _ = _run(["openssl", "cms", "-decrypt", "-in", ruta,
                          "-pwri_password", clave] + extra)
            if rc == 0:
                return 0
        return 1
    return 2


def trabajo(peticion):
    """Se ejecuta en procesos obreros sobre un lote de candidatos.
    Devuelve (idx_hallada|None, clave|None, probados, error|None, base,
    ultima_clave) — base/ultima_clave permiten el punto de reanudación."""
    tipo, ruta, base, claves = peticion
    for i, clave in enumerate(claves):
        r = verificar(tipo, ruta, clave)
        if r == 0:
            return base + i, clave, i + 1, None, base, clave
        if r == NOMAC:
            return None, None, i + 1, "nomac", base, clave
        if r == 2:
            return None, None, i + 1, "formato", base, clave
    return None, None, len(claves), None, base, claves[-1] if claves else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tipo", required=True)
    ap.add_argument("--ruta", required=True)
    ap.add_argument("--max", type=int, default=100000,
                    help=(t('cert.loop.attempt_limit', 'tope de intentos; 0 = sin límite')))
    ap.add_argument("--desde", type=int, default=0,
                    help=(t('cert.loop.global_offset', 'desplazamiento de índice global (rango CPU del modo híbrido)')))
    ap.add_argument("--par", type=int, default=0)
    args = ap.parse_args()
    par = max(1, args.par or min(32, os.cpu_count() or 8))
    # wordlists con bytes que no son UTF-8 válido: leerlos como sustitutos y
    # escribir la hallada con los bytes originales, pase lo que diga el locale
    try:
        sys.stdin.reconfigure(errors="surrogateescape")
        sys.stdout.reconfigure(errors="surrogateescape")
    except (AttributeError, ValueError, OSError):
        pass

    estado = {"probados": 0, "hallada": None, "idx": 0, "error": None,
              "tope": False, "ultima": None, "t0": time.monotonic(),
              "visto": 0}
    # progreso por TIEMPO (no por candidatos): con verificadores lentos
    # (OpenSSH bcrypt) el umbral fijo de 10 000 tardaba minutos en imprimir
    # nada, y con los rápidos imprimía 14 líneas por segundo
    prog_sec = 3.0
    try:
        prog_sec = max(0.5, float(os.environ.get("AUDITOR_CERT_PROGRESO_SEC", "3")))
    except ValueError:
        pass

    def procesar(fut):
        try:
            idx, clave, n, err, base, ultima = fut.result()
        except CancelledError:
            return
        estado["probados"] += n
        if ultima is not None:
            estado["ultima"] = ultima
        if estado["hallada"] is None and estado["error"] is None:
            if idx is not None:
                estado["hallada"], estado["idx"] = clave, idx
            elif err:
                estado["error"] = err
        n = estado["probados"]
        if estado["hallada"] is None and estado["error"] is None \
                and time.monotonic() - estado["visto"] >= prog_sec:
            estado["visto"] = time.monotonic()
            print(('  ' + t('cert.loop.progress', '{value} candidatos probados durante {detail}…', value=n, detail=_hhmmss(time.monotonic() - estado['t0']))), file=sys.stderr)

    def detenido():
        return (estado["hallada"] is not None or estado["error"] is not None
                or estado["tope"])

    gen = args.desde  # indice global: los primeros <desde> los cubre la GPU en modo hibrido
    if args.tipo == "pkcs12":
        sonda = _p12_sonda(args.ruta)
        if sonda == NOMAC:
            print(('[!] ' + t('cert.loop.no_mac', 'El archivo no contiene un código de integridad (MAC) para verificar la contraseña')), file=sys.stderr)
            return 2
        if sonda == 2:
            print(('[-] ' + t('cert.loop.invalid_format', 'El formato del fichero no es el esperado; compruébalo o cambia de opción')), file=sys.stderr)
            return 2
    lote_max, ventana = 256, 4 * par
    cola, lote = deque(), []
    senal = {"v": False}

    def _on_term(_s, _f):
        senal["v"] = True
    try:
        import signal
        signal.signal(signal.SIGTERM, _on_term)
    except (ValueError, OSError):
        pass
    try:
        with ProcessPoolExecutor(max_workers=par) as pool:
            def vaciar_lote():
                nonlocal lote
                if lote:
                    cola.append(pool.submit(
                        trabajo, (args.tipo, args.ruta, gen - len(lote) + 1, lote)))
                    lote = []
            for line in sys.stdin:
                clave = line.rstrip("\r\n")
                if not clave:
                    continue
                gen += 1
                if args.max and gen - args.desde > args.max:
                    estado["tope"] = True
                    break
                lote.append(clave)
                if len(lote) >= lote_max:
                    vaciar_lote()
                if len(cola) >= ventana:
                    procesar(cola.popleft())
                    if detenido():
                        break
                if senal["v"]:
                    estado["interrumpido"] = True
                    break
            if not (estado["hallada"] is not None or estado["error"] is not None):
                vaciar_lote()
            if detenido() or senal["v"]:
                for f in cola:
                    f.cancel()
            while cola:
                procesar(cola.popleft())
    except KeyboardInterrupt:
        estado["interrumpido"] = True

    if estado["hallada"] is not None:
        etiqueta = t('cert.loop.found', 'Contraseña hallada al candidato {index}',
                     index=estado['idx'])
        secreto = (f": {estado['hallada']}"
                   if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1" else "")
        print(f"[+] {etiqueta}{secreto}", file=sys.stderr)
        print(estado["hallada"])
        return 0
    if estado["error"] == "nomac":
        print(('[!] ' + t('cert.loop.no_mac', 'El archivo no contiene un código de integridad (MAC) para verificar la contraseña')), file=sys.stderr)
        return 2
    if estado["error"] == "formato":
        print(('[-] ' + t('cert.loop.invalid_format', 'El formato del fichero no es el esperado; compruébalo o cambia de opción')), file=sys.stderr)
        return 2
    if estado["probados"] == 0:
        print(('[-] ' + t('cert.loop.empty', 'La lista de candidatos está vacía')), file=sys.stderr)
        return 2
    # sin resultado: dejar el punto de reanudación (el auditor lo convierte
    # en «--ultima-palabra X» para el comando de continuación)
    if estado["ultima"] is not None:
        _resume(lambda f: f.write(f"{estado['ultima']}\n"))
    if estado.get("interrumpido"):
        print(('[!] ' + t('cert.loop.interrupted', 'Búsqueda interrumpida; punto de reanudación guardado')),
              file=sys.stderr)
        return 1
    if estado["tope"]:
        print(('[!] ' + t('cert.loop.limit_reached', 'Límite de {value} intentos alcanzado (ajusta con AUDITOR_CERT_MAX); sin resultado', value=args.max)), file=sys.stderr)
        return 1
    print(('[!] ' + t('cert.loop.no_match', 'Ninguna de las {value} contraseñas probadas coincide', value=estado['probados'])), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
