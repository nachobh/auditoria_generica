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
import argparse
import os
import subprocess
import sys
from collections import deque
from concurrent.futures import CancelledError, ProcessPoolExecutor

NOMAC = "nomac"

# OIDs en crudo de RC2-CBC y RC4: si el fichero los usa, la verificación
# nativa (cryptography) puede no tener provider legacy → ruta openssl.
_RC_OID = (bytes.fromhex("2a864886f70d0304"), bytes.fromhex("2a864886f70d010504"))
_P12_NATIVA = None  # (modulo pkcs12, bytes del fichero) si la nativa es segura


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
    if "unsupported" not in s:
        _p12_preparar(ruta)
    return 0


def _run(cmd, clave=None):
    stdin = (clave + "\n").encode() if clave is not None else None
    # keytool traduce su salida según el locale: fijar C como hace el auditor
    env = dict(os.environ, LC_ALL="C", LANG="C")
    p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=env)
    s = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    return p.returncode, s


def verificar(tipo, ruta, clave):
    """0 coincide / 1 no coincide / 2 error de formato / NOMAC sin MAC."""
    if tipo == "pkcs12" and _P12_NATIVA is not None:
        pkcs12, data = _P12_NATIVA
        try:
            pkcs12.load_key_and_certificates(data, clave.encode("utf-8"))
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
    Devuelve (idx_hallada|None, clave|None, probados, error|None)."""
    tipo, ruta, base, claves = peticion
    for i, clave in enumerate(claves):
        r = verificar(tipo, ruta, clave)
        if r == 0:
            return base + i, clave, i + 1, None
        if r == NOMAC:
            return None, None, i + 1, "nomac"
        if r == 2:
            return None, None, i + 1, "formato"
    return None, None, len(claves), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tipo", required=True)
    ap.add_argument("--ruta", required=True)
    ap.add_argument("--max", type=int, default=100000)
    ap.add_argument("--par", type=int, default=0)
    args = ap.parse_args()
    par = max(1, args.par or min(32, os.cpu_count() or 8))

    estado = {"probados": 0, "hallada": None, "idx": 0, "error": None,
              "tope": False}

    def procesar(fut):
        try:
            idx, clave, n, err = fut.result()
        except CancelledError:
            return
        estado["probados"] += n
        if estado["hallada"] is None and estado["error"] is None:
            if idx is not None:
                estado["hallada"], estado["idx"] = clave, idx
            elif err:
                estado["error"] = err
        n = estado["probados"]
        if estado["hallada"] is None and estado["error"] is None \
                and n - estado.get("visto", 0) >= 10000:
            estado["visto"] = n
            print(f"  {n} candidatos probados…", file=sys.stderr)

    def detenido():
        return (estado["hallada"] is not None or estado["error"] is not None
                or estado["tope"])

    gen = 0
    if args.tipo == "pkcs12":
        sonda = _p12_sonda(args.ruta)
        if sonda == NOMAC:
            print("[!] El archivo no contiene un código de integridad (MAC) "
                  "para verificar la contraseña", file=sys.stderr)
            return 2
        if sonda == 2:
            print("[-] El formato del fichero no es el esperado; compruébalo "
                  "o cambia de opción", file=sys.stderr)
            return 2
    lote_max, ventana = 256, 4 * par
    cola, lote = deque(), []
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
            if gen > args.max:
                estado["tope"] = True
                break
            lote.append(clave)
            if len(lote) >= lote_max:
                vaciar_lote()
            if len(cola) >= ventana:
                procesar(cola.popleft())
                if detenido():
                    break
        if not (estado["hallada"] is not None or estado["error"] is not None):
            vaciar_lote()
        if detenido():
            for f in cola:
                f.cancel()
        while cola:
            procesar(cola.popleft())

    if estado["hallada"] is not None:
        print(f"[+] Contraseña hallada al candidato {estado['idx']}: "
              f"{estado['hallada']}", file=sys.stderr)
        print(estado["hallada"])
        return 0
    if estado["error"] == "nomac":
        print("[!] El archivo no contiene un código de integridad (MAC) "
              "para verificar la contraseña", file=sys.stderr)
        return 2
    if estado["error"] == "formato":
        print("[-] El formato del fichero no es el esperado; compruébalo "
              "o cambia de opción", file=sys.stderr)
        return 2
    if estado["probados"] == 0:
        print("[-] La lista de candidatos está vacía", file=sys.stderr)
        return 2
    if estado["tope"]:
        print(f"[!] Límite de {args.max} intentos alcanzado (ajusta con "
              "AUDITOR_CERT_MAX); sin resultado", file=sys.stderr)
        return 1
    print(f"[!] Ninguna de las {estado['probados']} contraseñas probadas "
          "coincide", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
