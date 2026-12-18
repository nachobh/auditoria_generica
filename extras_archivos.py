#!/usr/bin/env python3
"""Pruebas acotadas de ZipCrypto y restricciones de PDF."""

from i18n import t
import argparse
from pathlib import Path
import os
import re
import resource
import shutil
import subprocess
import tempfile
import zipfile


def limitar_log():
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))


def zip_conocido(archivo, entrada, plano, max_seg=120, seco=False):
    archivo, plano = Path(archivo), Path(plano)
    if not archivo.is_file() or not plano.is_file():
        raise ValueError((t('archivos.zip_conocido.missing_input', 'falta el ZIP o el texto conocido')))
    with zipfile.ZipFile(archivo) as zip_obj:
        try:
            dato = zip_obj.getinfo(entrada)
        except KeyError as exc:
            raise ValueError((t('archivos.zip_conocido.missing_entry', 'entrada no encontrada en el ZIP'))) from exc
        if not dato.flag_bits & 1 or dato.compress_type == 99:
            raise ValueError((t('archivos.zip_conocido.unsupported_cipher', 'la entrada no usa ZipCrypto heredado')))
    if plano.stat().st_size < 12:
        raise ValueError((t('archivos.zip_conocido.short_plaintext', 'se necesitan al menos 12 bytes de texto conocido')))
    if not 1 <= max_seg <= 6000:
        raise ValueError((t('archivos.zip_conocido.invalid_timeout', '--max-seg debe estar entre 1 y 6000')))
    if seco:
        print(('Plan: ' + t('archivos.zip_conocido.plan', 'bkcrack sobre {value}, entrada {detail}, límite {extra}s', value=archivo.name, detail=entrada, extra=max_seg)))
        return 0
    binario = shutil.which("bkcrack")
    if not binario:
        raise ValueError((t('archivos.zip_conocido.missing_tool', 'falta bkcrack; consulta su instalación opcional en README')))
    with tempfile.TemporaryFile() as salida:
        try:
            proceso = subprocess.run([binario, "-C", str(archivo), "-c", entrada,
                                      "-p", str(plano)], stdout=salida,
                                     stderr=subprocess.STDOUT, timeout=max_seg,
                                     check=False, preexec_fn=limitar_log)
        except subprocess.TimeoutExpired:
            print((t('archivos.zip_conocido.timeout', 'Tiempo agotado; no se demostró la debilidad en este plazo')))
            return 3
        salida.seek(0)
        informe = salida.read(1024 * 1024).decode(errors="replace")
    if proceso.returncode == 0 and "Found a solution" in informe:
        if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1":
            m = re.search(r"key:\s*(.+)", informe, re.IGNORECASE)
            print((t('archivos.zip_conocido.recovered', 'Estado interno ZipCrypto recuperado;') + ' ')
                  + ((t('archivos.zip_conocido.key_label', 'claves:') + " " + m.group(1).strip()) if m
                     else (t('archivos.zip_conocido.unavailable_keys', 'claves no extraíbles del informe'))))
        else:
            print((t('archivos.zip_conocido.hidden_keys', 'Estado interno ZipCrypto recuperado; claves y contenido ocultos (--mostrar-secretos para verlas)')))
        return 0
    print((t('archivos.zip_conocido.not_recovered', 'No se recuperó el estado interno; comprueba que el texto coincide con la entrada cifrada')))
    return 1


def pdf_permisos(archivo, seco=False):
    archivo = Path(archivo)
    if not archivo.is_file():
        raise ValueError((t('archivos.pdf_permisos.missing_pdf', 'PDF no encontrado')))
    if seco:
        print(('Plan: ' + t('archivos.pdf_permisos.plan', 'inspeccionar permisos y probar apertura sin clave en {value}', value=archivo.name)))
        return 0
    binario = shutil.which("qpdf")
    if not binario:
        raise ValueError((t('archivos.pdf_permisos.missing_tool', 'falta qpdf; consulta su instalación opcional en README')))
    datos = subprocess.run([binario, "--show-encryption", str(archivo)],
                           capture_output=True, text=True, timeout=15, check=False)
    if datos.returncode != 0:
        print((t('archivos.pdf_permisos.unreadable_encryption', 'No se pudo leer el cifrado del PDF')))
        return 3
    if "File is not encrypted" in datos.stdout:
        print((t('archivos.pdf_permisos.unencrypted', 'PDF sin cifrar; no aplica la prueba de permisos')))
        return 1
    lineas = dict(linea.split("=", 1) for linea in datos.stdout.splitlines() if " = " in linea)
    usuario = lineas.get("User password ", (t('archivos.pdf_permisos.unknown_password', 'desconocido'))).strip()
    restringido = "extract for any purpose: not allowed" in datos.stdout
    with tempfile.TemporaryDirectory() as temporal:
        destino = Path(temporal) / "abierto.pdf"
        apertura = subprocess.run([binario, "--decrypt", str(archivo), str(destino)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=15, check=False)
        accesible = apertura.returncode == 0 and destino.is_file()
    if usuario == "" and restringido and accesible:
        print((t('archivos.pdf_permisos.unrestricted_access', 'PDF accesible sin clave de apertura pese a prohibir extracción; permiso no equivale a cifrado de acceso')))
        return 0
    print((t('archivos.pdf_permisos.no_pattern', 'No se observó el patrón de PDF con acceso libre y extracción restringida')))
    return 1


def main():
    parser = argparse.ArgumentParser(description=t('archivos.main.description', 'Pruebas acotadas de ZipCrypto y restricciones de PDF.'))
    sub = parser.add_subparsers(dest="accion", required=True)
    zip_arg = sub.add_parser("zip-conocido")
    zip_arg.add_argument("archivo")
    zip_arg.add_argument("--entrada", required=True)
    zip_arg.add_argument("--plano", required=True)
    zip_arg.add_argument("--max-seg", type=int, default=120)
    zip_arg.add_argument("--dry-run", action="store_true")
    pdf_arg = sub.add_parser("pdf-permisos")
    pdf_arg.add_argument("archivo")
    pdf_arg.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        if args.accion == "zip-conocido":
            return zip_conocido(args.archivo, args.entrada, args.plano,
                                args.max_seg, args.dry_run)
        return pdf_permisos(args.archivo, args.dry_run)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
