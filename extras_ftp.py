#!/usr/bin/env python3
"""Auditoría FTP acotada: intentos de contraseña en servidores FTP propios o autorizados."""

from i18n import t
import argparse
import ftplib
import os
from pathlib import Path
import pwd
import re
import sys

HOST = re.compile(r"^[A-Za-z0-9._-]+(:[0-9]{1,5})?\Z")
USUARIO = re.compile(r"^[A-Za-z0-9._@-]{1,64}\Z")


def ruta_lista(ruta):
    ruta = str(ruta)
    if ruta.startswith("~/") and os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            return Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) / ruta[2:]
        except KeyError as exc:
            raise ValueError((t('ftp.ruta_lista.missing_sudo_user', 'usuario original de sudo no encontrado'))) from exc
    return Path(ruta).expanduser()


def candidatos(ruta, maximo):
    with Path(ruta).open(encoding="utf-8", errors="replace") as archivo:
        for linea in archivo:
            candidato = linea.rstrip("\r\n")
            if candidato and not candidato.startswith("#") and len(candidato) <= 128:
                yield candidato
                maximo -= 1
                if maximo == 0:
                    return


def ftp_brute(host, usuario, lista, limite, seco=False):
    if not HOST.match(host):
        raise ValueError((t('ftp.ftp_brute.invalid_host', 'destino inválido: usa host o host:puerto')))
    if not USUARIO.match(usuario):
        raise ValueError((t('ftp.ftp_brute.invalid_user', 'usuario inválido')))
    if not 1 <= limite <= 200:
        raise ValueError((t('ftp.ftp_brute.invalid_limit', '--limite-intentos debe estar entre 1 y 200')))
    lista = ruta_lista(lista)
    if not lista.is_file():
        raise ValueError((t('ftp.ftp_brute.missing_candidates', 'lista de candidatos no encontrada')))
    host_nombre = host.split(":")[0]
    puerto = int(host.split(":")[1]) if ":" in host else 21
    if seco:
        print(('Plan: ' + t('ftp.ftp_brute.plan', 'hasta {value} candidatos de {detail} contra {extra}@{context} por FTP; sin guardar contraseñas', value=limite, detail=lista.name, extra=usuario, context=host)))
        return 0
    hechos = 0
    for candidato in candidatos(lista, limite):
        ftp = ftplib.FTP()
        try:
            ftp.connect(host_nombre, puerto, timeout=15)
            ftp.login(usuario, candidato)
            hechos += 1
            try:
                ftp.quit()
            except ftplib.Error:
                pass
            if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1":
                print((t('ftp.login.password_success', 'Acceso FTP confirmado tras {attempts} intentos; contraseña:', attempts=hechos) + " " + candidato))
            else:
                print((t('ftp.ftp_brute.hidden_candidate', 'Acceso FTP confirmado tras {value} intentos; candidato oculto (--mostrar-secretos para verla)', value=hechos)))
            return 0
        except ftplib.error_perm:
            hechos += 1
        except ftplib.error_temp as exc:
            print((t('ftp.ftp_brute.server_limit', 'Servidor limitó o cerró la conexión tras {value} intentos: {detail}', value=hechos, detail=str(exc)[:80])))
            return 3
        except (ftplib.Error, OSError) as exc:
            print((t('ftp.ftp_brute.connection_error', 'Error de conexión FTP en el intento {value}: {detail}', value=hechos + 1, detail=str(exc)[:80])))
            return 3
        finally:
            try:
                ftp.close()
            except Exception:
                pass
    unidad = (t('ftp.ftp_brute.attempt_singular', 'intento')) if hechos == 1 else (t('ftp.ftp_brute.attempt_plural', 'intentos'))
    print((t('ftp.ftp_brute.no_access', 'Sin acceso en {value} {detail}; no demuestra que la contraseña sea fuerte', value=hechos, detail=unidad)))
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=t('ftp.main.description', 'Auditoría FTP acotada: intentos de contraseña en servidores FTP propios o autorizados.'))
    sub = parser.add_subparsers(dest="accion", required=True)
    br = sub.add_parser("ftp-brute")
    br.add_argument("--host", required=True)
    br.add_argument("--usuario", required=True)
    br.add_argument("--wl", default=str(Path(__file__).with_name("examples") /
                                        "candidatos_web_ficticios.txt"))
    br.add_argument("--limite-intentos", type=int, default=3)
    br.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        return ftp_brute(args.host, args.usuario, args.wl, args.limite_intentos,
                         args.dry_run)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
