#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""forge-kit · auditoría Bluetooth/BLE acotada (v1.45.0).

Cuatro modos, misma filosofía que el resto del kit: límites duros,
--dry-run que valida sin tocar el aire, códigos de salida 0/1/2/3 y
artefactos volcados al instante (la lista de escaneo existe en t=0 y
crece con fsync por dispositivo).

  bt-audit  auditoría LOCAL (no emite radio): versión BlueZ/kernel contra
            tabla de CVEs, flags del adaptador, main.conf, emparejados.
  bt-scan   descubrimiento acotado BR/EDR + LE con artefacto incremental
            y clasificación de dirección (pública = rastreable).
  bt-probe  sonda ACTIVA a un destino: SDP (servicios expuestos), LMP
            (versión y Secure Connections), latencia.
  bt-gatt   enumeración GATT BLE sin emparejar: qué se lee de la casa.

La tabla de CVEs se ancla a fuentes verificadas (Debian security tracker
para trixie/bluez 5.82, changelog BlueZ 5.67 SecureConnections, fichas
KNOB/BLUFFS/BleedingTooth/BlueBorne).
"""
import argparse
import os
import re
import signal
import subprocess
import sys
import time

from i18n import t

MAC_RE = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')

# CVEs de BlueZ SIN parche upstream en la familia AVRCP/OBEX/PBAP
# (Debian trixie: 'vulnerable, postponed'; afecta a bluez <= 5.82).
BLUEZ_UNRESOLVED = (
    ('CVE-2023-51596', 'PBAP', t('bt.cve.pbap', 'desbordamiento de pila en Phone Book Access: RCE de proximidad si aceptas conexiones PBAP de dispositivos desconocidos')),
    ('CVE-2023-50230', 'PBAP', t('bt.cve.pbap2', 'segundo desbordamiento PBAP, mismo vector')),
    ('CVE-2023-50229', 'PBAP', t('bt.cve.pbap3', 'tercer desbordamiento PBAP, mismo vector')),
    ('CVE-2023-44431', 'AVRCP', t('bt.cve.avrcp1', 'desbordamiento de pila en AVRCP: RCE de proximidad al reproducir audio con mandos a distancia')),
    ('CVE-2023-51580', 'AVRCP', t('bt.cve.avrcp2', 'lectura fuera de límites al parsear listas AVRCP')),
    ('CVE-2023-51589', 'AVRCP', t('bt.cve.avrcp3', 'lectura fuera de límites en parse_media_element')),
    ('CVE-2023-51592', 'AVRCP', t('bt.cve.avrcp4', 'lectura fuera de límites en parse_media_folder')),
    ('CVE-2023-51594', 'OBEX', t('bt.cve.obex', 'lectura fuera de límites en la librería OBEX: fuga de información')),
    ('CVE-2023-45866', 'HID', t('bt.cve.hid', 'los HID hosts pueden aceptar emparejamiento no autenticado (teclado fantasma)')),
)

LMP_VERSION = {0: '1.0b', 1: '1.1', 2: '1.2', 3: '2.0+EDR', 4: '2.1+EDR',
               5: '3.0+HS', 6: '4.0', 7: '4.1', 8: '4.2', 9: '5.0',
               10: '5.1', 11: '5.2', 12: '5.3', 13: '5.4'}



def _home_usuario():
    """Home del usuario que invoca: bajo sudo expanduser('~') sería /root."""
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            import pwd
            return pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir
        except KeyError:
            pass
    return os.path.expanduser("~")


def _binario(nombre):
    from shutil import which
    return which(nombre)


def _run(cmd, segundos=20, env=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=segundos, env=env)
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError as e:
        raise ValueError(str(e))


def _if_arg(args):
    # None = adaptador por defecto; 'hciN' fuerza uno concreto
    return getattr(args, 'hci', None) or None


def _prefijo_bt(args):
    # -i lo entienden hcitool, l2ping y gatttool (no bluetoothctl 5.82)
    hci = _if_arg(args)
    return ['-i', hci] if hci else []


def _bt_run(args, cmd, segundos):
    # bluetoothctl 5.82 no admite -i ni varios comandos por invocación:
    # sin --hci se pasa el comando por argv; con --hci se abre una sesión
    # por stdin que primero hace select hciN.
    bt = _binario('bluetoothctl')
    hci = _if_arg(args)
    if not hci:
        return _run([bt] + cmd, segundos)
    if re.match(r'^hci\d+$', hci):
        # el sysfs puede no exponer address (rfkill anidado): fallback por
        # bluetoothctl show hciN, que siempre imprime Address
        try:
            with open('/sys/class/bluetooth/%s/address' % hci) as f:
                hci = f.read().strip().upper() or hci
        except OSError:
            _, show = _run([_binario('bluetoothctl'), 'show', hci], 10)
            m = re.search(r'Address:\s*([0-9A-F:]{17})', show or '', re.I)
            if m:
                hci = m.group(1).upper()
    try:
        p = subprocess.run([bt], input='select %s\n%s\n' % (hci, ' '.join(cmd)),
                           capture_output=True, text=True, timeout=segundos)
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError as e:
        raise ValueError(str(e))


def _adaptador():
    return os.path.isdir('/sys/class/bluetooth') and any(
        re.match(r'^hci\d+$', d) for d in os.listdir('/sys/class/bluetooth'))


def _version_bluez():
    ruta = _binario('bluetoothctl')
    if not ruta:
        return None
    _, salida = _run([ruta, '--version'], 5)
    m = re.search(r'(\d+)\.(\d+)', salida or '')
    return (int(m.group(1)), int(m.group(2))) if m else None


def _version_kernel():
    m = re.match(r'^(\d+)\.(\d+)', os.uname().release)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _main_conf():
    """Claves relevantes de /etc/bluetooth/main.conf (y main.d)."""
    claves = {}
    rutas = ['/etc/bluetooth/main.conf']
    d = '/etc/bluetooth/main.d'
    if os.path.isdir(d):
        rutas += sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith('.conf'))
    for ruta in rutas:
        try:
            with open(ruta, 'r', encoding='utf-8', errors='replace') as f:
                for linea in f:
                    m = re.match(r'^\s*(SecureConnections|DiscoverableTimeout|'
                                 r'PairableTimeout|ClassicEnabled|Name|Class)\s*=\s*(\S+)', linea)
                    if m:
                        claves[m.group(1)] = m.group(2)
        except OSError:
            pass
    return claves


def _controladores():
    try:
        return sorted(d for d in os.listdir('/sys/class/bluetooth')
                      if re.match(r'^hci\d+$', d))
    except OSError:
        return []


def _hciconfig(hci):
    ruta = _binario('hciconfig')
    if not ruta or not hci:
        return ''
    _, salida = _run([ruta, '-a', hci], 10)
    return salida or ''


def _flags_adaptador(mostrar, hallazgo):
    if re.search(r'^\s*Discoverable:\s*yes', mostrar, re.M | re.I):
        hallazgo('MEDIA', t('bt.audit.discoverable_title', 'descubrible'),
                 t('bt.audit.discoverable', 'el adaptador es descubrible ahora: '
                   'cualquiera en rango te ve y puede intentar emparejar'))


def _mostrar(hci=None):
    ruta = _binario('bluetoothctl')
    if not ruta:
        return ''
    cmd = [ruta, 'show'] + ([hci] if hci else [])
    _, salida = _run(cmd, 10)
    return salida or ''


def _emparejados():
    ruta = _binario('bluetoothctl')
    if not ruta:
        return []
    _, salida = _run([ruta, 'devices', 'Paired'], 10)
    return re.findall(r'([0-9A-F:]{17})\s+(.*)', salida or '')


def _obex_vivo():
    for entrada in os.listdir('/proc'):
        if not entrada.isdigit():
            continue
        try:
            with open('/proc/%s/comm' % entrada, 'rb') as f:
                if f.read().strip() in (b'obexd', b'thermald-OBEX'):
                    return True
        except OSError:
            continue
    return False


def _mas_antigua(a, b):
    return a is not None and b is not None and a >= b


def bt_audit(args):
    def hallazgo(nivel, titulo, detalle):
        print('%-5s %s: %s' % (nivel, titulo, detalle))
        return nivel in ('ALTA', 'MEDIA')

    def work():
        if args.dry_run:
            print('Plan: ' + t('bt.audit.plan', 'leer versiones BlueZ/kernel, flags del '
                  'adaptador, main.conf y lista de emparejados; comparar con la tabla de '
                  'CVEs; sin emitir radio'))
            return 0
        if not _binario('bluetoothctl'):
            print(t('bt.missing_tool', 'falta bluetoothctl (paquete bluez)'))
            return 2
        azul = _version_bluez()
        if azul is None:
            print(t('bt.audit.no_version', 'no se pudo leer la versión de bluetoothctl'))
            return 3
        kernel = _version_kernel()
        print(t('bt.audit.versions', 'BlueZ {azul} · kernel {kernel}',
                azul='%d.%d' % azul, kernel='%d.%d' % kernel if kernel else '?'))
        critica = False
        # Familia AVRCP/OBEX/PBAP sin parche upstream (postergada en Debian trixie).
        perfila = _obex_vivo()
        for cve, perfil, detalle in BLUEZ_UNRESOLVED:
            nivel = 'MEDIA' if (perfil == 'PBAP' and perfila) or perfil == 'AVRCP' else 'INFO'
            aviso = t('bt.audit.unresolved', '{cve} ({perfil}) sin parche upstream en BlueZ '
                      '{azul}: {detalle}', cve=cve, perfil=perfil,
                      azul='%d.%d' % azul, detalle=detalle)
            critica = hallazgo(nivel, t('bt.audit.bluez_title', 'BlueZ sin parchear'), aviso) or critica
        # KNOB / BLUFFS: mitigación real = Secure Connections exigido (BlueZ >= 5.67).
        conf = _main_conf()
        sc = conf.get('SecureConnections', '').lower() in ('true', '1')
        if sc:
            hallazgo('INFO', 'KNOB/BLUFFS', t('bt.audit.sc_ok',
                   'SecureConnections=true en main.conf: los enlaces nuevos exigen '
                   'cifrado de 128 bits (mitiga CVE-2019-9506 y CVE-2023-24023)'))
        else:
            aviso = t('bt.audit.sc_falta', 'SecureConnections no activado: un MITM de '
                      'proximidad puede degradar la entropía de la clave (KNOB '
                      'CVE-2019-9506 / BLUFFS CVE-2023-24023). BlueZ {azul} soporta la '
                      'opción desde 5.67: añade SecureConnections=true en [General] de '
                      '/etc/bluetooth/main.conf', azul='%d.%d' % azul)
            critica = hallazgo('MEDIA', 'KNOB/BLUFFS', aviso) or critica
        # BleedingTooth (kernel <5.4.13) y BlueBorne (kernel <4.19 / BlueZ <=5.46).
        if kernel and not _mas_antigua(kernel, (5, 4)):
            critica = hallazgo('ALTA', 'BleedingTooth', t('bt.audit.bleeding',
                   'kernel {kernel} anterior a 5.4.13: CVE-2020-12351/12352 (RCE sin '
                   'interacción por HCI ACL)', kernel='%d.%d' % kernel)) or critica
        if azul and azul <= (5, 46):
            critica = hallazgo('ALTA', 'BlueBorne', t('bt.audit.blueborne',
                   'BlueZ {azul} <= 5.46 incluye el SDP server vulnerable '
                   '(CVE-2017-1000250)', azul='%d.%d' % azul)) or critica
        # Estado de TODOS los adaptadores (un pincho antiguo puede ser
        # superficie propia: LMP viejo sin Secure Connections).
        controladores = _controladores()
        for hci in controladores:
            if len(controladores) > 1:
                print('--- %s' % hci)
            mostrar = _mostrar(hci)
            _flags_adaptador(mostrar, hallazgo)
            hcinfo = _hciconfig(hci)
            m = re.search(r'LMP Version:\s*([\d.]+)', hcinfo)
            if m:
                try:
                    mayor = int(m.group(1).split('.')[0])
                except ValueError:
                    mayor = 99
                if mayor < 4:
                    critica = hallazgo('MEDIA', '%s LMP' % hci, t(
                        'bt.audit.old_lmp', 'adaptador {hci} con LMP {lmp}: anterior a '
                        '2.1+EDR, sin SSP ni Secure Connections (era BlueBorne/'
                        'CVE-2017-8291 en chips Broadcom de su generación); sin BLE',
                        hci=hci, lmp=m.group(1))) or critica
        if re.search(r'^\s*Pairable:\s*yes', mostrar, re.M | re.I):
            hallazgo('INFO', 'pairable', t('bt.audit.pairable',
                     'admite emparejamientos nuevos ahora'))
        m = re.search(r'^\s*Name:\s*(.+)$', mostrar, re.M)
        if m:
            hallazgo('INFO', t('bt.audit.name_title', 'nombre'),
                     t('bt.audit.name', 'el nombre «{nombre}» se difunde al entorno '
                       '(identifica persona/equipo)', nombre=m.group(1).strip()))
        m = re.search(r'^\s*Address:\s*(\S+)', mostrar, re.M)
        if m:
            hallazgo('INFO', t('bt.audit.addr_title', 'dirección'),
                     t('bt.audit.addr', 'BD_ADDR pública {mac}: huella de rastreo '
                       'permanente en BR/EDR', mac=m.group(1)))
        emparejados = _emparejados()
        if emparejados:
            hallazgo('INFO', t('bt.audit.paired_title', 'emparejados'),
                     t('bt.audit.paired', '{n} dispositivos emparejados (superficie de '
                       'reconexión; revisa los que ya no uses): {lista}',
                       n=len(emparejados),
                       lista=', '.join((n or mac) for mac, n in emparejados[:8])))
        print(t('bt.audit.done', 'Auditoría local completa; nada emitido por radio.'))
        return 1 if critica else 0
    return main_seguro_local(work)


def main_seguro_local(func):
    try:
        return func()
    except ValueError as e:
        print(t('bt.incomplete', 'Evidencia incompleta: {reason}', reason=str(e)))
        return 3
    except KeyboardInterrupt:
        print(t('bt.interrupted', 'Interrumpido; el artefacto parcial queda en disco'))
        return 3


def _dir_listas():
    d = os.path.join(_home_usuario(), 'auditoria_logs')
    os.makedirs(d, exist_ok=True)
    return d


def _tipo_direccion(mac):
    try:
        primer = int(mac.split(':')[0], 16)
    except ValueError:
        return 'desconocida'
    if primer & 0xC0 == 0xC0:
        return 'static-random'
    if primer & 0xC0 == 0x40:
        return 'resolvable-pvt'
    return 'publica'


def bt_scan(args):
    segundos = args.segundos

    def work():
        if not 5 <= segundos <= 300:
            raise ValueError(t('bt.scan.bad_seconds', '--segundos debe estar entre 5 y 300'))
        if args.dry_run:
            print('Plan: ' + t('bt.scan.plan', '{n}s de inquiry BR/EDR (hcitool) + escaneo '
                  'LE (bluetoothctl); lista incremental con fsync por dispositivo y '
                  'clasificación de dirección', n=segundos))
            return 0
        for falta in ('bluetoothctl', 'hcitool'):
            if not _binario(falta):
                print(t('bt.missing_tool', 'falta bluetoothctl (paquete bluez)'))
                return 2
        if not _adaptador():
            print(t('bt.no_adapter', 'Sin adaptador Bluetooth visible: ¿apagado por rfkill?'))
            return 2
        ruta = args.guardar_en or os.path.join(
            _dir_listas(), 'bt-scan_%d.log' % int(time.time()))
        vistos = {}

        def vuelca():
            with open(ruta, 'w', encoding='utf-8') as f:
                for mac, (tipo, nombre) in sorted(vistos.items()):
                    f.write('DISPOSITIVO %s %s %s\n' % (mac, tipo, nombre))
                f.flush()
                os.fsync(f.fileno())

        def al_senal(num, _frame):
            raise KeyboardInterrupt

        # Artefacto en t=0: su existencia prueba que el ciclo arrancó.
        with open(ruta, 'w', encoding='utf-8') as f:
            f.flush()
            os.fsync(f.fileno())
        print('ARTEFACTO=' + ruta)
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, al_senal)
        fin = time.monotonic() + segundos
        try:
            hcitool = _binario('hcitool')
            rc, salida = _run([hcitool] + _prefijo_bt(args) + ['inq'], min(segundos, 15))
            for m in re.finditer(r'([0-9A-Fa-f:]{17})', salida or ''):
                mac = m.group(1).upper()
                vistos.setdefault(mac, ('publica', ''))
            vuelca()
            resto = max(2, int(fin - time.monotonic()))
            _bt_run(args, ['--timeout', str(resto), 'scan', 'le'], resto + 5)
            rc, salida = _bt_run(args, ['devices'], 10)
            for m in re.finditer(r'([0-9A-Fa-f:]{17})\s+(.*)', salida or ''):
                mac = m.group(1).upper()
                vistos[mac] = (_tipo_direccion(mac), m.group(2).strip())
            vuelca()
        except KeyboardInterrupt:
            vuelca()
            raise
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_DFL)
        publicas = sum(1 for tpo, _ in vistos.values() if tpo == 'publica')
        print(t('bt.scan.done', '{n} dispositivos ({p} con dirección pública '
                'rastreable): {ruta}', n=len(vistos), p=publicas, ruta=ruta))
        return 0 if vistos else 1
    return main_seguro_local(work)


def _sondear_con_reintento(cmd, segundos, fallos, intentos=2):
    # el page hacia clones BR/EDR antiguos (Silicon Wave 1.1) es intermitente
    # desde adaptadores 5.x: un reintento corto distingue hardware flojo de
    # destino apagado
    for n in range(intentos):
        rc, txt = _run(cmd, segundos)
        if rc == 0 or not any(f in (txt or '') for f in fallos):
            return rc, txt
        if n + 1 < intentos:
            time.sleep(2)
    return rc, txt


def _parsea_lmp(texto):
    # formatos reales: 'LMP Version: 1.2 (0x2)' (hcitool) y 'LMP version 8'
    m = re.search(r'LMP\s+Version:\s*[\d.]+\s*\((0x[0-9a-f]+)\)', texto, re.I)
    if m:
        lmp = int(m.group(1), 16)
    else:
        m = re.search(r'LMP\s+version\s+(\d+)', texto, re.I)
        lmp = int(m.group(1)) if m else None
    sc = 'Secure Connections' in texto
    ssp = lmp is not None and lmp >= 4
    return lmp, ssp, sc


def bt_probe(args):
    mac = (args.mac or '').upper()

    def work():
        if not MAC_RE.match(mac):
            raise ValueError(t('bt.bad_mac', 'MAC inválida: {mac}', mac=args.mac))
        if args.dry_run:
            print('Plan: ' + t('bt.probe.plan', 'sondas activas a {mac}: bluetoothctl '
                  'info, sdptool browse (servicios expuestos), hcitool info (LMP/Secure '
                  'Connections) y l2ping ×3; ~40 s máximo', mac=mac))
            return 0
        for falta in ('bluetoothctl', 'sdptool', 'hcitool', 'l2ping'):
            if not _binario(falta):
                print(t('bt.probe.missing', 'falta {tool} (paquete bluez)', tool=falta))
                return 2
        if not _adaptador():
            print(t('bt.no_adapter', 'Sin adaptador Bluetooth visible: ¿apagado por rfkill?'))
            return 2
        rc, info = _bt_run(args, ['info', mac], 15)
        nombre = ''
        m = re.search(r'^\s*Name:\s*(.+)$', info or '', re.M)
        if m:
            nombre = m.group(1).strip()
            print(t('bt.probe.name', 'nombre: {nombre}', nombre=nombre))
        uuids = re.findall(r'UUID\s+.*\((\S+)\)', info or '')
        rc_i, lmp_txt = _sondear_con_reintento(
            [_binario('hcitool')] + _prefijo_bt(args) + ['info', mac], 12,
            ("Can't create connection", 'Input/output error', 'Host is down'))
        lmp, ssp, sc = _parsea_lmp(lmp_txt or '')
        vivo = rc_i == 0 or 'Connection refused' not in (lmp_txt or '')
        if lmp is not None:
            print(t('bt.probe.lmp', 'LMP {num} (Bluetooth {ver}) · SSP {ssp} · '
                    'Secure Connections {sc}', num=lmp,
                    ver=LMP_VERSION.get(lmp, '?'), ssp='sí' if ssp else 'no',
                    sc='sí' if sc else 'no'))
            if not sc:
                print(t('bt.probe.knob', 'sin Secure Connections: superficie KNOB/'
                        'BLUFFS (CVE-2019-9506 / CVE-2023-24023)'))
        rc_s, sdp = _run([_binario('sdptool'), 'browse', mac], 25)
        servicios = re.findall(r'^Service\s+Name:\s*(.+)$', sdp or '', re.M)
        if servicios:
            print(t('bt.probe.services', 'servicios SDP: {lista}',
                    lista=', '.join(s.strip() for s in servicios)))
        texto_sdp = (sdp or '') + ' '.join(uuids)
        superficies = []
        if 'PBAP' in texto_sdp or 'Phonebook' in texto_sdp:
            superficies.append('PBAP → CVE-2023-51596/50230/50229')
        if 'AVRCP' in texto_sdp or 'Remote Control' in texto_sdp:
            superficies.append('AVRCP → CVE-2023-44431/51580/51589/51592')
        if 'OBEX' in texto_sdp or 'Object Push' in texto_sdp or 'FTP' in texto_sdp:
            superficies.append('OBEX → CVE-2023-51594')
        if 'Human Interface' in texto_sdp or 'HID' in texto_sdp:
            superficies.append('HID → CVE-2023-45866')
        for s in superficies:
            print(t('bt.probe.surface', 'superficie: {s}', s=s))
        rc_p, ping = _sondear_con_reintento(
            [_binario('l2ping')] + _prefijo_bt(args) + ['-c', '3', mac], 20,
            ("Can't connect", 'Host is down', 'No route to host'))
        m = re.search(r'(\d+(?:\.\d+)?)\s*ms', ping or '')
        if rc_p == 0:
            print(t('bt.probe.ping', 'l2ping OK (RTT ~{rtt} ms)', rtt=m.group(1) if m else '?'))
        else:
            print(t('bt.probe.no_ping', 'l2ping sin respuesta'))
        if lmp is None and not servicios and rc_p != 0:
            if 'Operation not permitted' in (lmp_txt or '') + (ping or ''):
                print(t('bt.probe.need_root', 'bluetoothd reserva las conexiones ACL '
                      'para root: repite la sonda con sudo'))
                return 1
            # clones BR/EDR antiguos pagean de forma intermitente: distinguir
            # «existe pero no acepta conexión» de «no está»
            _, inq = _run([_binario('hcitool')] + _prefijo_bt(args) + ['inq'], 15)
            if mac in (inq or '').upper():
                print(t('bt.probe.visible_no_page', '{mac} es visible por inquiry '
                      'pero no acepta la conexión (clase de inestabilidad típica de '
                      'clones BR/EDR antiguos)', mac=mac))
                return 3
            print(t('bt.probe.unreachable', '{mac} no respondió a ninguna sonda', mac=mac))
            return 1
        return 0
    return main_seguro_local(work)


GATT_NOMBRES = {
    '2a00': 'Device Name', '2a01': 'Appearance', '2a02': 'Privacy Flag',
    '2a04': 'Peripheral Preferred Connection Parameters', '2a19': 'Battery Level',
    '2a23': 'System ID', '2a24': 'Model Number', '2a25': 'Serial Number',
    '2a26': 'Firmware', '2a27': 'Hardware', '2a28': 'Software', '2a29': 'Manufacturer',
}


def bt_gatt(args):
    mac = (args.mac or '').upper()
    max_ops = max(1, min(args.max_attrs, 40))

    def work():
        if not MAC_RE.match(mac):
            raise ValueError(t('bt.bad_mac', 'MAC inválida: {mac}', mac=args.mac))
        if args.dry_run:
            print('Plan: ' + t('bt.gatt.plan', 'gatttool: descubrimiento de servicios '
                  'primarios y lectura de características conocidas (nombre, batería, '
                  'información del dispositivo) SIN emparejar; tope {n} operaciones',
                  n=max_ops))
            return 0
        gt = _binario('gatttool')
        if not gt:
            print(t('bt.gatt.missing', 'falta gatttool (paquete bluez)'))
            return 2
        if not _adaptador():
            print(t('bt.no_adapter', 'Sin adaptador Bluetooth visible: ¿apagado por rfkill?'))
            return 2
        rc, prim = _run([gt] + _prefijo_bt(args) + ['-b', mac, '-t', 'le', '--primary'], 25)
        servicios = re.findall(r'handle\s+(0x[0-9a-f]{4})\s*-\s*handle\s+(0x[0-9a-f]{4})\s+uuid\s+(\S+)',
                               prim or '')
        if rc == 124 or not servicios:
            print(t('bt.gatt.no_resp', '{mac} no respondió al descubrimiento GATT', mac=mac))
            return 1
        print(t('bt.gatt.services', '{n} servicios primarios:', n=len(servicios)))
        for ini, fin, uuid in servicios:
            print('  %s %s..%s' % (uuid, ini, fin))
        leidos = 0
        for ini, fin, uuid in servicios:
            if uuid.lower() not in ('00001800-0000-1000-8000-00805f9b34fb',
                                    '0000180a-0000-1000-8000-00805f9b34fb',
                                    '0000180f-0000-1000-8000-00805f9b34fb'):
                continue
            if leidos >= max_ops:
                break
            rc, chars = _run([gt] + _prefijo_bt(args) + ['-b', mac, '-t', 'le', '--secondary',
                              '--start', ini, '--end', fin], 25)
            leidos += 1
            for h_ini, h_fin, cuuid in re.findall(
                    r'handle\s+(0x[0-9a-f]{4})\s*-\s*handle\s+(0x[0-9a-f]{4})\s+uuid\s+(\S+)',
                    chars or ''):
                corto = cuuid[4:8].lower()
                if corto in GATT_NOMBRES and leidos < max_ops:
                    rc2, val = _run([gt] + _prefijo_bt(args) + ['-b', mac, '-t', 'le',
                              '--char-read-hnd', h_fin], 15)
                    leidos += 1
                    m = re.search(r'value:\s*([0-9a-f ]+)', val or '')
                    if m:
                        try:
                            texto = bytes.fromhex(m.group(1).replace(' ', '')).decode('utf-8', 'replace')
                        except ValueError:
                            texto = m.group(1)
                        print(t('bt.gatt.read', '  {nombre} = {valor} (legible sin emparejar)',
                                nombre=GATT_NOMBRES[corto], valor=texto.strip()))
        print(t('bt.gatt.done', 'Enumeración GATT completa ({n} operaciones)', n=leidos))
        return 0
    return main_seguro_local(work)


def main(argv=None):
    p = argparse.ArgumentParser(description=t(
        'bt.main.description',
        'Auditoría Bluetooth/BLE acotada.{newline}{newline}'
        '  bt-audit  comprobación local contra la tabla de CVEs (sin emitir){newline}'
        '  bt-scan   descubrimiento BR/EDR+LE con artefacto incremental{newline}'
        '  bt-probe  sonda activa a un destino (SDP, LMP, latencia){newline}'
        '  bt-gatt   enumeración GATT BLE sin emparejar', newline='\n'))
    sub = p.add_subparsers(dest='accion', required=True)
    a = sub.add_parser('bt-audit')
    a.add_argument('--dry-run', action='store_true')
    s = sub.add_parser('bt-scan')
    s.add_argument('--segundos', type=int, default=30)
    s.add_argument('--guardar-en')
    s.add_argument('--hci', help='hciN (default: adaptador por defecto)')
    s.add_argument('--dry-run', action='store_true')
    pr = sub.add_parser('bt-probe')
    pr.add_argument('--mac', required=True)
    pr.add_argument('--hci', help='hciN (default: adaptador por defecto)')
    pr.add_argument('--dry-run', action='store_true')
    g = sub.add_parser('bt-gatt')
    g.add_argument('--mac', required=True)
    g.add_argument('--max-attrs', type=int, default=20)
    g.add_argument('--hci', help='hciN (default: adaptador por defecto)')
    g.add_argument('--dry-run', action='store_true')
    args = p.parse_args(argv)
    return {'bt-audit': bt_audit, 'bt-scan': bt_scan,
            'bt-probe': bt_probe, 'bt-gatt': bt_gatt}[args.accion](args)


if __name__ == '__main__':
    sys.exit(main())
