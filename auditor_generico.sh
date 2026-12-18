#!/usr/bin/env bash
set -uo pipefail
export LC_ALL=C

VERSION="1.42.2"
SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
WL_DIR="${AUDITOR_WORDLISTS:-$SCRIPT_DIR/wordlists}"

HC="${AUDITOR_HASHCAT:-}"
[ -x "$HC" ] || HC="$HOME/.local/share/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC="/home/ignacia/.local/share/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC="$HOME/.hermes/cache/scratch/hc712/hashcat-7.1.2/hashcat"
[ -x "$HC" ] || HC=$(command -v hashcat 2>/dev/null)
HC_DIR=$(dirname -- "$HC")
RULES="${AUDITOR_RULES:-$HC_DIR/rules}"
[ -d "$RULES" ] || RULES=/usr/share/hashcat/rules

JOHN="${AUDITOR_JOHN:-}"
[ -x "$JOHN" ] || JOHN=$(command -v john 2>/dev/null)
[ -x "$JOHN" ] || JOHN="$HOME/john-src/run/john"
[ -x "$JOHN" ] || JOHN="/home/ignacia/john-src/run/john"
JOHN_RUN=$(dirname -- "$JOHN")

RC_BIN="${AUDITOR_RAINBOW:-$SCRIPT_DIR/rainbowcrack/bin}"
[ -x "$RC_BIN/rcrack" ] || RC_BIN=$(dirname -- "$(command -v rcrack 2>/dev/null || printf 'x')")
RC_TAB="${RC_TABLAS:-${AUDITOR_RAINBOW_TABLES:-$SCRIPT_DIR/rainbowcrack/tables}}"
DIR_BASE="${AUDITORIA_DIR:-${AUDITOR_LOGS:-$HOME/auditoria_logs}}"

[ -d /opt/rocm/lib ] && export LD_LIBRARY_PATH="/opt/rocm/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if [ -n "${AUDITOR_PERL5LIB:-}" ]; then
  export PERL5LIB="$AUDITOR_PERL5LIB${PERL5LIB:+:$PERL5LIB}"
fi
for _pd in "$HOME/perl5/deb/usr/lib/x86_64-linux-gnu/perl5/5.40" \
           "/home/ignacia/perl5/deb/usr/lib/x86_64-linux-gnu/perl5/5.40"; do
  [ -d "$_pd" ] && { export PERL5LIB="$_pd${PERL5LIB:+:$PERL5LIB}"; break; }
done
unset _pd

buscar_wl(){
  local n=$1 c
  for c in "$WL_DIR/$n" "$HOME/Descargas/$n" "/home/ignacia/Descargas/$n" \
           "$HOME/.hermes/cache/scratch/$n" "/home/ignacia/.hermes/cache/scratch/$n"; do
    [ -f "$c" ] && { printf '%s' "$c"; return 0; }
  done
  if [ -f "$WL_DIR/manifest.tsv" ] \
     && awk -F'\t' -v n="$n" '$1==n{ok=1} END{exit ok?0:1}' "$WL_DIR/manifest.tsv"; then
    PISTAS[wordlists]="wordlists sin descargar ($n): ejecuta wordlists/descargar_wordlists.sh"
  fi
  return 1
}

john_tool(){
  local n=$1 c
  [ -x "$JOHN_RUN/$n" ] && { printf '%s' "$JOHN_RUN/$n"; return 0; }
  c=$(command -v "$n" 2>/dev/null)
  [ -x "$c" ] && { printf '%s' "$c"; return 0; }
  printf '%s' "$JOHN_RUN/$n"
}

TIPO_ARG=auto
NIVEL=1-3
MOTOR_ARG=auto
CPU_LIMIT=auto
CPU_PREFIX=()
CARGA=4
MODO_ARG=
TIEMPO_ARG=
SEGUNDOS_ARG=
MAXSEG_ARG=
FMTJ_ARG=
DRY=0
SI=0
AMPLIAR=0
GUARDAR_SECRETOS=0
MOSTRAR_SECRETOS=0
SIN_CAL=0
MAXMIN=0
WL_ARG=
EXT_CMD=
RUTA=
NIVEL_DE=1
NIVEL_HA=3
MOTOR=
MODO=
FMTJ=
FMT=
FASE=
INT=0
TASA_HC=10000
TASA_JOHN=10000
TASA_EXT=0
MEDIDA=0
declare -A TASA_CACHE=()
DESDE_TRABAJO=
FASE_INTERRUMPIDA=
JOBS=()
declare -A JOB_SKIP=()
declare -A PISTAS=()

trap 'INT=1' INT

# Si la sesión SSH muere con una interfaz en modo monitor (el monitor se
# come la interfaz que sostiene la propia sesión), no dejar el equipo
# inalcanzable: al recibir HUP, restaurar gestionada y pedir reconexión.
# Sólo dispara en muerte de sesión, NO en la salida normal del menú (el
# escaneo deja el monitor puesto a propósito). El runner diferido va en
# sesión propia (setsid) y no recibe este HUP.
MON_HUP_HECHO=0
sesion_condenada_file(){
  # centinela: el ciclo diferido se lanzó DENTRO de una sustitución de
  # comando (donde `exit` solo mata el subshell); el menú debe abortar en el
  # siguiente prompt en vez de seguir preguntando en una sesión condenada
  printf '%s/.sesion_condenada' "$(mon_diferido_dir)"
}

runner_dueno_del_monitor(){
  # ¿el monitor puesto es de un runner diferido vivo? (pidfile escrito por el
  # runner; se borra al restaurar). Si responde, el trap HUP del menú NO debe
  # desarmarlo: dos airmon-ng concurrentes dejan el equipo sin red ni dueño.
  local pf pid d
  d=$(mon_diferido_dir 2>/dev/null) || return 1
  while IFS= read -r pf; do
    [ -e "$pf" ] || continue
    pid=$(cat "$pf" 2>/dev/null)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && return 0
  done < <(ls -- "$d"/*.pid 2>/dev/null)
  return 1
}

restaurar_por_hup(){
  [ "$MON_HUP_HECHO" -eq 1 ] && return
  MON_HUP_HECHO=1
  local mon
  mon=$(monitor_activo)
  [ -n "$mon" ] || return
  [ "$(id -u)" = 0 ] || return
  if runner_dueno_del_monitor; then
    printf 'aviso: el monitor es de un ciclo diferido vivo: ese ciclo lo restaura al terminar.\n' >&2
    return
  fi
  timeout 20 python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --interfaz "$mon" \
    --accion desactivar >/dev/null 2>&1
}
trap 'restaurar_por_hup; exit 129' HUP

info(){ printf '[i] %s\n' "$*"; }
ok(){ printf '[+] %s\n' "$*"; }
aviso(){ printf '[!] %s\n' "$*" >&2; }
err(){ printf '[-] %s\n' "$*" >&2; }

# ------------------------------------------------------------- i18n (v1.43.0)
# Catálogos i18n/{es,en}.json leídos por i18n.py. El español es el respaldo
# duro: cada t() lleva su literal ES y, si falta Python, el catálogo o la
# clave, la interfaz sigue en español. Precedencia de idioma:
# --idioma > AUDITOR_IDIOMA > preferencia guardada > es (nunca el locale del
# sistema: LC_ALL=C protege los parsers y un escritorio inglés no debe
# cambiar la suite de tests).
declare -A I18N_TXT=()
I18N_CARGADO=0
IDIOMA=es
IDIOMA_CLI=
IDIOMA_FORZAR=0
IDIOMA_EXPLICITO=0
IDIOMA_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/kit-auditoria-claves/idioma"

i18n_cargar(){
  [ "$I18N_CARGADO" -eq 1 ] && return 0
  I18N_CARGADO=1
  # UN solo intérprete por arranque: python3 vuelca ambos idiomas en registros
  # NUL «lang␟clave␟texto» y se leen con read -d '' (una `$( )` por etiqueta
  # costaría un proceso por mensaje en placas lentas)
  local sep=$'\037' marca rec resto lang clave txt
  marca="OK${sep}dump${sep}hecho"
  while IFS= read -r -d '' rec; do
    [ "$rec" = "$marca" ] && continue
    lang=${rec%%"$sep"*}
    resto=${rec#*"$sep"}
    clave=${resto%%"$sep"*}
    txt=${resto#*"$sep"}
    case "$lang" in
      es|en) I18N_TXT["$lang.$clave"]=$txt;;
    esac
  done < <(python3 "$SCRIPT_DIR/i18n.py" --dump 2>/dev/null)
}

# t VARIABLE clave respaldo [campo valor ...] — sin subshell: asigna a VARIABLE
t(){
  local _v=$1 _k=$2 _r=$3
  shift 3
  i18n_cargar
  local _tpl="${I18N_TXT[$IDIOMA.$_k]-${I18N_TXT[es.$_k]-$_r}}"
  local _out= _resto _pre _nombre _val _i _encontrado _n
  while [ -n "$_tpl" ]; do
    if [ "${_tpl:0:2}" = '{{' ]; then _out+='{'; _tpl=${_tpl:2}
    elif [ "${_tpl:0:2}" = '}}' ]; then _out+='}'; _tpl=${_tpl:2}
    elif [[ "$_tpl" == \{* && "$_tpl" == *\}* ]]; then
      _resto=${_tpl#\{}
      _nombre=${_resto%%\}*}
      _encontrado=0
      if [[ "$_nombre" =~ ^[a-z][a-z0-9_]*$ ]] && [ "$#" -gt 0 ]; then
        _i=1
        while [ "$_i" -lt "$#" ]; do
          if [ "${!_i}" = "$_nombre" ]; then
            _n=$((_i+1)); _val=${!_n}; _encontrado=1; break
          fi
          _i=$((_i+2))
        done
      fi
      if [ "$_encontrado" -eq 1 ]; then
        _out+="$_val"; _tpl=${_resto#*\}}
      else
        _out+='{'; _tpl=${_tpl:1}
      fi
    elif [[ "$_tpl" == *\{* ]]; then
      _pre=${_tpl%%\{*}; _out+="$_pre"; _tpl=${_tpl:${#_pre}}
    else
      _out+="$_tpl"; _tpl=
    fi
  done
  printf -v "$_v" '%s' "$_out"
}

# tr_ clave respaldo [campo valor ...] — variante que imprime (útil dentro de
# argumentos); cuesta un subshell, úsala solo donde no haya bucle caliente
tr_(){ local _x; t _x "$@"; printf '%s' "$_x"; }

idioma_guardar(){
  local v=$1 dir=${IDIOMA_FILE%/*} tmp
  case "$v" in es|en) ;; *) return 1;; esac
  [ -n "$dir" ] && [ "${dir:0:1}" = / ] || return 1
  if [ ! -d "$dir" ] && ! mkdir -p -- "$dir"; then
    aviso "no se puede guardar el idioma (sin permisos en $dir)"; return 1
  fi
  chmod 700 -- "$dir" 2>/dev/null
  if [ -L "$IDIOMA_FILE" ] || { [ -e "$IDIOMA_FILE" ] && [ ! -f "$IDIOMA_FILE" ]; }; then
    return 1
  fi
  tmp=$(mktemp -- "$dir/.idioma.XXXXXX") || return 1
  if ! printf '%s\n' "$v" > "$tmp"; then rm -f -- "$tmp"; return 1; fi
  chmod 600 -- "$tmp" 2>/dev/null
  if ! mv -f -- "$tmp" "$IDIOMA_FILE"; then rm -f -- "$tmp"; return 1; fi
  return 0
}

resolver_idioma(){
  local v= origen=
  if [ -n "$IDIOMA_CLI" ]; then v=$IDIOMA_CLI; origen=cli
  elif [ -n "${AUDITOR_IDIOMA:-}" ]; then v=$AUDITOR_IDIOMA; origen=entorno
  elif [ -f "$IDIOMA_FILE" ] && [ ! -L "$IDIOMA_FILE" ]; then
    v=$(head -n1 -- "$IDIOMA_FILE" 2>/dev/null) || v=; origen=fichero
  fi
  case "$v" in
    es|en) IDIOMA=$v;;
    '') IDIOMA=es;;
    *) if [ "$origen" = cli ]; then
         err "idioma desconocido: $v (válido: es|en|preguntar)"; exit 2
       fi
       aviso "idioma inválido o preferencia corrupta ($v): uso español"
       IDIOMA=es;;
  esac
  if [ -n "$IDIOMA_CLI" ] || [ -n "${AUDITOR_IDIOMA:-}" ]; then
    IDIOMA_EXPLICITO=1
  fi
  export AUDITOR_IDIOMA=$IDIOMA
}

# Selector autónomo: texto fijo bilingüe (existe ANTES de elegir idioma), no
# pasa por el búfer de menús. Cancelar/EOF = salir limpio sin ejecutar nada.
seleccionar_idioma(){
  local r=
  if [ "$UI" != consola ]; then
    case "$UI" in
      whiptail|dialog)
        r=$("$UI" --title "Idioma / Language" \
              --menu "Elige idioma / Choose language" 0 0 2 \
              1 Español 2 English 3>&1 1>&2 2>&3) \
          || exit 0;;
      zenity)
        r=$(zenity --title "Idioma / Language" \
              --text "Elige idioma / Choose language" --list \
              --column "Idioma" --hide-header "1) Español" "2) English") \
          || exit 0
        r=${r%%)*};;
      kdialog)
        r=$(kdialog --title "Idioma / Language" --menu \
              "Elige idioma / Choose language" 1 Español 2 English) \
          || exit 0;;
    esac
  else
    printf '=== Idioma / Language ===\n  1) Español\n  2) English\n' >&2
    printf 'Elige idioma / Choose language [1]: ' >&2
    IFS= read -r r || exit 0
  fi
  case "$r" in
    2|English|en) IDIOMA=en;;
    *) IDIOMA=es;;
  esac
  export AUDITOR_IDIOMA=$IDIOMA
  idioma_guardar "$IDIOMA" || true
  IDIOMA_EXPLICITO=1
}

alias_modo(){
  case "$1" in
    wps) printf 'wifi-wps-pin';;
    wps-scan) printf 'wifi-wps-scan';;
    monitor) printf 'wifi-monitor';;
    mac) printf 'wifi-mac';;
    vivo|escaneo-vivo) printf 'live-scan';;
    reset) printf 'wifi-reset';;
    conectar) printf 'wifi-conectar';;
    eventos|bitacora) printf 'eventos';;
    pmkid) printf 'wifi-pmkid';;
    deauth) printf 'wifi-deauth';;
    mitm) printf 'mitm-arp';;
    wpsplinter) printf 'wifi-wpsplinter';;
    probe) printf 'wpsplinter-probar';;
    escanear) printf 'wifi-escanear';;
    firmware) printf 'firmware-yara';;
    wep) printf 'wifi-wep';;
    wpa3) printf 'wifi-wpa3';;
    evil-twin) printf 'wifi-evil-twin';;
    enterprise) printf 'wifi-enterprise';;
    krack) printf 'wifi-krack';;
    pins) printf 'wps-pins';;
    ble) printf 'ble-recon';;
    sdr) printf 'sdr-check';;
    evil-capture) printf 'wifi-evil-capture';;
    php) printf 'php-audit';;
    cve|php2shell) printf 'php-cve';;
    node|node2shell|brotli) printf 'node2shell';;
    litellm) printf 'litellm-check';;
    jvm|java) printf 'java-audit';;
    sshole|asshole) printf 'sshole';;
    estatico) printf 'php-static';;
    owasp) printf 'web-owasp';;
    ssh) printf 'ssh-brute';;
    dni) printf 'dni-utils';;
    osint-url|url-osint) printf 'osint';;
    ftp) printf 'ftp-brute';;
    cred) printf 'cred-scan';;
    captura) printf 'captura-wifi';;
    *) printf '%s' "$1";;
  esac
}

es_modo_extra(){
  case "$(alias_modo "$1")" in
    web-login|web-sqli|web-basic|zip-conocido|pdf-permisos|wifi-wps-pin|wifi-pmkid|wifi-deauth|wifi-wps-scan|wifi-monitor|wifi-reset|wifi-conectar|wifi-mac|live-scan|wifi-escanear|wifi-wpsplinter|wpsplinter-probar|firmware-yara|wifi-wep|wifi-wpa3|wifi-evil-twin|wifi-evil-capture|wifi-enterprise|wifi-krack|wps-pins|ble-recon|sdr-check|php-audit|php-checklist|php-cve|php-static|web-owasp|node2shell|litellm-check|java-audit|sshole|mitm-arp|ssh-brute|ftp-brute|cred-scan|wasm|eventos) return 0;;
    captura-wifi|captura-wps|reaver-largo|mascara-larga|variantes|demo|test|cert-crack|dni-utils|osint) return 0;;
    *) return 1;;
  esac
}

uso(){
cat <<'EOF'
auditor_generico.sh — auditoría guiada de contraseñas (de lo simple a lo complejo)

Uso: auditor_generico.sh [opciones] [fichero]

Tipos (--tipo):
  cert-crack  certificados/claves cifradas por CLI: --ruta F
              --modo dictionary|brute-cpu|brute-gpu|brute-both
              (--wl ruta|all para diccionario; --dni-formato
              mayus|min|guion-mayus|guion-min para el espacio DNI;
              --juego 1-8 --longitud N para fuerza bruta genérica;
              --ultima-palabra X reanuda tras la última probada)
  dni-utils   utilidades DNI por CLI: --modo comprobar --dni 12345678Z
              (acepta 12345678Z/-Z/z/-z) o --modo aleatorio
              [--cantidad N]; alias corto: --modo dni
  osint       análisis de infraestructura de una URL (phishing/OSINT):
              --url 'https://…' [--privado directo|doh|tor] [--todo]
              [--max-saltos N] [--dry-run]; cadena de redirecciones con
              cabeceras (Server, X-ServerIndex, Via, cookies), certificado
              TLS, DNS/rDNS, RDAP de IPs (dueño/abuse) y del dominio
              (registrar, alta, caducidad), título y marcas de la página
              final; --todo añade ping y traceroute. --privado doh cifra las
              consultas DNS (Quad9); --privado tor saca HTTP y RDAP por Tor
              (el destino no ve tu IP; ping y traza se desactivan)
  archivo  fichero cifrado (rar/zip/7z/pdf/keepass, autodetecta)
  office   doc/xls/ppt y variantes office (docx/xlsx/pptx/odt...)
  wifi     captura .cap/.pcap/.hccapx o hash .22000
  hash     hash suelto (hex 16/32/40/64 o formato $...$)
  externo  formato no reconocido (p.ej. .xdf): usa un verificador externo
  auto     detección por extensión y magia (por defecto)
  web-login     intentos acotados contra login tipo WordPress (HTTPS o localhost)
  web-basic     intentos acotados contra autenticación HTTP Basic (HTTPS o localhost)
  web-sqli      comparación booleana de un formulario GET (sin extraer datos)
  zip-conocido  prueba de texto conocido contra ZipCrypto heredado
  pdf-permisos  restricciones PDF frente a contraseña de apertura
  wifi-wps-pin  observación WPS + hasta 5 pruebas PIN con Reaver
  wifi-pmkid    adquisición dirigida de PMKID con hcxdumptool
  wifi-deauth   inyección de desautenticación (aireplay-ng) para forzar el handshake
  wifi-wps-scan escaneo pasivo de objetivos WPS con wash (bloqueo +
                fabricante/modelo vía WPS o MAC, aviso si coincide con
                la lista pública de marcas citadas en WPSplinter)
  wifi-monitor  activa/desactiva modo monitor en una interfaz WiFi propia
                (en los modos WiFi de monitor, el menú acepta «retrasar» o
                «retrasar:<interfaz>» y la CLI «--interfaz retrasar»: el
                monitor se activa SOLO durante la prueba, en un ciclo
                desasado que lo desactiva y reconecta WiFi al terminar,
                aunque la prueba tumbe el propio SSH; tope
                AUDITOR_MON_DIFERIDO_MAXS s, logs en monitor_diferido/)
  --ui <consola|whiptail|dialog|zenity|kdialog> (o AUDITOR_UI=<ui>): menú
                guiado con diálogos nativos además de la terminal; los
                clones auditor_whiptail.sh / auditor_dialog.sh /
                auditor_zenity.sh / auditor_kdialog.sh arrancan cada UI
                (pensados para R36S con joystick o tablets Armbian)
  --idioma <es|en|preguntar> (o AUDITOR_IDIOMA=es|en): idioma de la
                interfaz; español por defecto. La primera vez que entras por
                el menú interactivo se pregunta y se guarda la preferencia en
                ~/.config/kit-auditoria-claves/idioma (--idioma preguntar la
                cambia cuando quieras). Colabora añadiendo i18n/<idioma>.json.
  wifi-mac      cambia/randomiza la MAC de la interfaz (--mac AA:..|random)
                o la restaura de fábrica (--restaurar)
  live-scan     escaneo vivo por emanación con watch+nmcli (sin monitor;
                Ctrl-C para salir); cae al escaneo clásico si faltan
  wifi-reset    reinicia la interfaz WiFi (link down/up + reconexión
                NetworkManager); con --con-driver llega al rebind del driver
                PCI, para tarjetas colgadas que no responden a un down/up
  wifi-conectar conecta a una red WiFi con nmcli (--ssid, --pass; sin --pass
                pregunta sin eco) y graba un guion .sh (modo 700) para
                reconectar a mano; si tu sesión va por esa interfaz, avisa
                de que SSH caerá y hay que reconectar (el guion ya está en
                disco antes de intentar la conexión)
  eventos       imprime el diario de eventos del kit (--lineas N, por defecto
                40): qué se lanzó, cuándo y qué pasó al reconectar, en disco
                con fsync — se lee tras un reinicio para el post-mortem
                (equivalente a airmon-ng start/stop; --listar para ver
                interfaces, --accion activar|desactivar, --forzar para
                tocar la interfaz de tu ruta por defecto)
  wifi-escanear escaneo del entorno y lista numerada de objetivos; deja el
                modo monitor activo (sólo wifi-monitor --accion desactivar
                lo quita)
  wifi-wpsplinter huella activa de WPSplinter (desbordamiento WPS en monitores
                Broadcom, Quentin Kaiser oct-2026): envía EAP fragmentados y
                clasifica el reensamblador del AP sin explotarlo
  wpsplinter-probar provocación acotada WPSplinter: fragmentos de continuación
                que desbordan el reensamblador y comprobación de salud del AP
                tras cada golpe. RIESGO REAL DE DoS (1-5 golpes)
  firmware-yara  triage YARA de firmwares de router (cualquier modelo y
                proveedor): extrae contenedores y aplica las reglas Broadcom
                WPS Monitor del toolkit de Quentin Kaiser
  wifi-wep      captura de IVs y crackeo WEP con aircrack-ng (red legada)
  wifi-wpa3     captura de SAE/EAPOL (WPA3) con hcxdumptool y conversión a
                formato 22000 para crackearla con el flujo normal
  wifi-evil-twin clon abierto del SSID con hostapd+dnsmasq: cuenta qué
                dispositivos se asocian solos (riesgo KARMA/evil twin)
  wifi-evil-capture evil twin capturamanos: clona ESSID+BSSID exactos con
                WPA2-PSK dummy, desautentica a los clientes del AP real y
                captura sus handshakes de reintento (ofrece crackear al
                terminar)
  wifi-enterprise detección de APs 802.1X (AUTH=MGT) y guía de eaphammer
  wifi-krack    comprobación lado cliente: versiones wpa_supplicant/hostapd
                vs KRACK y FragAttacks (el ataque activo es fuera de ámbito)
  wps-pins      PINes WPS por defecto de fabricante (wordlists/
                wps_pins_fabricante.txt) con Reaver, acotado por intentos
  ble-recon     descubrimiento Bluetooth/BLE acotado con bluetoothctl
  php-audit     huella de versión PHP + CVE-2026-109618/109619 del core
                (RCE sin autenticar, 5.4–8.5.11), phpinfo() expuesto y LFI
                por wrapper php://filter; imprime el checklist clásico
  php-checklist checklist de exploits clásicos de PHP (bugbase, hacktricks,
                gist de funciones de explotación, netsolutions) sin red
  php-cve       primitiva session.upload_progress de CVE-2026-109618/109619
                con el script de investigación Masriyan/php2shell
  node2shell    Node2Shell CVE-2026-111497: RCE por Brotli en Node.js
                (<22.23.4/24.22.1/26.12.1); comprobación o ataque acotado
  litellm-check LiteLLM 1.107.0: proxy comprometido (huella remota),
                entorno Python a fichero limpio o esta máquina (--sistema)
  java-audit   Java4Shell CVE-2026-114938: versiones JVM, CPU AVX-512,
                intrínseca Base64, JVM activas e indicios en el proyecto;
                auditoría local sin payload que pueda provocar DoS/RCE
  sshole        *sshole CVE-2026-123158: bypass de contraseña en sshd
                sobre musl/Alpine (contraseña de 257-1024 bytes en
                cuentas sin contraseña); local, remoto o explotación
                (third_party, MIT): passive=sonda inerte, --activo añade
                evasión de filtros + carrera; --sink-scan busca LFI
  php-static    análisis estático de código PHP (reglas de sumideros con
                entrada de red, inspirado en Vulny/vuln-scan/Cobra):
                RCE, LFI, deserialización, XSS, SQLi; fichero:línea
  web-owasp     barrido OWASP rápido (~20 peticiones): cabeceras, cookies,
                .git/.env, XSS reflejado, SQLi por error, open redirect,
                CRLF, TRACE, datos sensibles y XXE (--xml-url)
  sdr-check     comprobación de dongle RTL-SDR y utilidades rtl-sdr
  mitm-arp      envenenamiento ARP acotado (bettercap) en red propia o autorizada
  ssh-brute     intentos acotados de contraseña SSH con sshpass
  ftp-brute     intentos acotados de contraseña FTP con ftplib
  cred-scan     búsqueda de credenciales expuestas en ficheros (enmascarada)
  wasm          inventario estático de imports y exports
  captura-wifi  lanza run_captura_wifi.sh (captura dirigida; alias: captura)
  captura-wps   lanza run_captura_wifi_wps.sh (evidencia pasiva WPS)
  reaver-largo  lanza run_reaver_largo.sh (ataque WPS PIN prolongado)
  mascara-larga lanza run_mascara_larga.sh (máscaras largas reanudables)
  variantes     lanza generar_variantes.py (listas derivadas de semillas)
  demo          lanza demo_controles.py (demostración con datos ficticios)
  test          lanza los tests del kit (python3 -m unittest)

Niveles (--nivel): 1..5 o rango 1-3 (por defecto 1-3)
  1) probado inmediato          2) diccionarios comunes
  3) listas grandes + reglas    4) listas masivas, combinaciones
  5) máscaras y rainbow tables

Opciones:
  --modo NOMBRE                alias de --tipo con nombres cortos:
                               wps, wps-scan, pmkid, deauth, monitor, ssh, ftp,
                               cred, web-login, web-basic, web-sqli,
                               zip-conocido, pdf-permisos, wasm, jvm (o el
                               nombre largo completo)
  --tiempo N                   atajo según el modo: segundos para pmkid y
                               wps-scan; segundos bkcrack para zip-conocido;
                               minutos (--max-min) en objetivos offline
  --desde-trabajo NOMBRE  en auditorías offline, omite los trabajos del plan
              anteriores a NOMBRE (el punto que imprime el auditor al
              interrumpir con Ctrl-C); el trabajo nombrado sí se ejecuta
  --motor auto|hashcat|john    motor principal (por defecto auto; alias: --tool)
  --cpu N|auto                 limitar los motores a N núcleos de CPU con
                               taskset (por defecto auto = sin límite)
  --carga 1-4                  nivel de carga hashcat (-w; por defecto 4)
  --modo N                     modo hashcat para hash crudo (ej. 0, 1000)
  --formato NOMBRE             formato john si hay duda (auto por defecto)
  --dry-run                    plan sin motores/verificadores ni archivos nuevos
  --ampliar                    añade PIN cortos y variantes de listas propias
  --guardar-secretos           conserva contraseña, potfiles y logs locales
  --mostrar-secretos           imprime la contraseña hallada (útil sin
                               --guardar-secretos; el menú pregunta por ambas)
  --yes                        no pregunta: acepta los valores por defecto
  --sin-calibrar               no mide la velocidad (estimaciones aproximadas)
  --max-min N                  omite trabajos estimados en más de N minutos
  --wl A,B,...                 listas propias que sustituyen a los niveles 1 y 2
                               («@todos» = todas las de wordlists/)
  --externo-cmd 'CMD %F %P'    verificador externo para formato externo
                               (%P=candidato, %F=fichero; argumentos independientes)
  --rainbow-dir DIR            directorio con tablas .rt para rcrack
  --version                    versión del script
  --help                       esta ayuda

Ejemplos:
  auditor_generico.sh /ruta/este.rar
  auditor_generico.sh --nivel 1-5 --max-min 240 /ruta/documento.zip
  auditor_generico.sh --tipo externo --externo-cmd '/ruta/verificador.sh %P' fichero.xdf
  auditor_generico.sh --tipo hash --modo 0 --nivel 5 hash_md5.txt
  auditor_generico.sh --tipo web-login --url https://ejemplo.invalid/wp-login.php --usuario demo --dry-run
  auditor_generico.sh --modo pmkid --interfaz wlan0 --bssid 02:11:22:33:44:55 --canal 6 --tiempo 600 --dry-run
  auditor_generico.sh --modo ssh --host 192.168.1.50 --usuario ana --limite-intentos 200
  auditor_generico.sh --tipo zip-conocido ejemplos/extras/zipcrypto_demo.zip --entrada texto_conocido.txt --plano ejemplos/extras/texto_conocido.txt

Variables de entorno (opcional):
  AUDITOR_WORDLISTS        directorio con las wordlists (por defecto ./wordlists)
  AUDITOR_CERT_MAX         tope de intentos en certificados (por defecto
                           100000; 0 = sin límite). Se lee al arrancar: para
                           cambiarlo hay que relanzar el script, no hay forma
                           de modificar una tanda en marcha.
  AUDITOR_CERT_PAR         procesos de verificación en paralelo (por defecto nproc)
  AUDITOR_HASHCAT          ruta al binario de hashcat
  AUDITOR_JOHN             ruta al binario de john
  AUDITOR_RULES            directorio de reglas hashcat
  AUDITOR_RAINBOW          directorio con rcrack/rtgen
  AUDITOR_RAINBOW_TABLES   directorio con tablas .rt
  AUDITORIA_DIR            directorio de resultados (por defecto ~/auditoria_logs)
EOF
}

# --- UI (consola por defecto; whiptail/dialog/zenity/kdialog) --------------
# Los clones auditor_<ui>.sh arrancan el mismo guion con AUDITOR_UI=<ui>. El
# menú se sigue pintando en la terminal (el clon corre dentro de un emulador)
# y cada pregunta se resuelve ADEMÁS con un diálogo nativo navegable con
# flechas/joystick o con el teclado en pantalla (onboard): pensado para la
# R36S (sin teclado) y para auditar en tablet. En modo GUI el stdout se
# espeja a un búfer para que preguntar() reconozca el bloque de opciones
# recién impreso («  N) texto») y lo ofrezca como lista en vez de cajita.
UI="${AUDITOR_UI:-consola}"
AUDITOR_UI_BUF=""

ui_buf_cleanup(){
  [ -n "${AUDITOR_UI_BUF:-}" ] || return
  rm -f -- "$AUDITOR_UI_BUF" "${AUDITOR_UI_BUF}.pos" 2>/dev/null
}

ui_init(){
  case "$UI" in
    consola) return;;
    whiptail|dialog|zenity|kdialog);;
    *) err "UI desconocida: $UI (válida: consola|whiptail|dialog|zenity|kdialog)"; exit 2;;
  esac
  command -v "$UI" >/dev/null 2>&1 \
    || { err "la UI «$UI» no está instalada (instálala o usa --ui consola)"; exit 2; }
  AUDITOR_UI_BUF=$(mktemp "${TMPDIR:-/tmp}/auditor-ui.XXXXXX") \
    || { err "no se puede crear el búfer de menús"; exit 2; }
  trap ui_buf_cleanup EXIT
  exec > >(tee -a "$AUDITOR_UI_BUF")
  # muchos prompts (plan/prueba, paso, escaneo) imprimen su bloque por
  # stderr porque su stdout se captura con $( ): el stderr se espeja TAMBIÉN
  # al búfer para que esos bloques lleguen como listas seleccionables
  exec 2> >(tee -a "$AUDITOR_UI_BUF" >&2)
}

ui_preguntar(){
  local prompt=$1 def=${2:-} r pos=0 items="" tries=0 tag txt
  local posf="${AUDITOR_UI_BUF}.pos"
  if [ -n "$AUDITOR_UI_BUF" ]; then
    pos=$(cat "$posf" 2>/dev/null || echo 0)
    # el tee del espejo puede ir milésimas por detrás del guion: reintentos
    # breves antes de rendirse a la cajita de texto
    while :; do
      items=$(tail -c +$((pos + 1)) -- "$AUDITOR_UI_BUF" 2>/dev/null | awk '
        /^  [0-9]+\) / {
          l = substr($0, 3); t = l; sub(/\).*/, "", t)
          x = substr(l, length(t) + 3); gsub(/\t/, " ", x)
          print t "\t" x; next
        }
        /^    / { next }')
      if [ -n "$items" ] || [ $tries -ge 6 ]; then break; fi
      tries=$((tries + 1)); sleep 0.05
    done
    stat -c %s -- "$AUDITOR_UI_BUF" > "$posf" 2>/dev/null
    # el búfer no puede crecer sin límite (un reaver de horas volcando por
    # aquí): al consumir, se poda lo anterior a la posición leída
    if [ "$(stat -c %s -- "$AUDITOR_UI_BUF" 2>/dev/null || echo 0)" -gt 262144 ]; then
      tail -c +$((pos + 1)) -- "$AUDITOR_UI_BUF" > "${AUDITOR_UI_BUF}.poda" 2>/dev/null \
        && mv -f -- "${AUDITOR_UI_BUF}.poda" "$AUDITOR_UI_BUF" \
        && printf '0' > "$posf"
    fi
  fi
  if [ -n "$items" ]; then
    # pregunta de menú: el bloque de opciones recién impreso como lista
    local -a it=()
    while IFS=$'\t' read -r tag txt; do
      case "$UI" in
        zenity) it+=("$tag) $txt");;
        *) it+=("$tag" "$txt");;
      esac
    done <<< "$items"
    case "$UI" in
      whiptail|dialog)
        r=$("$UI" --title "Auditoría de red" --menu "$prompt" 0 0 12 \
            "${it[@]}" 3>&1 1>&2 2>&3) || { printf '0'; return 0; };;
      zenity)
        r=$(zenity --title "Auditoría de red" --text "$prompt" --list \
            --column "Opción" --hide-header --cancel-text "Volver" \
            "${it[@]}") || { printf '0'; return 0; }
        r=${r%%)*};;
      kdialog)
        r=$(kdialog --title "Auditoría de red" --menu "$prompt" \
            "${it[@]}") || { printf '0'; return 0; };;
    esac
    printf '%s' "$r"
    return 0
  fi
  case "$UI" in
    whiptail|dialog)
      r=$("$UI" --title "Auditoría de red" --inputbox "$prompt" 10 70 "$def" \
          3>&1 1>&2 2>&3) || { printf '%s' "$def"; return 141; };;
    zenity)
      r=$(zenity --title "Auditoría de red" --text "$prompt" --entry \
          --entry-text "$def") || { printf '%s' "$def"; return 141; };;
    kdialog)
      r=$(kdialog --title "Auditoría de red" --inputbox "$prompt" "$def") \
          || { printf '%s' "$def"; return 141; };;
  esac
  printf '%s' "${r:-$def}"
}

ui_preguntar_password(){
  # caja de contraseña (nunca eco); 141 al cancelar, como preguntar()
  local r
  case "$UI" in
    whiptail|dialog)
      r=$("$UI" --title "Auditoría de red" --passwordbox "$1" 10 70 \
          3>&1 1>&2 2>&3) || { printf ''; return 141; };;
    zenity)
      r=$(zenity --title "Auditoría de red" --text "$1" --entry --hide-text) \
          || { printf ''; return 141; };;
    kdialog)
      r=$(kdialog --title "Auditoría de red" --password "$1") \
          || { printf ''; return 141; };;
  esac
  printf '%s' "$r"
}

ui_confirmar(){
  case "$UI" in
    whiptail|dialog) "$UI" --title "Auditoría de red" --yesno "$1" 10 70;;
    zenity) zenity --title "Auditoría de red" --question --text "$1";;
    kdialog) kdialog --title "Auditoría de red" --yesno "$1";;
  esac
}

preguntar(){
  if [ "$SI" -eq 1 ]; then printf '%s' "$2"; return; fi
  if [ -e "$(sesion_condenada_file)" ]; then printf '%s' "${2:-}"; return 141; fi
  if [ "$UI" != consola ]; then ui_preguntar "$1" "${2:-}"; return; fi
  local r
  # EOF (Ctrl-D) imprime el defecto y devuelve 141: los bucles de validación
  # lo usan para no loopear infinitamente sobre una entrada muerta.
  read -r -p "$1 [$2]: " r || { printf '%s' "$2"; return 141; }
  printf '%s' "${r:-$2}"
}

preguntar_password(){
  # contraseña sin eco: read -rs en consola, caja de contraseña en GUI.
  # Cancelar/EOF devuelve 141 con salida vacía (el llamador decide).
  if [ "$SI" -eq 1 ]; then printf ''; return 0; fi
  if [ -e "$(sesion_condenada_file)" ]; then printf ''; return 141; fi
  if [ "$UI" != consola ]; then ui_preguntar_password "$1"; return; fi
  local r
  read -r -s -p "$1: " r || { printf ''; return 141; }
  printf '\n' >&2
  printf '%s' "$r"
}

navegar_capturas(){
  # lista numerada de capturas crackables bajo $1 (más recientes primero)
  local dir=$1 f i=1 sel
  local -a ficheros=()
  while IFS= read -r f; do ficheros+=("$f"); done < <(
    find "$dir" -type f \( -iname '*.cap' -o -iname '*.pcap' -o -iname '*.pcapng' \
      -o -iname '*.ivs' -o -iname '*.hccapx' -o -iname '*.22000' -o -iname '*.wpacc' \) \
      -printf '%T@\t%p\n' 2>/dev/null | sort -rn | cut -f2- | head -40)
  if [ "${#ficheros[@]}" -eq 0 ]; then err "no hay capturas bajo $dir"; return 1; fi
  printf 'Capturas en %s (más recientes primero):\n' "$dir" >&2
  for f in "${ficheros[@]}"; do printf '  %d) %s\n' "$i" "$f" >&2; i=$((i+1)); done
  sel=$(preguntar 'Número de captura' 1) || return 141
  if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "$i" ]; then
    err "número fuera de rango"; return 2
  fi
  printf '%s' "${ficheros[$((sel-1))]}"
}

preguntar_ruta(){
  # como preguntar(), pero responder «navegar» lista las capturas del
  # directorio del kit (~/capturas_wifi por defecto) y deja elegir una
  local r dir inicio=$HOME
  r=$(preguntar "$1 (ruta, o «navegar»)" "${2:-}") || return 141
  case "$r" in
    navegar|"navegar capturas"|Navegar)
      if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        inicio=$(getent passwd "$SUDO_USER" | cut -d: -f6)
      fi
      dir=$(preguntar 'Directorio a navegar' "$inicio/capturas_wifi")
      dir=$(ruta_guiada "$dir")
      navegar_capturas "$dir";;
    *) printf '%s' "$r";;
  esac
}

ruta_guiada(){
  local ruta=$1 inicio
  case "$ruta" in
    '~/'*)
      inicio=$HOME
      if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        inicio=$(getent passwd "$SUDO_USER" | cut -d: -f6)
      fi
      [ -n "$inicio" ] || { err "no se pudo localizar el directorio del usuario"; return 2; }
      printf '%s/%s' "${inicio%/}" "${ruta#\~/}";;
    *) printf '%s' "$ruta";;
  esac
}

confirmar(){
  if [ "$SI" -eq 1 ]; then return 0; fi
  if [ -e "$(sesion_condenada_file)" ]; then return 1; fi
  if [ "$UI" != consola ]; then ui_confirmar "$1"; return; fi
  local r
  read -r -p "$1 [s/N]: " r || r=""
  case "$r" in s|S|si|SI|Si|sí|Sí) return 0;; *) return 1;; esac
}

fmt_tiempo(){
  awk -v s="${1:-0}" 'BEGIN{
    if (s < 0) { print "?"; exit }
    if (s < 60) printf "%ds", s
    else if (s < 3600) printf "%dm%02ds", int(s/60), int(s%60)
    else if (s < 86400) printf "%dh%02dm", int(s/3600), int((s%3600)/60)
    else printf "%dd%02dh", int(s/86400), int((s%86400)/3600)
  }'
}

n_rules(){
  awk 'NF==0 || /^#/ {next} {c++} END{print c+0}' "$1"
}

keyspace(){
  local m=$1 k=1 i c
  for ((i=0;i<${#m};i++)); do
    c=${m:i:1}
    if [ "$c" = "?" ]; then
      i=$((i+1))
      c=${m:i:1}
      case "$c" in
        d) k=$((k*10));;
        l|u) k=$((k*26));;
        s) k=$((k*32));;
        a) k=$((k*95));;
        *) k=$((k*1));;
      esac
    fi
  done
  echo "$k"
}

ext_minuscula(){
  local b=${RUTA##*/}
  printf '%s' "${b##*.}" | tr 'A-Z' 'a-z'
}

magic(){
python3 - "$1" <<'PY'
import sys
p = sys.argv[1]
try:
    b = open(p, 'rb').read(8192)
except Exception:
    print('error'); sys.exit()
if b[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
    print('zip'); sys.exit()
if b[:5] == b'%PDF-':
    print('pdf'); sys.exit()
if b[:4] == b'Rar!':
    print('rar'); sys.exit()
if b[:6] == b'7z\xbc\xaf\x27\x1c':
    print('7z'); sys.exit()
if b[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
    print('office'); sys.exit()
if b[:4] == b'WPA*':
    print('wifi22000'); sys.exit()
if b[:6] == b'$WPAPSK' or b'WPAPSK' in b[:64]:
    print('wifi_john'); sys.exit()
if b[:4] == b'\x03\xd9\xa2\x9a':
    print('keepass'); sys.exit()
s = b.decode('latin1', 'replace').strip()
s = s.split()[0] if s.split() else s
if s and all(c in '0123456789abcdefABCDEF' for c in s) and len(s) in (16, 32, 40, 64):
    print('raw'); sys.exit()
if '$' in s:
    print('pre'); sys.exit()
print('desconocido')
PY
}

detectar_fmt(){
  local ext tipo
  ext=$(ext_minuscula)
  if [ "$TIPO_ARG" = externo ]; then FMT=externo; return; fi
  if [ "$TIPO_ARG" = wifi ]; then
    case "$ext" in
      22000) FMT=wifi22000;;
      16800|16801) FMT=wifi16800;;
      hccapx) FMT=wifi_hccapx;;
      *) FMT=wifi_cap;;
    esac
    return
  fi
  if [ "$TIPO_ARG" = hash ]; then
    tipo=$(magic "$RUTA")
    case "$tipo" in
      raw) FMT=raw;;
      pre) FMT=pre;;
      *) FMT=$tipo;;
    esac
    return
  fi
  case "$ext" in
    rar) FMT=rar; return;;
    zip) FMT=zip; return;;
    7z|7zip) FMT=7z; return;;
    pdf) FMT=pdf; return;;
    kdb|kdbx) FMT=keepass; return;;
    doc|xls|ppt|dot|xlsb|docx|xlsx|pptx|docm|xlsm|odt|ods|odp|rtf) FMT=office; return;;
    cap|pcap|pcapng|hccapx) FMT=wifi_cap; return;;
    22000) FMT=wifi22000; return;;
  esac
  tipo=$(magic "$RUTA")
  case "$tipo" in
    raw) FMT=raw;;
    pre) FMT=pre;;
    desconocido) FMT=externo;;
    *) FMT=$tipo;;
  esac
}

conv(){
  local out="$DIR/hash.raw"
  "$@" >"$out" 2>"$DIR/conversion.err"
  if ! grep -qE '[$:]' "$out"; then
    err "el conversor no produjo un hash válido"
    [ -s "$DIR/conversion.err" ] && sed -n '1,6p' "$DIR/conversion.err" >&2
    return 1
  fi
  awk 'index($0,"$") && substr($0,1,1)!="$" {sub(/^[^$]*/,"")} /[$:]/ {print}' "$out" >"$DIR/hash.hc"
  grep -E '[$:]' "$out" >"$DIR/hash.john"
  if [ ! -s "$DIR/hash.hc" ] || [ ! -s "$DIR/hash.john" ]; then
    err "conversión vacía tras limpiar etiquetas"
    return 1
  fi
  HASHHC="$DIR/hash.hc"
  HASHJOHN="$DIR/hash.john"
  return 0
}

convertir(){
  HASHHC=$RUTA
  HASHJOHN=$RUTA
  case "$FMT" in
    raw|pre) return 0;;
    rar) conv "$(john_tool rar2john)" "$RUTA" ;;
    zip) conv "$(john_tool zip2john)" "$RUTA" ;;
    7z)
      if perl -MCompress::Raw::Lzma -e1 2>/dev/null; then
        conv perl "$(john_tool 7z2john.pl)" "$RUTA"
      else
        PISTAS[7z]="falta libcompress-raw-lzma-perl (sudo apt-get install -y libcompress-raw-lzma-perl)"
        return 1
      fi;;
    pdf)
      if [ -x "$(john_tool pdf2john.pl)" ]; then
        conv perl "$(john_tool pdf2john.pl)" "$RUTA"
      else
        conv python3 "$(john_tool pdf2john.py)" "$RUTA"
      fi;;
    keepass) conv "$(john_tool keepass2john)" "$RUTA" ;;
    office)
      if python3 -c 'import olefile' 2>/dev/null; then
        conv python3 "$(john_tool office2john.py)" "$RUTA"
      else
        PISTAS[office]="falta olefile (sudo apt-get install -y python3-olefile)"
        return 1
      fi;;
    wifi_cap)
      if command -v hcxpcapngtool >/dev/null 2>&1; then
        if hcxpcapngtool -o "$DIR/hash.22000" "$RUTA" >/dev/null 2>&1 && [ -s "$DIR/hash.22000" ]; then
          FMT=wifi22000
          HASHHC="$DIR/hash.22000"
          HASHJOHN="$DIR/hash.22000"
          return 0
        fi
      fi
      PISTAS[wifi]="sin hcxtools: sólo se puede atacar con john (lento). sudo apt-get install -y aircrack-ng hcxtools"
      conv "$(john_tool wpapcap2john)" "$RUTA";;
    wifi22000) return 0;;
    wifi_hccapx)
      # hashcat 7 eliminó el modo 2500: el hccapx se convierte al formato wpapsk de john
      if [ -x "$(john_tool hccap2john)" ]; then
        conv "$(john_tool hccap2john)" "$RUTA" && FMT=wifi_john && return 0
      fi
      PISTAS[wifi]="para .hccapx sin john: conviértelo con hcxpcapngtool desde el .cap original"
      return 1;;
    wifi16800) return 0;;
    externo) return 0;;
    *)
      err "tipo no soportado: $FMT"
      return 1;;
  esac
}

identificar_modos(){
  timeout 240 "${CPU_PREFIX[@]}" "$HC" --identify "$HASHHC" 2>/dev/null \
    | awk -F'|' '/^ *[0-9]+ \|/{gsub(/ /,"",$1); if($1 ~ /^[0-9]+$/) print $1}'
}

probe_modo(){
  local out
  out=$(timeout 300 "${CPU_PREFIX[@]}" "$HC" -m "$1" "$HASHHC" -a 3 '?d' --potfile-path "$POT" --quiet 2>&1)
  if printf '%s' "$out" | grep -qiE 'No hashes loaded|Token length exception|Separator missing|unsupported|Token out of range|Error #'; then
    return 1
  fi
  return 0
}

elegir_modo(){
  MODO=""
  if [ -n "$MODO_ARG" ]; then MODO=$MODO_ARG; return 0; fi
  case "$FMT" in
    wifi22000) MODO=22000; return 0;;
    wifi16800) MODO=16800; return 0;;
  esac
  if [ "$FMT" = raw ]; then
    err "hash hexadecimal ambiguo: indica --modo (por ejemplo, 0=MD5, 100=SHA1, 1000=NTLM)"
    return 1
  fi
  local cands n m
  cands=$(identificar_modos)
  [ -z "$cands" ] && return 1
  n=$(printf '%s\n' "$cands" | grep -c .)
  if [ "$n" -eq 1 ]; then MODO=$cands; return 0; fi
  while read -r m; do
    [ -z "$m" ] && continue
    if probe_modo "$m"; then MODO=$m; return 0; fi
  done <<<"$cands"
  return 1
}

elegir_motor(){
  if [ "$FMT" = externo ]; then
    if [ -z "$EXT_CMD" ]; then err "tipo externo: falta --externo-cmd 'CMD %P'"; return 1; fi
    MOTOR=externo
    return 0
  fi
  # en wifi 22000/16800 john no puede leer el hash: no ofrecer la opción CPU
  if [ -z "$MOTOR_ARG" ] && [ -t 0 ] && [ -x "$HC" ] && [ -x "$JOHN" ] \
     && [ "$FMT" != wifi22000 ] && [ "$FMT" != wifi16800 ]; then
    # sin --motor explícito y en terminal: dejar elegir (GPU = hashcat HIP,
    # CPU = john; en esta máquina el john del kit es build OMP sin OpenCL)
    local em
    em=$(preguntar 'Motor: 1) GPU (hashcat) 2) CPU (john) 3) auto (GPU con repliegue a CPU)' 3) || em=3
    case "$em" in
      1) MOTOR_ARG=hashcat;;
      2) MOTOR_ARG=john;;
      *) MOTOR_ARG=;;
    esac
  fi
  case "$MOTOR_ARG" in
    hashcat|john) MOTOR=$MOTOR_ARG;;
    *) MOTOR=hashcat;;
  esac
  if [ "$MOTOR" = hashcat ] && [ ! -x "$HC" ]; then
    aviso "hashcat no encontrado en $HC"
    MOTOR=john
  fi
  if [ "$MOTOR" = hashcat ]; then
    if [ -z "$MODO" ]; then
      if ! elegir_modo; then
        [ "$FMT" = raw ] && return 1
        aviso "hashcat no reconoce este hash; se usará john"
        MOTOR=john
      fi
    fi
  fi
  if [ "$MOTOR" = john ]; then
    if [ ! -x "$JOHN" ]; then err "john no encontrado en $JOHN"; return 1; fi
    case "$FMT" in
      wifi22000|wifi16800)
        err "john no lee ese formato de wifi ($FMT); usa --motor hashcat"
        return 1;;
    esac
    if [ -z "$MODO" ] && [ -n "$MODO_ARG" ]; then MODO=$MODO_ARG; fi
  fi
  return 0
}

detectar_formato_john(){
  FMTJ=$FMTJ_ARG
  [ -n "$FMTJ" ] && return 0
  [ "$MOTOR" = john ] || return 0
  local out
  out=$(timeout 20 "${CPU_PREFIX[@]}" "$JOHN" --pot="$JPOT" --session="$DIR/ses_detect" --wordlist=/dev/null "$HASHJOHN" 2>&1)
  FMTJ=$(printf '%s\n' "$out" | sed -n 's/.*Loaded [0-9]\+ password hash\{1,2\} (\([^ ,]*\).*/\1/p' | head -1)
  return 0
}

calibrar_hashcat(){
  [ "$SIN_CAL" -eq 1 ] && { MEDIDA=0; return 0; }
  local k="hc_$1" val out med=0
  if [ -n "${TASA_CACHE[$k]:-}" ]; then
    TASA_HC=${TASA_CACHE[$k]%% *}
    MEDIDA=${TASA_CACHE[$k]##* }
    return 0
  fi
  out=$(timeout 300 "${CPU_PREFIX[@]}" "$HC" -b -w "$CARGA" -m "$1" 2>/dev/null)
  val=$(printf '%s\n' "$out" | awk '/Speed\.#/{for(i=1;i<=NF;i++){ if($i ~ /^[0-9]+\.?[0-9]*$/ && $(i+1) ~ /^(k|M|G)?H\/s$/){u=$(i+1); v=$i+0; if(u ~ /^k/) v=v*1000; else if(u ~ /^M/) v=v*1000000; else if(u ~ /^G/) v=v*1000000000; printf "%d", v; exit}}}')
  if [ -n "$val" ] && [ "$val" -gt 0 ]; then
    med=1
  else
    case "$1" in
      12500) val=21000;;
      *) val=10000;;
    esac
  fi
  TASA_CACHE[$k]="$val $med"
  TASA_HC=$val
  MEDIDA=$med
}

calibrar_john(){
  MEDIDA=0
  [ "$SIN_CAL" -eq 1 ] && return 0
  [ -n "$FMTJ" ] || return 0
  local out t
  out=$(timeout 240 "${CPU_PREFIX[@]}" "$JOHN" --test=2 --format="$FMTJ" 2>&1)
  t=$(printf '%s\n' "$out" | awk '
    {
      if (match($0, /[0-9]+(\.[0-9]+)?[ ]?[kKmMgG]?[ ]?[cp]\/s real/)) {
        s = substr($0, RSTART, RLENGTH)
        if (match(s, /[0-9]+(\.[0-9]+)?/)) num = substr(s, RSTART, RLENGTH) + 0
        else next
        if (s ~ /K/) num *= 1000
        else if (s ~ /M/) num *= 1000000
        else if (s ~ /G/) num *= 1000000000
        val = num
      }
    } END { if (val > 0) printf "%d", val; else print 0 }')
  if [ -n "$t" ] && [ "$t" -gt 0 ]; then
    TASA_JOHN=$t
    MEDIDA=1
  fi
  return 0
}

preparar_externo(){
  EXT_ARGV=()
  mapfile -d '' -t EXT_ARGV < <(python3 -c 'import shlex,sys; a=shlex.split(sys.argv[1]); sys.exit(2) if a.count("%P") != 1 or not a else sys.stdout.buffer.write(b"\0".join(x.encode() for x in a)+b"\0")' "$EXT_CMD")
  if [ ${#EXT_ARGV[@]} -eq 0 ]; then
    err "--externo-cmd requiere una orden válida con %P como argumento independiente"
    return 1
  fi
  local n=0 a
  for a in "${EXT_ARGV[@]}"; do [ "$a" = '%P' ] && n=$((n+1)); done
  [ "$n" -eq 1 ] || { err "--externo-cmd requiere un único %P"; return 1; }
}

ejecutar_externo(){
  local pw=$1 i
  local -a argv=("${EXT_ARGV[@]}")
  for i in "${!argv[@]}"; do
    [ "${argv[$i]}" = '%P' ] && argv[$i]=$pw
    [ "${argv[$i]}" = '%F' ] && argv[$i]=$RUTA
  done
  timeout 15 "${argv[@]}"
}

calibrar_externo(){
  # Un verificador puede tener efectos secundarios; no se invoca para calibrarlo.
  TASA_EXT=100
  MEDIDA=0
  return 0
}

tasa_de(){
  case "$1" in
    hashcat) echo "$TASA_HC";;
    john) echo "$TASA_JOHN";;
    externo) echo "$TASA_EXT";;
    rainbow) echo 40;;
    *) echo 10000;;
  esac
}

agregar_wl(){
  local nom=$1 cand=$2 wl=$3 regla=$4
  case "$MOTOR" in
    hashcat)
      local -a args=("$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 0 "$HASHHC" "$wl")
      [ -n "$regla" ] && args+=(-r "$RULES/$regla.rule")
      agregar_job "$nom" hashcat "$cand" "${args[@]}";;
    john)
      local -a args=("$JOHN" "--pot=$JPOT" "--session=$DIR/ses_$nom" "--wordlist=$wl")
      [ -n "$regla" ] && args+=(--rules)
      [ -n "$FMTJ" ] && args+=("--format=$FMTJ")
      args+=("$HASHJOHN")
      agregar_job "$nom" john "$cand" "${args[@]}";;
    externo)
      agregar_job "$nom" externo "$cand" "$wl";;
  esac
}

agregar_mascara(){
  local nom=$1 cand=$2 m=$3
  case "$MOTOR" in
    hashcat) agregar_job "$nom" hashcat "$cand" "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 3 "$HASHHC" "$m";;
    john)
      local -a args=("$JOHN" "--pot=$JPOT" "--session=$DIR/ses_$nom" "--mask=$m")
      [ -n "$FMTJ" ] && args+=("--format=$FMTJ")
      args+=("$HASHJOHN")
      agregar_job "$nom" john "$cand" "${args[@]}";;
  esac
}

agregar_job(){
  local idx=${#JOBS[@]} name="JOB_CMD_${#JOBS[@]}"
  JOBS+=("$1|$2|$3")
  shift 3
  declare -ag "$name=()"
  local -n args_ref="$name"
  args_ref=("$@")
}

wl_o(){
  local wl
  wl=$(buscar_wl "$1") || return 0
  printf '%s|%s\n' "$wl" "$2"
}

lista_nivel(){
  local w
  case $1 in
    1)
      if [ ${#WL_CUSTOM[@]} -gt 0 ]; then
        for w in "${WL_CUSTOM[@]}"; do printf '%s|\n' "$w"; done
      else
        wl_o custom.txt ""
        wl_o stupid-ones-in-production.txt ""
        wl_o unkown-azul.txt ""
        wl_o Spanish_Pwdb_top-150.txt ""
        wl_o lang-spanish.txt ""
      fi;;
    2)
      if [ ${#WL_CUSTOM[@]} -gt 0 ]; then
        for w in "${WL_CUSTOM[@]}"; do printf '%s|best66\n' "$w"; done
      else
        wl_o days.txt best66
        wl_o months.txt best66
        wl_o Most-Popular-Letter-Passes.txt ""
        wl_o scraped-JWT-secrets.txt ""
      fi;;
    3)
      wl_o Merriam-Webster-SCRABBLE-4thEdition.txt best66
      wl_o SCRABBLE-large.txt best66
      wl_o darkc0de.txt best66
      wl_o RAE_spanish_105582_words.txt best66
      wl_o moby-spanish.txt best66
      wl_o Spanish_common-usernames-and-passwords.txt "";;
    4)
      wl_o Pwdb_top-10000000.txt ""
      wl_o rockyou.txt ""
      wl_o rockyou.txt best66;;
  esac
}

preparar_variantes(){
  local -a semillas=("${WL_CUSTOM[@]}")
  local personalizada
  if [ ${#semillas[@]} -eq 0 ]; then
    personalizada=$(buscar_wl custom.txt || true)
    [ -n "$personalizada" ] && semillas=("$personalizada")
  fi
  if [ ${#semillas[@]} -eq 0 ]; then
    aviso "--ampliar: usa --wl o wordlists/custom.txt para las variantes; sólo se añadirán máscaras"
    return 0
  fi
  python3 "$SCRIPT_DIR/generar_variantes.py" --salida "$DIR" "${semillas[@]}" >/dev/null || {
    err "no se pudieron preparar las variantes"
    return 1
  }
}

planificar(){
  JOBS=()
  local nivel wl regla nombre cand lines rl wl_az wl_d wl_c
  for ((nivel=NIVEL_DE; nivel<=NIVEL_HA; nivel++)); do
    if [ "$nivel" -le 4 ]; then
      while IFS='|' read -r wl regla; do
        [ -z "$wl" ] && continue
        [ -f "$wl" ] || continue
        lines=$(wc -l < "$wl")
        rl=0
        if [ -n "$regla" ] && [ -f "$RULES/$regla.rule" ]; then
          rl=$(n_rules "$RULES/$regla.rule")
        else
          regla=
        fi
        if [ "$MOTOR" = externo ]; then
          regla=
          cand=$lines
        elif [ "$MOTOR" = john ]; then
          if [ -n "$regla" ]; then cand=$((lines*36)); else cand=$lines; fi
        else
          if [ -n "$regla" ] && [ "$rl" -gt 0 ]; then cand=$((lines*rl)); else cand=$lines; fi
        fi
        nombre="n${nivel}_$(basename "$wl" .txt)${regla:+_$regla}"
        nombre=$(printf '%s' "$nombre" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-48)
        agregar_wl "$nombre" "$cand" "$wl" "$regla"
      done < <(lista_nivel "$nivel")
    fi
    if [ "$AMPLIAR" -eq 1 ] && [ "$MOTOR" != externo ]; then
      if [ "$nivel" -eq 1 ]; then
        agregar_mascara n1_extra_pin_4d 10000 '?d?d?d?d'
      elif [ "$nivel" -eq 2 ]; then
        for nombre in casos anios sufijos_2d prefijos_2d uniones; do
          wl="$DIR/extra_${nombre}.txt"
          if [ -s "$wl" ]; then
            lines=$(wc -l < "$wl")
            agregar_wl "n2_extra_$nombre" "$lines" "$wl" ""
          fi
        done
        agregar_mascara n2_extra_pin_6d 1000000 '?d?d?d?d?d?d'
      fi
    fi
    if [ "$nivel" -eq 4 ] && [ "$MOTOR" = hashcat ]; then
      wl_az=$(buscar_wl unkown-azul.txt || true)
      wl_d=$(buscar_wl days.txt || true)
      wl_c=$(buscar_wl custom.txt || true)
      if [ -n "$wl_az" ] && [ -n "$wl_d" ]; then
        cand=$(($(wc -l < "$wl_az") * $(wc -l < "$wl_d")))
        agregar_job "n4_comb_azul_x_dias" hashcat "$cand" \
          "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 1 "$HASHHC" "$wl_az" "$wl_d"
      fi
      if [ -n "$wl_c" ]; then
        lines=$(wc -l < "$wl_c")
        agregar_job "n4_hibrido_custom_6digitos" hashcat "$((lines*1000000))" \
          "$HC" --restore-disable -w "$CARGA" -m "$MODO" --potfile-path "$POT" -a 6 "$HASHHC" "$wl_c" '?d?d?d?d?d?d'
      fi
    fi
    if [ "$nivel" -eq 5 ]; then
      local msk nom i=1
      for msk in '?d?d?d?d?d?d?d?d' '?d?d?d?d?l?l?l?l' '?l?l?l?l?l?l?d?d'; do
        if [ "$MOTOR" = externo ]; then continue; fi
        cand=$(keyspace "$msk")
        nom="n5_mascara_$(printf '%s' "$msk" | tr -c 'A-Za-z0-9' '_')"
        agregar_mascara "$nom" "$cand" "$msk"
        i=$((i+1))
      done
      if [ "$FMT" = raw ] && { [ "$MODO" = 0 ] || [ "$MODO" = 100 ]; }; then
        if ls "$RC_TAB"/*.rt >/dev/null 2>&1 && [ -x "$RC_BIN/rcrack" ]; then
          cand=0
          agregar_job "n5_rainbow_tablas" rainbow "$cand" "$RC_BIN/rcrack" "$RC_TAB"/*.rt -l "$HASHHC"
        fi
      fi
    fi
  done
}

imprimir_pistas(){
  local k
  [ ${#PISTAS[@]} -eq 0 ] && return 0
  printf '\nHerramientas opcionales que faltan:\n'
  for k in "${!PISTAS[@]}"; do printf '  - %s\n' "${PISTAS[$k]}"; done
  printf '\n'
}

mostrar_plan(){
  local i=1 idx=0 total=0 t nom mot cand visible
  printf '\nPlan de ataque (motor: %s%s) — nivel %s\n' "$MOTOR" "${MODO:+, modo $MODO}" "$NIVEL"
  printf '%-3s %-42s %-8s %14s %10s\n' '#' 'trabajo' 'motor' 'candidatos' 'tiempo'
  printf '%s\n' '-----------------------------------------------------------------------'
  for job in "${JOBS[@]}"; do
    if [ "${JOB_SKIP[$idx]:-0}" -eq 1 ]; then idx=$((idx+1)); continue; fi
    IFS='|' read -r nom mot cand <<<"$job"
    t=$(awk -v c="$cand" -v r="$(tasa_de "$mot")" 'BEGIN{ if(r<=0 || c<=0) print -1; else printf "%d", c/r }')
    if [ "$t" -lt 0 ]; then
      visible='?'
    else
      total=$((total+t))
      visible=$(fmt_tiempo "$t")
    fi
    printf '%-3s %-42s %-8s %14s %10s\n' "$i" "$nom" "$mot" "$cand" "$visible"
    i=$((i+1))
    idx=$((idx+1))
  done
  printf '%s\n' '-----------------------------------------------------------------------'
  printf 'Total estimado: %s' "$(fmt_tiempo "$total")"
  [ "$i" -eq 1 ] && printf ' (sin trabajos)'
  printf '\n'
  printf 'Estimación orientativa; los trabajos con tiempo ? no entran en el total.\n'
  if [ "$MOTOR" = hashcat ]; then
    if [ "$MEDIDA" -eq 1 ]; then
      printf 'Velocidad medida: %s H/s\n' "$TASA_HC"
    else
      printf 'Velocidad aproximada: %s H/s (medición omitida o fallida)\n' "$TASA_HC"
    fi
  fi
  if [ "$MOTOR" = john ]; then
    if [ "$MEDIDA" -eq 1 ]; then
      printf 'Velocidad medida (john): %s H/s\n' "$TASA_JOHN"
    else
      printf 'Velocidad aproximada (john): %s H/s\n' "$TASA_JOHN"
    fi
  fi
  [ "$DRY" -eq 1 ] && printf '(dry-run: no se ejecuta nada)\n'
  imprimir_pistas
  printf '\n'
}

tiempo_trabajo(){
  local cand=$1 mot=$2
  awk -v c="$cand" -v r="$(tasa_de "$mot")" 'BEGIN{ if(r<=0 || c<=0) print 0; else printf "%d", c/r }'
}

bucle_externo(){
  local wl=$1 pw
  while IFS= read -r pw; do
    [ -z "$pw" ] && continue
    if ejecutar_externo "$pw" >>"$DIR/externo.log" 2>&1; then
      printf '%s' "$pw" >"$PASSFILE.tmp"
      mv "$PASSFILE.tmp" "$PASSFILE"
      return 0
    fi
  done < "$wl"
  return 1
}

extraer_pass(){
  local tmp="$PASSFILE.tmp" line pass
  : > "$tmp"
  if [ "$MOTOR" = hashcat ] && [ -s "$POT" ] && [ -n "$MODO" ]; then
    line=$("$HC" -m "$MODO" "$HASHHC" --potfile-path "$POT" --show --outfile-format 2 2>/dev/null | head -1)
    [ -n "$line" ] && printf '%s' "$line" > "$tmp"
  fi
  if [ ! -s "$tmp" ] && [ -s "$JPOT" ]; then
    # El pot de john es "hash:contrasena"; la contrasena puede contener dos puntos,
    # así que se corta sólo en el primero (el hash nunca los lleva).
    python3 - "$JPOT" "$tmp" <<'PY'
import sys
ruta_pot, destino = sys.argv[1], sys.argv[2]
with open(ruta_pot, 'rb') as archivo:
    for linea in archivo:
        if b':' in linea:
            with open(destino, 'wb') as salida:
                salida.write(linea.split(b':', 1)[1].rstrip(b'\r\n'))
            sys.exit(0)
sys.exit(1)
PY
  fi
  if [ -s "$tmp" ]; then
    mv "$tmp" "$PASSFILE"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

extraer_rainbow_pass(){
  python3 - "$RUTA" "$DIR/n5_rainbow_tablas.log" "$PASSFILE.tmp" "$MODO" <<'PY'
import hashlib
import re
import sys

algoritmo = {'0': 'md5', '100': 'sha1'}.get(sys.argv[4])
if not algoritmo:
    sys.exit(1)
objetivo = open(sys.argv[1], encoding='ascii').read().strip().lower()
with open(sys.argv[2], encoding='utf-8', errors='replace') as registro:
    for linea in registro:
        match = re.fullmatch(r'plaintext of ([0-9a-fA-F]+) is (.*)\n?', linea)
        if not match or match.group(1).lower() != objetivo:
            continue
        candidato = match.group(2).rstrip('\r\n')
        if hashlib.new(algoritmo, candidato.encode()).hexdigest() == objetivo:
            with open(sys.argv[3], 'wb') as destino:
                destino.write(candidato.encode())
            sys.exit(0)
sys.exit(1)
PY
  if [ -s "$PASSFILE.tmp" ]; then
    mv "$PASSFILE.tmp" "$PASSFILE"
    return 0
  fi
  return 1
}

ejecutar(){
  local i=1 idx=0 nom mot cand
  for job in "${JOBS[@]}"; do
    if [ "${JOB_SKIP[$idx]:-0}" -eq 1 ]; then idx=$((idx+1)); continue; fi
    IFS='|' read -r nom mot cand <<<"$job"
    local -n args_ref="JOB_CMD_$idx"
    info "[$i/${#JOBS[@]}] $nom · $mot · ~$(fmt_tiempo "$(tiempo_trabajo "$cand" "$mot")")"
    case "$mot" in
      hashcat|john)
        "${CPU_PREFIX[@]}" "${args_ref[@]}" </dev/null >>"$DIR/$nom.log" 2>&1;;
      rainbow)
        (cd "$RC_BIN" && "${args_ref[@]}") >>"$DIR/$nom.log" 2>&1;;
      externo)
        bucle_externo "${args_ref[0]}" || true;;
    esac
    if [ "$mot" = rainbow ] && extraer_rainbow_pass; then
      FASE=$nom
      MOTOR=rainbow
      return 0
    fi
    if [ -s "$PASSFILE" ]; then FASE=$nom; return 0; fi
    if extraer_pass; then FASE=$nom; return 0; fi
    if [ "$INT" -eq 1 ]; then
      FASE_INTERRUMPIDA=$nom
      aviso "interrumpido por el usuario"
      break
    fi
    i=$((i+1))
    idx=$((idx+1))
  done
  return 1
}

verificar(){
  local p=$1 algoritmo=
  case "$FMT" in
    rar|zip|7z)
      if 7z t -p"$p" -y "$RUTA" >/dev/null 2>&1; then
        7z l -p"$p" -y "$RUTA" 2>/dev/null | awk '/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] / && $0 !~ /[0-9] files$/{c++} END{printf "    contenido verificado: %d ficheros\n", c+0}'
        return 0
      fi
      return 1;;
    pdf)
      pdfinfo -upw "$p" "$RUTA" >/dev/null 2>&1 && return 0
      return 1;;
    office)
      return 2;;
    externo)
      return 0;;
    raw)
      case "$MODO" in
        0) algoritmo=md5;; 100) algoritmo=sha1;; 1400) algoritmo=sha256;;
      esac
      if [ -z "$algoritmo" ]; then
        case "${FMTJ,,}" in
          raw-md5) algoritmo=md5;; raw-sha1) algoritmo=sha1;;
          raw-sha256) algoritmo=sha256;;
        esac
      fi
      [ -n "$algoritmo" ] || return 2
      python3 - "$RUTA" "$PASSFILE" "$algoritmo" <<'PY'
import hashlib
import sys

algoritmo = sys.argv[3]
objetivo = open(sys.argv[1], encoding='ascii').read().strip().lower()
candidato = open(sys.argv[2], 'rb').read()
sys.exit(0 if hashlib.new(algoritmo, candidato).hexdigest() == objetivo else 1)
PY
      return $?;;
    *)
      return 2;;
  esac
}

guardar_resultado(){
  local pass=$1 ver=$2 tmp fase_publica
  fase_publica=${FASE%%_*}
  case "$FASE" in n1_extra_*|n2_extra_*) fase_publica=$FASE;; esac
  tmp=$(mktemp "$DIR/.res.XXXXXX")
  {
    printf 'fecha=%s\n' "$(date -Is)"
    if [ "$GUARDAR_SECRETOS" -eq 1 ]; then
      printf 'objetivo=%s\n' "$RUTA"
      printf 'fase=%s\n' "$FASE"
    else
      printf 'objetivo=omitido\n'
      printf 'fase=%s\n' "$fase_publica"
    fi
    printf 'objetivo_id=%s\n' "$OBJ_ID"
    printf 'tipo=%s\n' "$FMT"
    printf 'motor=%s\n' "$MOTOR"
    printf 'modo=%s\n' "${MODO:-n/a}"
    if [ "$GUARDAR_SECRETOS" -eq 1 ]; then
      printf 'contrasena=%s\n' "$pass"
    else
      printf 'contrasena=omitida\n'
    fi
    printf 'verificacion=%s\n' "$ver"
  } > "$tmp"
  mv "$tmp" "$DIR/resultado.txt"
}

resumen_final(){
  local pass ver rc ver_txt fase_publica
  pass=$(cat "$PASSFILE")
  if [ -n "$pass" ]; then
    if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
      ok "CANDIDATO ENCONTRADO: $pass"
    else
      ok "CANDIDATO ENCONTRADO (oculto; usa --mostrar-secretos o --guardar-secretos; el menú lo pregunta)"
    fi
    fase_publica=${FASE%%_*}
    case "$FASE" in n1_extra_*|n2_extra_*) fase_publica=$FASE;; esac
    printf '    fase: %s · motor: %s\n' "$fase_publica" "$MOTOR"
    verificar "$pass"
    rc=$?
    case $rc in
      0) ver="ok"; ver_txt="verificación externa correcta";;
      1) ver="rechazado"; ver_txt="la verificación externa RECHAZA el candidato";;
      *) ver="motor"; ver_txt="coincidencia según el motor; sin verificación independiente";;
    esac
    printf '    %s\n' "$ver_txt"
    guardar_resultado "$pass" "$ver"
    printf '    trabajo: %s\n' "$DIR"
    [ "$rc" -eq 1 ] && return 2
    return 0
  fi
  err "no se encontró la contraseña con los niveles $NIVEL"
  printf '    trabajos ejecutados: %d\n' "${#JOBS[@]}"
  printf '    logs: %s\n' "$DIR"
  printf '    sugiere: --nivel 4-5, --max-min 0, o instalar herramientas opcionales\n'
  return 1
}

mostrar_equivalente(){
  printf '\nComando equivalente para repetir sin el menú:\n'
  printf '  '
  local a ocultar=0
  for a in "$@"; do
    if [ "$ocultar" -eq 1 ]; then printf '«contraseña» '; ocultar=0; continue; fi
    if [ "$a" = --pass ]; then printf '%s ' "$a"; ocultar=1; continue; fi
    case "$a" in
      *[!A-Za-z0-9._/:=@%+-]*) printf '%q ' "$a";;
      *) printf '%s ' "$a";;
    esac
  done
  printf '\n\n'
}

# --- objetivo en memoria -------------------------------------------------
# El objetivo elegido (BSSID/ESSID/canal) y la interfaz monitor activa se
# guardan en variables globales y se sincronizan con un fichero de estado
# para que sobrevivan a las rondas que corren en subshell. Lo borra todo
# "Desactivar modo monitor" en lo relativo a la interfaz; el objetivo se
# mantiene hasta elegir otro.
OBJ_BSSID=""
OBJ_ESSID=""
OBJ_CANAL=""
OBJ_MON=""
OBJ_FILE="${XDG_STATE_HOME:-$HOME/.local/state}/kit-auditoria-claves/objetivo.env"

guardar_objetivo(){
  mkdir -p -- "$(dirname -- "$OBJ_FILE")" 2>/dev/null || return 0
  { printf 'OBJ_BSSID=%q\n' "$OBJ_BSSID"
    printf 'OBJ_ESSID=%q\n' "$OBJ_ESSID"
    printf 'OBJ_CANAL=%q\n' "$OBJ_CANAL"
    printf 'OBJ_MON=%q\n' "$OBJ_MON"; } > "$OBJ_FILE" 2>/dev/null || true
}

cargar_objetivo(){
  # shellcheck disable=SC1090
  [ -f "$OBJ_FILE" ] && . "$OBJ_FILE" 2>/dev/null
  return 0
}

monitor_activo(){
  iw dev 2>/dev/null | awk '$1=="Interface"{n=$2} $1=="type" && $2=="monitor"{print n; exit}'
}

refrescar_monitor(){
  local m
  m=$(monitor_activo)
  if [ -n "$m" ] && [ "$m" != "$OBJ_MON" ]; then
    OBJ_MON=$m
    guardar_objetivo
  elif [ -z "$m" ] && [ -n "$OBJ_MON" ]; then
    OBJ_MON=""
    guardar_objetivo
  fi
}

mostrar_objetivo(){
  if [ -z "$OBJ_BSSID" ] && [ -z "$OBJ_ESSID" ]; then
    printf '    (sin objetivo: usa "Escanear y elegir")\n'
  else
    printf '    ESSID: %s · BSSID: %s · canal: %s\n' "${OBJ_ESSID:-?}" "${OBJ_BSSID:-?}" "${OBJ_CANAL:-?}"
  fi
  if [ -n "$OBJ_MON" ]; then
    printf '    monitor activo: %s\n' "$OBJ_MON"
  else
    printf '    monitor: desactivado\n'
  fi
}

escanear_diferido_reciente(){
  # imprime "<min>|<log>" si hay un escaneo diferido de menos de 10 min con
  # líneas AP: tras un escaneo diferido la red vuelve sola; al reconectar,
  # la lista guardada permite elegir objetivo sin reescanear (y sin volver
  # a tumbar el SSH)
  local dir f m
  dir=$(mon_diferido_dir)
  f=$(ls -t "$dir"/wifi-escanear_*.log 2>/dev/null | head -1)
  [ -n "$f" ] || return 1
  m=$(( ( $(date +%s) - $(stat -c %Y -- "$f" 2>/dev/null || echo 0) ) / 60 ))
  { [ "$m" -ge 0 ] && [ "$m" -lt 10 ]; } || return 1
  grep -q 'restaurado' "$f" || return 1
  grep -q '^AP ' "$f" || return 1
  printf '%s|%s' "$m" "$f"
}

escanear_ultima_lista(){
  # la última lista de APs guardada (diferida o clásica), sin límite de
  # edad: tras un ciclo diferido vuelves al menú sin objetivo elegido y
  # reescanear costaría otra caída de red; aquí se elige sin tocar hardware
  local dir f
  dir=$(mon_diferido_dir)
  while IFS= read -r f; do
    grep -q '^AP ' "$f" 2>/dev/null && { printf '%s' "$f"; return 0; }
  done < <(ls -t "$dir"/wifi-escanear_*.log 2>/dev/null)
  return 1
}

escanear_elegir(){
  # presenta la lista de APs (formato del módulo wifi-escanear) y guarda el
  # objetivo elegido en memoria
  local salida=$1 interfaz=$2 numero linea bssid canal resto
  while true; do
    printf '\nObjetivos vistos (por señal):\n'
    printf '%s\n' "$salida" | awk '$1=="AP"{printf "  %s) %s  BSSID %s  canal %s  %s dBm\n", $2, substr($0, index($0,$6)), $3, $4, $5}'
    numero=$(preguntar 'Número del objetivo (0 = no elegir)' '1')
    [ "$numero" = 0 ] && return 1
    linea=$(printf '%s\n' "$salida" | awk -v n="$numero" '$1=="AP" && $2==n {print; exit}')
    [ -n "$linea" ] || { err "número fuera de la lista"; continue; }
    bssid=$(printf '%s' "$linea" | awk '{print $3}')
    canal=$(printf '%s' "$linea" | awk '{print $4}')
    resto=$(printf '%s' "$linea" | awk '{out=""; for(i=6;i<=NF;i++) out=out (i>6?" ":"") $i; print out}')
    OBJ_BSSID=$bssid
    OBJ_CANAL=$canal
    OBJ_ESSID=$resto
    guardar_objetivo
    ok "objetivo en memoria: ESSID='$OBJ_ESSID' BSSID=$OBJ_BSSID canal=$OBJ_CANAL (monitor: ${OBJ_MON:-$interfaz})"
    return 0
  done
}

escanear_objetivo(){
  local interfaz por_defecto salida rc r guardado mon_fallido
  cargar_objetivo
  refrescar_monitor
  por_defecto=${OBJ_MON:-$(iw dev 2>/dev/null | awk '$1=="Interface"{print $2; exit}')}
  # ¿hay un escaneo diferido reciente? ofrecer la lista guardada antes de
  # volver a tocar el hardware
  if guardado=$(escanear_diferido_reciente); then
    if confirmar "hay un escaneo diferido de hace ${guardado%%|*} min en ${guardado#*|} (la red ya volvió): ¿usar su lista? (n = escanear de nuevo)"; then
      salida=$(grep '^AP ' "${guardado#*|}")
      refrescar_monitor
      escanear_elegir "$salida" "${OBJ_MON:-la guardada en el log}"
      return
    fi
  fi
  interfaz=$(preguntar_interfaz_wifi 'Interfaz WiFi para escanear' "$por_defecto")
  # la última lista guardada (diferida o clásica, sin límite de edad) también
  # vale aquí: reelegir objetivo no debería obligar a salir al menú de escaneo
  local ultima
  printf 'Modo de escaneo:\n  1) ahora (el monitor queda ACTIVO al terminar; si es tu interfaz de internet tu SSH caerá y no volverá hasta desactivarlo)\n  2) diferido (monitor solo durante el escaneo; la red vuelve sola: reconecta y vuelve aquí a usar la lista)\n' >&2
  if ultima=$(escanear_ultima_lista); then
    printf '  3) usar la última lista guardada (%s, %s AP sin reescanear)\n' \
      "$(date -r "$ultima" '+%d/%m %H:%M')" "$(grep -c '^AP ' -- "$ultima")" >&2
  fi
  printf '  0) cancelar\n' >&2
  r=$(preguntar "Escaneo (1/2${ultima:+/3}/0)" 1) || return 1
  case "$r" in
    3) [ -n "${ultima:-}" ] || { err "no hay ninguna lista guardada que reutilizar"; return 1; }
       refrescar_monitor
       escanear_elegir "$(grep '^AP ' -- "$ultima")" "${OBJ_MON:-la guardada en el log}"
       return;;
    2) if [ -n "$(monitor_activo)" ]; then
         err "la interfaz ya está en modo monitor: el diferido no puede armar el suyo; usa 1=ahora o desactiva el monitor antes"
         return 1
       fi
       lanzar_monitor_diferido wifi-escanear "$interfaz" \
         --interfaz "@retrasar@$interfaz" --forzar
       return 1;;
    1) ;;
    *) return 1;;
  esac
  local dir_guardado log_guardado
  dir_guardado=$(mon_diferido_dir)
  mkdir -p "$dir_guardado" 2>/dev/null
  log_guardado="$dir_guardado/wifi-escanear_clasico_$(date +%Y%m%d-%H%M%S)_$$_${RANDOM}.log"
  local -a orden=(python3 "$SCRIPT_DIR/extras_wifi.py" wifi-escanear --interfaz "$interfaz" --forzar
                  --guardar-en "$log_guardado")
  info "escaneando el entorno (unos 20 s; la lista se guarda cada 10 s y al interrumpir)..."
  salida=$("${orden[@]}" 2>&1)
  rc=$?
  printf '%s\n' "$salida"
  if [ $rc -ne 0 ]; then
    err "escaneo sin resultados"
    [ -s "$log_guardado" ] && info "lista parcial guardada en $log_guardado (reelegible con la opción 3)"
    # no dejar tirado al que audita por SSH: si el escaneo falló, el monitor
    # no sirve para nada y la red no va a volver sola
    if [ "$(id -u)" = 0 ] && mon_fallido=$(monitor_activo) && [ -n "$mon_fallido" ]; then
      aviso "desactivando el monitor para que la red vuelva (el escaneo falló)"
      python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor \
        --interfaz "$mon_fallido" --accion desactivar >/dev/null 2>&1
      refrescar_monitor
    fi
    return 1
  fi
  refrescar_monitor
  # la lista del escaneo se guarda para poder reelegir objetivo sin reescanear
  # (opción 4 del menú y opción 3 del propio escaneo; el log final pisa al
  # parcial que el módulo fue volcando cada 10 s en esta misma ruta)
  if printf '%s\n' "$salida" > "$log_guardado" 2>/dev/null; then
    info "lista guardada en $log_guardado (reelegible con la opción 4)"
  fi
  escanear_elegir "$salida" "$interfaz"
}

preguntar_bssid(){
  local r
  while true; do
    r=$(preguntar 'BSSID del AP autorizado (o "escanear" para elegir objetivo)' "$OBJ_BSSID") || {
      printf '%s' "$r"; return 0; }
    case "$r" in
      # 1>&2: si quien llama captura con $( ), la lista de APs acababa
      # siendo el valor del SSID/BSSID (y el usuario no veia los objetivos)
      escanear|ESCANEAR|E) escanear_objetivo 1>&2; continue;;
    esac
    if [[ "$r" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]; then
      OBJ_BSSID=$(printf '%s' "$r" | tr '[:lower:]' '[:upper:]')
      guardar_objetivo
      printf '%s' "$OBJ_BSSID"
      return 0
    fi
    err "BSSID inválido: usa AA:BB:CC:DD:EE:FF, deja vacío para reutilizar el objetivo en memoria o escribe 'escanear'"
  done
}

preguntar_ssid(){
  local r
  while true; do
    r=$(preguntar 'SSID de la red autorizada (o "escanear" para elegir objetivo)' "$OBJ_ESSID") || {
      printf '%s' "$r"; return 0; }
    case "$r" in
      # 1>&2: si quien llama captura con $( ), la lista de APs acababa
      # siendo el valor del SSID/BSSID (y el usuario no veia los objetivos)
      escanear|ESCANEAR|E) escanear_objetivo 1>&2; continue;;
    esac
    if [ -n "$r" ]; then
      OBJ_ESSID=$r
      guardar_objetivo
      printf '%s' "$r"
      return 0
    fi
    err "necesito un SSID, o escribe 'escanear' para elegir objetivo"
  done
}

preguntar_canal(){
  local r
  while true; do
    r=$(preguntar 'Canal del AP' "$OBJ_CANAL") || { printf '%s' "$r"; return 0; }
    if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le 233 ]; then
      OBJ_CANAL=$r
      guardar_objetivo
      printf '%s' "$r"
      return 0
    fi
    err "canal inválido (1..233); 'escanear' en el BSSID también lo rellena"
  done
}

preguntar_interfaz_wifi(){
  # lista numerada de interfaces WiFi; se responde con el número
  local -a ifaces=()
  local i r linea def
  while IFS= read -r linea; do
    [ -n "$linea" ] && ifaces+=("$linea")
  done < <(ls -d /sys/class/net/*/wireless 2>/dev/null \
           | sed 's|/sys/class/net/||;s|/wireless||')
  if [ "${#ifaces[@]}" -eq 0 ]; then
    err "no hay ninguna interfaz WiFi en /sys/class/net"; return 2
  fi
  def=$(ip -o route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  printf 'Interfaces WiFi:\n' >&2
  for ((i=0; i<${#ifaces[@]}; i++)); do
    local marca=""
    [ "${ifaces[$i]}" = "$def" ] && marca="  ← ruta por defecto"
    printf '  %d) %s%s\n' "$((i+1))" "${ifaces[$i]}" "$marca" >&2
  done
  local por_defecto=${2:-} i_def=1
  if [ -n "$por_defecto" ]; then
    for ((i=0; i<${#ifaces[@]}; i++)); do
      [ "${ifaces[$i]}" = "$por_defecto" ] && i_def=$((i+1))
    done
  fi
  r=$(preguntar "${1:-Interfaz} (número o nombre)" \
    "${por_defecto:-${OBJ_MON:-$i_def}}") || return 141
  if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le "${#ifaces[@]}" ]; then
    printf '%s' "${ifaces[$((r-1))]}"
  else
    printf '%s' "$r"
  fi
}

preguntar_interfaz_red(){
  # como preguntar_interfaz_wifi pero con TODAS las interfaces (el MITM
  # ARP también funciona por cable)
  local -a ifaces=()
  local i r linea def
  while IFS= read -r linea; do
    [ -n "$linea" ] && ifaces+=("$linea")
  done < <(ls /sys/class/net 2>/dev/null | grep -v '^lo$')
  if [ "${#ifaces[@]}" -eq 0 ]; then
    err "no hay interfaces de red"; return 2
  fi
  def=$(ip -o route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  printf 'Interfaces de red (el MITM ARP va por la gestionada, NO hace\n' >&2
  printf 'falta modo monitor; por cable también vale):\n' >&2
  for ((i=0; i<${#ifaces[@]}; i++)); do
    local marca=""
    [ "${ifaces[$i]}" = "$def" ] && marca="  ← ruta por defecto"
    [ -e "/sys/class/net/${ifaces[$i]}/wireless" ] && marca="$marca (wifi)"
    printf '  %d) %s%s\n' "$((i+1))" "${ifaces[$i]}" "$marca" >&2
  done
  local i_def=1
  for ((i=0; i<${#ifaces[@]}; i++)); do
    [ "${ifaces[$i]}" = "$def" ] && i_def=$((i+1))
  done
  r=$(preguntar "Interfaz (número o nombre)" "$i_def") || return 141
  if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -ge 1 ] && [ "$r" -le "${#ifaces[@]}" ]; then
    printf '%s' "${ifaces[$((r-1))]}"
  else
    printf '%s' "$r"
  fi
}

preguntar_fase_ataque(){
  # ultimo paso en modos de exploit: 0) comprobacion  1) ataque
  local r
  printf 'Último paso:\n  0) Comprobación (sin payloads malformados: solo exposición)\n  1) Ataque (payloads malformados acotados; PUEDE tumbar el servicio unos segundos)\n' >&2
  r=$(preguntar 'Paso' 0) || { printf '%s' "$r"; return 0; }
  case "$r" in
    0|comprobacion) printf comprobacion;;
    1|ataque) printf ataque;;
    *) err "paso desconocido: $r"; return 2;;
  esac
}

preguntar_accion(){
  # 1) plan  2) prueba — se aceptan también las palabras por compatibilidad
  local r
  printf 'Acción:\n  1) plan (ensayo: valida sin tocar el objetivo)\n  2) prueba (ejecuta de verdad)\n' >&2
  r=$(preguntar 'Acción' 1)
  # en EOF preguntar imprime el defecto (1) y devuelve 141: se tolera,
  # el plan es el camino seguro
  case "$r" in
    1|plan) printf plan;;
    2|prueba) printf prueba;;
    *) err "acción desconocida: $r"; return 2;;
  esac
}

activar_monitor_aqui(){
  # pone en modo monitor la interfaz WiFi por defecto y devuelve la monitora
  local base
  base=$(ip -o route show default 2>/dev/null \
         | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  if [ -z "$base" ] || [ ! -e "/sys/class/net/$base/wireless" ]; then
    base=$(ls -d /sys/class/net/*/wireless 2>/dev/null \
           | sed 's|/sys/class/net/||;s|/wireless||' | head -1)
  fi
  if [ -z "$base" ]; then
    err "no hay interfaz WiFi que activar"; return 2
  fi
  # 1>&2: el mensaje «wlpXmon en modo monitor. Úsala tal cual...» del
  # módulo iría a parar al $( ) del llamador y se pegaría a la interfaz
  if ! python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --interfaz "$base" \
       --accion activar --forzar 1>&2; then
    err "no se pudo activar el modo monitor (¿ejecutado sin sudo?)"
    return 2
  fi
  refrescar_monitor
  printf '%s' "${OBJ_MON:-$base}"
}

mon_base_por_defecto(){
  # interfaz WiFi sobre la que armar el monitor diferido, en orden:
  # AUDITOR_MON_BASE (tests/forzar) > base de la monitora en memoria >
  # ruta por defecto wireless > primera wireless. Con dos adaptadores el
  # usuario fuerza el bueno con «retrasar:<interfaz>».
  local b
  if [ -n "${AUDITOR_MON_BASE:-}" ]; then printf '%s' "$AUDITOR_MON_BASE"; return 0; fi
  if [ -n "$OBJ_MON" ]; then
    b=${OBJ_MON%mon}
    [ -e "/sys/class/net/$b/wireless" ] && { printf '%s' "$b"; return 0; }
  fi
  b=$(ip -o route show default 2>/dev/null \
      | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
  if [ -n "$b" ] && [ -e "/sys/class/net/$b/wireless" ]; then printf '%s' "$b"; return 0; fi
  b=$(ls -d /sys/class/net/*/wireless 2>/dev/null \
      | sed 's|/sys/class/net/||;s|/wireless||' | head -1)
  [ -n "$b" ] && { printf '%s' "$b"; return 0; }
  return 1
}

mon_retrasar_marcar(){
  # «retrasar» / «retrasar:<iface>» en preguntar_interfaz_mon: NO toca el
  # hardware; devuelve el centinela @retrasar@<base> y la prueba real lo
  # ejecutará en el ciclo desasado (activar -> prueba -> desactivar+reconectar)
  local r=$1 base=
  case "$r" in
    retrasar:*)
      base=${r#retrasar:}
      if [ ! -e "/sys/class/net/$base/wireless" ]; then
        err "«$base» no es una interfaz WiFi en /sys/class/net"; return 2
      fi
      ;;
    *)
      base=$(mon_base_por_defecto) \
        || { err "no hay interfaz WiFi base para el monitor diferido (usa «retrasar:<interfaz>»)"; return 2; }
      ;;
  esac
  if [ "$(monitor_activo)" = "$base" ]; then
    err "«$base» ya está en modo monitor: úsala por su nombre o desactívala antes de retrasar"
    return 2
  fi
  printf '@retrasar@%s' "$base"
}

mon_diferido_dir(){
  # logs del ciclo diferido: bajo AUDITORIA_DIR si existe; como root, la
  # casa del SUDO_USER (el ~ de root haría el log ilegible para el usuario)
  local base_dir="${AUDITORIA_DIR:-${AUDITOR_LOGS:-$HOME/auditoria_logs}}"
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ -z "${AUDITORIA_DIR:-}" ]; then
    local uh
    uh=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
    [ -n "$uh" ] && base_dir="$uh/auditoria_logs"
  fi
  printf '%s/monitor_diferido' "$base_dir"
}

eventos_log(){ printf '%s/eventos.log' "$(dirname -- "$(mon_diferido_dir)")"; }

evento(){
  # diario de eventos en disco (fsync lo hace python; aquí basta append):
  # tras una caída dura o un SSH perdido, el post-mortem se lee con
  # --tipo eventos incluso después de reiniciar la máquina
  local f
  f=$(eventos_log)
  mkdir -p -- "$(dirname -- "$f")" 2>/dev/null
  printf '%s pid=%s %s\n' "$(date '+%F %T')" "$$" "$*" >> "$f" 2>/dev/null || true
}

diferido_faltan_destino(){
  # ¿el tipo diferido exige destino y los argumentos no traen ni --bssid ni
  # --canal con valor? (wifi-escanear y el escaneo WPS pasivo no lo exigen)
  local tipo=$1; shift
  case "$tipo" in wifi-escanear|wifi-wps-scan) return 1;; esac
  local prev= v_bssid= v_canal= a
  for a in "$@"; do
    case "$prev" in
      --bssid) v_bssid=$a;;
      --canal) v_canal=$a;;
    esac
    prev=$a
  done
  [ -z "$v_bssid" ] && [ -z "$v_canal" ]
}

param_set(){
  # param_set <flag> <valor>: fija o reemplaza un parámetro en los
  # parametros[] de guia_extra (visible por ámbito dinámico de bash); si la
  # bandera no existe, la añade
  local flag=$1 valor=$2 k
  for k in "${!parametros[@]}"; do
    if [ "${parametros[$k]}" = "$flag" ]; then
      parametros[$((k+1))]="$valor"
      return
    fi
  done
  parametros+=("$flag" "$valor")
}

lanzar_monitor_diferido(){
  # ciclo activar -> prueba -> desactivar+reconectar en proceso DESASADO:
  # al activar el monitor sobre la interfaz que sostiene el SSH, la propia
  # sesión cae; setsid+nohup sobrevive y el trap EXIT del runner restaura
  # la gestionada y la reconexión aunque la prueba falle o se atragante
  # (tope duro AUDITOR_MON_DIFERIDO_MAXS, por defecto 24 h).
  local tipo=$1 base=$2; shift 2
  local -a args=("$@")
  local dir ts runner log rc=0
  local maxs="${AUDITOR_MON_DIFERIDO_MAXS:-86400}"
  # antes de tumbar la red, validar lo que el módulo exigirá después: un
  # ataque sin BSSID ni canal fallaría HABIENDO puesto el monitor (el SSH
  # caído y la red perdida para nada). El menú guiado ofrece rellenar el
  # destino antes de llegar aquí; la CLI pura se cancela sin tocar nada.
  if diferido_faltan_destino "$tipo" "${args[@]}"; then
    err "lanzamiento diferido cancelado: «$tipo» necesita --bssid o --canal (usa Escanear → elegir objetivo); no se ha tocado el monitor"
    return 2
  fi
  dir=$(mon_diferido_dir)
  mkdir -p "$dir" 2>/dev/null || { err "no se puede crear el directorio de logs $dir"; return 2; }
  # el runner lo ejecuta root: mktemp -d da directorio 0700 del ejecutor
  # (bajo sudo, de root) — un usuario no puede sustituir el script; el log,
  # nombre único (segundo+pid+aleatorio) y noclobber para no pisar/enlazarse
  local rundir
  rundir=$(mktemp -d 2>/dev/null) || { err "no se puede crear el directorio del runner"; return 2; }
  ts=$(date +%Y%m%d-%H%M%S)_$$_${RANDOM}
  runner="$rundir/${tipo}_${ts}.sh"
  log="$dir/${tipo}_${ts}.log"
  { printf '#!/usr/bin/env bash\nset -u\n'
    printf 'SCRIPT=%q\n' "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
    printf 'EXTRAS=%q\n' "$SCRIPT_DIR/extras_wifi.py"
    printf 'BASE=%q\nTIPO=%q\nSENTINELA=%q\nMAXS=%q\nPIDFILE=%q\nLOG=%q\n' "$base" "$tipo" "@retrasar@$base" "$maxs" "${log%.log}.pid" "$log"
    printf 'ARGS=(' ; printf '%q ' "${args[@]}"; printf ')\n'
    printf '%s\n' \
'if [ "${AUDITOR_MON_DIFERIDO:-}" != sync ]; then exec >>"$LOG" 2>&1 </dev/null; fi
echo $$ > "$PIDFILE" 2>/dev/null
echo "[diferido] $(date "+%F %T") activando modo monitor en $BASE"
if ! act=$(timeout 180 python3 "$EXTRAS" wifi-monitor --interfaz "$BASE" --accion activar --forzar); then
  printf "%s\n" "$act"
  echo "[diferido] ERROR: no se pudo activar el modo monitor"
  # airmon-ng check kill ya tumbó NetworkManager ANTES de fallar el start:
  # resucítalo y reconecta, o el equipo se queda sin red sin nada que restaurar
  echo "[diferido] reaseguro: intentando resucitar NetworkManager y reconectar $BASE"
  python3 "$EXTRAS" wifi-monitor --interfaz "$BASE" --accion desactivar || true
  rm -f -- "$PIDFILE"
  exit 2
fi
MON=$(printf "%s\n" "$act" | sed -n "s/^MONITOR=//p" | head -1)
[ -n "$MON" ] || MON=$(printf "%s\n" "$act" | awk "/en modo monitor/{print \$1; exit}")
if [ -z "$MON" ]; then
  echo "[diferido] AVISO: el módulo no devolvió la interfaz monitor; se restaurará la base a ciegas"
  MON="$BASE"
fi
restaurar(){
  echo "[diferido] $(date "+%F %T") desactivando monitor en $MON y reconectando WiFi"
  # limpieza segura DENTRO del trap: al ejecutarse, bash ya ha terminado de
  # leer el guion (borrarse a sí mismo antes de exit es una carrera)
  rm -f -- "$0" "$PIDFILE"
  rmdir -- "$(dirname -- "$0")" 2>/dev/null
  if python3 "$EXTRAS" wifi-monitor --interfaz "$MON" --accion desactivar; then
    echo "[diferido] $(date "+%F %T") restaurado: monitor desactivado y reconexión pedida a NetworkManager; prueba a reconectar el SSH"
  else
    echo "[diferido] AVISO: la restauración NO se verificó; usa wifi-reset o reconecta a mano"
    exit 3
  fi
}
trap restaurar EXIT
for i in "${!ARGS[@]}"; do
  [ "${ARGS[$i]}" = "$SENTINELA" ] && ARGS[$i]="$MON"
done
echo "[diferido] $(date "+%F %T") prueba: bash $SCRIPT --tipo $TIPO ${ARGS[*]} (tope ${MAXS}s)"
timeout -k 30 "$MAXS" bash "$SCRIPT" --tipo "$TIPO" "${ARGS[@]}"
rc=$?
echo "[diferido] $(date "+%F %T") prueba terminada (rc=$rc)"
exit $rc'
  } > "$runner" || { err "no se pudo escribir el runner $runner"; return 2; }
  if [ "${AUDITOR_MON_DIFERIDO:-}" = sync ]; then
    # modo tests/depuración: el ciclo corre en primer plano, sin desasarse
    bash "$runner"
    rc=$?
  else
    # validar el log ANTES de desasarse: si la apertura falla (noclobber ante
    # un enlace plantado, directorio ilegible), el padre debe decirlo ya, no
    # anunciar un lanzamiento que murió al redirigir
    if ! ( set -C; : >> "$log" ) 2>/dev/null; then
      err "no se puede crear el log $log (¿enlace o fichero existente?)"
      rm -f -- "$runner"; rmdir -- "$rundir" 2>/dev/null
      return 2
    fi
    # setsid NO escapa el cgroup de la sesión SSH: si systemd limpia la sesión
    # al morir el cliente (KillUserProcesses, o el final normal del login), se
    # lleva al runner por delante y el equipo se queda en monitor sin nadie
    # que restaure (así murió la Orange Pi). systemd-run lo lanza en el
    # manager (de sistema si eres root) y sobrevive a la limpieza.
    local lanzado=0
    if [ "${AUDITOR_MON_SYSTEMD:-1}" = 1 ] && command -v systemd-run >/dev/null 2>&1; then
      if systemd-run --quiet --collect --unit "auditor-diferido-$$-${RANDOM}" \
           --description="kit-auditoria monitor diferido ($tipo)" \
           --setenv=HOME="${HOME:-/root}" --setenv=SUDO_USER="${SUDO_USER:-}" \
           --setenv=PATH="$PATH" --setenv=AUDITORIA_DIR="${AUDITORIA_DIR:-}" \
           bash "$runner" >/dev/null 2>&1; then
        lanzado=1
      fi
    fi
    if [ "$lanzado" -eq 0 ]; then
      setsid nohup bash "$runner" >> "$log" 2>&1 < /dev/null &
    fi
    evento "ciclo diferido LANZADO tipo=$tipo base=$base systemd=$lanzado log=$log"
    aviso "monitor diferido: $base pasará a modo monitor SOLO durante la prueba y volverá a gestionada + reconexión al terminar"
    aviso "si tu SSH o tu internet van por $base, esta sesión caerá al activar: reconéctate cuando el log diga «restaurado»"
    if [ "$lanzado" -eq 1 ]; then
      info "ciclo lanzado como unidad systemd (sobrevive a la limpieza de esta sesión)"
    else
      info "ciclo lanzado en segundo plano (pid $!)"
    fi
    info "síguelo con: tail -f $log"
    # si esta sesión vive en la base que va a pasar a monitor, está condenada
    # a caer en segundos: salir del menú evita dejar prompts colgados y, sobre
    # todo, que el trap HUP entre en carrera con el runner (dos airmon-ng
    # concurrentes han dejado equipos sin red y sin dueño)
    if [ -t 0 ]; then
      local ruta_dev
      ruta_dev=$(ip -o route show default 2>/dev/null \
                 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      if [ -n "$ruta_dev" ] && [ "$ruta_dev" = "$base" ]; then
        aviso "tu sesión vive por $base: salgo del menú; la sesión caerá en segundos y la red volverá sola — reconecta cuando el log diga «restaurado»"
        if [ "${BASH_SUBSHELL:-0}" -gt 0 ]; then
          # dentro de $( ) el exit solo mataría el subshell (y el ataque
          # seguiría preguntando): dejo centinela para que el menú aborte
          : > "$(sesion_condenada_file)" 2>/dev/null
          return 0
        fi
        exit 0
      fi
    fi
  fi
  return $rc
}

preguntar_interfaz_mon(){
  local r def
  refrescar_monitor
  if [ -n "$OBJ_MON" ]; then
    def="$OBJ_MON"
    printf 'Interfaz monitor:\n  1) usar «%s»\n  2) activar (la pone en monitor ahora)\n  3) retrasar (monitor solo durante la prueba; la red vuelve sola)\n' "$def" >&2
    r=$(preguntar "$1 (1/2/3 o nombre de interfaz)" "$def")
  else
    def=wlan0mon
    printf 'Interfaz monitor — sin monitor activo:\n  1) usar «%s»\n  2) activar (la pone en monitor ahora)\n  3) retrasar (monitor solo durante la prueba; la red vuelve sola)\n' "$def" >&2
    r=$(preguntar "$1 — 1/2/3 o nombre de interfaz" "$def")
  fi
  case "$r" in
    1) r=$def;;
    2) r=activar;;
    3) r=retrasar;;
  esac
  case "$r" in
    activar) activar_monitor_aqui; return;;
    # el centinela @retrasar@<base> viaja dentro del valor devuelto porque
    # este prompt se captura siempre con $( ) y el subshell no puede
    # asignar variables del padre
    retrasar|retrasar:*) mon_retrasar_marcar "$r"; return;;
  esac
  printf '%s' "$r"
}

# --- menús ---------------------------------------------------------------
# Cada operación se ejecuta en un subshell (ningún exit suelta el menú) y
# al terminar se recarga el estado del objetivo y se VUELVE AL SUBMENÚ
# anterior, no al menú principal.

ejecutar_ronda(){
  ( OP_GUIA=$1 ronda_guiada )
  cargar_objetivo
  refrescar_monitor
  printf '\n'
}

menu_tarjeta_wifi(){
  local opcion
  while true; do
    printf '\n=== WiFi · Tarjeta de red ===\n'
    printf '  1) Listar interfaces WiFi y su modo\n  2) Activar modo monitor\n  3) Desactivar modo monitor\n  4) Reiniciar/resetear interfaz (down/up + NM; opcional rebind de driver)\n  5) Cambiar/randomizar/restaurar la MAC\n  6) Conectar a una red WiFi (manual; deja guion .sh de reconexión)\n  7) Ver diario de eventos del kit (post-mortem tras caídas)\n  0) Volver\n'
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 25;;
      2) ejecutar_ronda 26;;
      3) ejecutar_ronda 27;;
      4) ejecutar_ronda 42;;
      5) ejecutar_ronda 44;;
      6) ejecutar_ronda 52;;
      7) local f_ev; f_ev=$(eventos_log); [ -s "$f_ev" ] && tail -n 40 -- "$f_ev" || info "sin eventos registrados todavía ($f_ev)";;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_wifi(){
  local opcion
  while true; do
    printf '\n=== Auditoría WiFi ===\n'
    printf '  1) Tarjeta de red (interfaces, modo monitor)\n  2) Escaneo de objetivos\n  3) Ataque WPA\n  4) Ataque WPS\n  5) Otros ataques (WEP, WPA3, evil twin, 802.1X, KRACK, PINes, BLE, SDR)\n  0) Volver\n'
    mostrar_objetivo
    opcion=$(preguntar 'Bloque' 0)
    case "$opcion" in
      0) return 0;;
      1) menu_tarjeta_wifi;;
      2) menu_escaneo;;
      3) menu_wpa;;
      4) menu_wps;;
      5) menu_otros_ataques;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_otros_ataques(){
  local opcion
  while true; do
    printf '\n=== WiFi · Otros ataques ===\n'
    printf '  1) WEP: capturar IVs y crackear\n  2) WPA3-SAE: captura y conversión a 22000\n  3) Evil twin: clon abierto y conteo de asociaciones\n  4) Evil twin capturamanos: clonar BSSID, deauth y capturar handshakes\n  5) Enterprise: detectar APs 802.1X (MGT)\n  6) KRACK/FragAttacks: comprobación del cliente\n  7) WPS: PINes por defecto de fabricante\n  8) Bluetooth/BLE: descubrimiento\n  9) SDR: comprobación de hardware RTL-SDR\n  0) Volver\n'
    mostrar_objetivo
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 31;;
      2) ejecutar_ronda 32;;
      3) ejecutar_ronda 33;;
      4) ejecutar_ronda 39;;
      5) ejecutar_ronda 34;;
      6) ejecutar_ronda 35;;
      7) ejecutar_ronda 36;;
      8) ejecutar_ronda 37;;
      9) ejecutar_ronda 38;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_escaneo(){
  local opcion f_ultima
  while true; do
    printf '\n=== WiFi · Escaneo de objetivos ===\n'
    printf '  1) Escanear y elegir objetivo (deja el monitor activo)\n  2) Ver objetivo en memoria\n  3) Escaneo vivo por emanación (watch + nmcli, sin monitor; Ctrl-C sale)\n  4) Reelegir objetivo del último escaneo (lista guardada, sin reescanear)\n  0) Volver\n'
    mostrar_objetivo
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) escanear_objetivo;;
      2) mostrar_objetivo;;
      3) ejecutar_ronda 43;;
      4) if f_ultima=$(escanear_ultima_lista); then
           escanear_elegir "$(grep '^AP ' "$f_ultima")" "${OBJ_MON:-la guardada en el log}"
         else
           err "aún no hay ninguna lista de escaneo guardada: lanza primero un escaneo (1)"
         fi;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_wpa(){
  local opcion
  while true; do
    printf '\n=== WiFi · Ataque WPA ===\n'
    printf '  1) Analizar captura o hash WPA\n  2) Captura dirigida (con desautenticación)\n  3) Captura PMKID dirigida\n  4) Desautenticación\n  0) Volver\n'
    mostrar_objetivo
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 3;;
      2) ejecutar_ronda 19;;
      3) ejecutar_ronda 7;;
      4) ejecutar_ronda 13;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_wps(){
  local opcion
  while true; do
    printf '\n=== WiFi · Ataque WPS ===\n'
    printf '  1) Escaneo pasivo WPS (wash)\n  2) Evidencia pasiva WPS (pcap)\n  3) WPS PIN: prueba acotada (Reaver; admite Pixie Dust)\n  4) WPS PIN: prueba prolongada (Reaver)\n  5) WPSplinter: huella Broadcom (fingerprinter)\n  6) WPSplinter: provocación acotada (RIESGO DoS)\n  7) WPSplinter: YARA sobre firmware del router\n  0) Volver\n'
    mostrar_objetivo
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 14;;
      2) ejecutar_ronda 20;;
      3) ejecutar_ronda 6;;
      4) ejecutar_ronda 21;;
      5) ejecutar_ronda 28;;
      6) ejecutar_ronda 29;;
      7) ejecutar_ronda 30;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

# --- Certificados y claves cifradas: comprobar contraseña (v1.14.0) ---
CERT_MAX_INTENTOS=${AUDITOR_CERT_MAX:-100000}
[[ "$CERT_MAX_INTENTOS" =~ ^[0-9]+$ ]] || {
  aviso "AUDITOR_CERT_MAX='$AUDITOR_CERT_MAX' no es un entero; uso 100000 (0 = sin límite)"
  CERT_MAX_INTENTOS=100000; }
CERT_MSG=''

cert_desc_tipo(){
  case $1 in
    pkcs12) printf 'PKCS#12 (.p12 / .pfx)';;
    x509_pem) printf 'certificado X.509 en PEM';;
    x509_der) printf 'certificado X.509 en DER';;
    pkcs7) printf 'PKCS#7/CMS cifrado con contraseña';;
    pkcs7-plain) printf 'PKCS#7 (.p7b) sólo con certificados';;
    pemkey) printf 'clave privada cifrada en PEM';;
    pemkey-abierto) printf 'clave privada sin cifrar';;
    openssh) printf 'clave privada OpenSSH';;
    jks) printf 'Java KeyStore (.jks)';;
    *) printf '%s' "$1";;
  esac
}

cert_detectar(){
  # Adivina el formato real por cabecera y sondas OpenSSL (honesta: unknown si duda)
  local ruta=$1 cab s
  cab=$(head -c 15 "$ruta" | od -An -tx1 | tr -d ' \n')
  case "$cab" in
    feedfeed*) printf 'jks'; return 0;;
    6f70656e7373682d6b65792d7631*) printf 'openssh'; return 0;;
  esac
  if head -c 512 "$ruta" | grep -aq -- '-----BEGIN'; then
    if grep -aq 'BEGIN ENCRYPTED PRIVATE KEY\|Proc-Type: 4,ENCRYPTED' "$ruta"; then printf 'pemkey'
    elif grep -aq 'BEGIN PKCS7' "$ruta"; then
      if openssl pkcs7 -in "$ruta" -noout >/dev/null 2>&1; then printf 'pkcs7-plain'
      else printf 'pkcs7'; fi
    elif grep -aq 'BEGIN CMS' "$ruta"; then printf 'pkcs7'
    elif grep -aq 'BEGIN OPENSSH PRIVATE KEY' "$ruta"; then printf 'openssh'
    elif grep -aq 'PRIVATE KEY' "$ruta"; then printf 'pemkey-abierto'
    elif grep -aq 'BEGIN CERTIFICATE' "$ruta"; then printf 'x509_pem'
    else printf 'unknown'; fi
    return 0
  fi
  s=$(openssl pkcs12 -in "$ruta" -noout -passin pass: 2>&1)
  if [ $? -eq 0 ] || [[ "$s" = *'Mac verify error'* || "$s" = *unsupported* ]]; then
    printf 'pkcs12'; return 0
  fi
  if openssl x509 -in "$ruta" -inform DER -noout -passin pass: >/dev/null 2>&1; then printf 'x509_der'; return 0; fi
  if openssl pkcs7 -in "$ruta" -inform DER -noout >/dev/null 2>&1; then printf 'pkcs7-plain'; return 0; fi
  if openssl asn1parse -inform DER -in "$ruta" 2>/dev/null | head -6 | grep -q 'pkcs7-envelopedData'; then printf 'pkcs7'; return 0; fi
  printf 'unknown'
}

cert_openssh_cifrada(){
  # 0 si la clave OpenSSH (PEM o magic) trae cifrado != none
  python3 - "$1" <<'PY'
import base64, re, sys
raw = open(sys.argv[1], 'rb').read()
m = re.search(rb'-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END', raw, re.S)
if m:
    raw = base64.b64decode(b''.join(m.group(1).split()))
if not raw.startswith(b'openssh-key-v1\x00'):
    sys.exit(2)
i = len(b'openssh-key-v1\x00')
n = int.from_bytes(raw[i:i+4], 'big')
sys.exit(0 if raw[i+4:i+4+n] != b'none' else 1)
PY
}

cert_analizar(){
  # Veredictos honestos y dependencias antes de lanzar ningún método.
  # 0 = hay contraseña verificable; 1 = seguir de largo (ya explicado)
  local tipo=$1
  case $tipo in
    x509_pem|x509_der)
      aviso 'Un certificado X.509 es dato público: no lleva contraseña.'
      aviso 'La contraseña protege la CLAVE PRIVADA: usa «Clave privada cifrada» con su .key/.pem'
      return 1;;
    pkcs7-plain)
      aviso 'Este PKCS#7 sólo contiene certificados (el .p7b habitual): no lleva contraseña.'
      aviso 'Si esperabas un fichero cifrado (.p7m/CMS con destinatario de contraseña), comprueba el fichero'
      return 1;;
    pemkey-abierto)
      aviso 'La clave privada no está cifrada: no hay contraseña que comprobar'
      return 1;;
    unknown)
      err 'No reconozco el formato. Soportados: .p12/.pfx, .cer/.crt (PEM o DER), .p7b/.p7c/.p7m, claves PEM cifradas, claves OpenSSH y .jks'
      return 1;;
    jks)
      command -v keytool >/dev/null 2>&1 || { err 'La opción .jks requiere keytool (JDK)'; return 1; }
      aviso 'En .jks la contraseña viaja como argumento de keytool (visible en ps para otros usuarios locales)'
      ;;
    openssh)
      command -v ssh-keygen >/dev/null 2>&1 || { err 'La opción OpenSSH requiere ssh-keygen'; return 1; }
      cert_openssh_cifrada "$2"
      case $? in
        0) aviso 'En claves OpenSSH la passphrase viaja como argumento de ssh-keygen (visible en ps)';;
        1) aviso 'La clave OpenSSH no está cifrada: no hay contraseña que comprobar'; return 1;;
        *) err 'No es una clave OpenSSH válida'; return 1;;
      esac
      ;;
    pkcs7)
      aviso 'En CMS con destinatario de contraseña la contraseña viaja como argumento de openssl (visible en ps)'
      ;;
  esac
  return 0
}

cert_verificar(){
  # cert_verificar TIPO RUTA CLAVE → 0 coincide / 1 no coincide / 2 error (CERT_MSG)
  local tipo=$1 ruta=$2 clave=$3 s
  case $tipo in
    pkcs12)
      s=$(printf '%s\n' "$clave" | openssl pkcs12 -in "$ruta" -noout -passin stdin 2>&1)
      if [ $? -ne 0 ] && [[ "$s" = *unsupported* ]]; then
        s=$(printf '%s\n' "$clave" | openssl pkcs12 -legacy -in "$ruta" -noout -passin stdin 2>&1)
        [ $? -eq 0 ] && return 0
      fi
      [ -z "$s" ] && return 0
      if [[ "$s" = *'MAC is absent'* ]]; then CERT_MSG='sin-MAC'; return 2; fi
      if [[ "$s" = *'Mac verify error'* || "$s" = *'pkcs12 demac'* || "$s" = *'wrong password'* ]]; then return 1; fi
      CERT_MSG='formato'; return 2;;
    pemkey)
      printf '%s\n' "$clave" | openssl pkey -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      printf '%s\n' "$clave" | openssl rsa -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      printf '%s\n' "$clave" | openssl ec -in "$ruta" -noout -passin stdin >/dev/null 2>&1 && return 0
      return 1;;
    openssh)
      s=$(ssh-keygen -y -f "$ruta" -P "$clave" 2>&1) && return 0
      if [[ "$s" = *'incorrect passphrase'* ]]; then return 1; fi
      CERT_MSG='formato'; return 2;;
    jks)
      s=$(keytool -list -keystore "$ruta" -storepass "$clave" 2>&1)
      if [[ "$s" = *'password was incorrect'* ]]; then return 1; fi
      if [[ "$s" = *'Your keystore contains'* ]]; then return 0; fi
      CERT_MSG='formato'; return 2;;
    pkcs7)
      openssl cms -decrypt -in "$ruta" -pwri_password "$clave" >/dev/null 2>&1 && return 0
      openssl cms -decrypt -inform DER -in "$ruta" -pwri_password "$clave" >/dev/null 2>&1 && return 0
      return 1;;
    *) CERT_MSG='sin-password'; return 2;;
  esac
}

hint_reanudar(){
  # imprime el comando de continuación usando el punto que dejó el motor
  # (CERT_REANUDA lo rellena bucle_cert / los lanzadores GPU). En los
  # lanzadores GPU --max cota el ÍNDICE global (no los intentos de esta
  # tanda como en CPU): si el tope se agotó, repetir el mismo AUDITOR_CERT_MAX
  # sería un no-op y CERT_HINT_MAX=0 imprime el comando que sí avanza.
  [ -n "${CERT_REANUDA:-}" ] || return 0
  info "Continúa la búsqueda con: AUDITOR_CERT_MAX=${CERT_HINT_MAX-$CERT_MAX_INTENTOS} $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack $1 --ultima-palabra '$CERT_REANUDA'"
}

_decode_idx_bf(){
  # cs longitud candidato -> índice global 1-based (inverso del orden de
  # itertools.product); sale 1 si la palabra no pertenece al espacio
  python3 - "$1" "$2" "$3" <<'PY'
import sys
cs, n, w = sys.argv[1], int(sys.argv[2]), sys.argv[3]
idx = 0
for l in range(1, n + 1):
    if len(w) == l:
        val = 0
        for ch in w:
            j = cs.find(ch)
            if j < 0:
                sys.exit(1)
            val = val * len(cs) + j
        print(idx + val + 1)
        sys.exit(0)
    idx += len(cs) ** l
sys.exit(1)
PY
}

_juego_a_cs(){
  # «%s» obligatorio: el juego 8 contiene «%&» y printf lo tomaría como
  # especificador de formato (truncaba el juego y rompía la reanudación)
  case "${1:-}" in
    1) printf '%s' '0123456789';;
    2) printf '%s' 'abcdefghijklmnopqrstuvwxyz';;
    3) printf '%s' 'abcdefghijklmnopqrstuvwxyz0123456789';;
    4) printf '%s' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    5) printf '%s' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    6) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    7) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    8) printf '%s' 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~';;
    *) return 1;;
  esac
}

_cs_a_juego(){
  case "$1" in
    0123456789) printf '1';;
    abcdefghijklmnopqrstuvwxyz) printf '2';;
    abcdefghijklmnopqrstuvwxyz0123456789) printf '3';;
    ABCDEFGHIJKLMNOPQRSTUVWXYZ) printf '4';;
    ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789) printf '5';;
    abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ) printf '6';;
    abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789) printf '7';;
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~') printf '8';;
    *) printf '';;
  esac
}

_dni_desde(){
  # --ultima-palabra de un espacio DNI -> índice de reanudación (el del
  # candidato siguiente al probado; el índice global de un DNI es su número)
  local dig
  dig=$(printf '%s' "$1" | tr -cd '0-9')
  [[ "$dig" =~ ^[0-9]{1,8}$ ]] || return 1
  printf '%s' "$((10#$dig + 1))"
}

gen_dni(){
  # imprime candidatos DNI desde el índice $1 hasta $2 (exclusivo), en el
  # mismo orden que el kernel GPU (--dni): n -> %08d(n) + guion? + letra(n%23)
  python3 - "$1" "$2" "$3" <<'PY'
import os
import sys
desde, hasta, fmt = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
LET = "TRWAGMYFPDXBNJZSQVHLCKE"


def _emit(s):
    # el consumidor (cert_bucle) puede morir antes (hallazgo/Ctrl-C):
    # un BrokenPipe aquí no debe imprimir un traceback
    try:
        sys.stdout.write(s)
    except BrokenPipeError:
        os._exit(0)


def _gen():
    buf = []
    for i in range(desde, hasta):
        L = LET[i % 23]
        if fmt in (2, 4):
            L = L.lower()
        buf.append(f"{i:08d}" + ("-" if fmt >= 3 else "") + L)
        if len(buf) >= 8192:
            _emit("\n".join(buf) + "\n"); buf.clear()
    if buf:
        _emit("\n".join(buf) + "\n")


try:
    _gen()
except KeyboardInterrupt:
    # Ctrl-C: el auditor imprime el aviso y el punto de reanudación; aquí
    # solo evitar el traceback
    os._exit(130)
PY
}

_dni_fmt_num(){
  case "$1" in
    mayus) printf '1';; min) printf '2';;
    guion-mayus) printf '3';; guion-min) printf '4';;
    *) return 1;;
  esac
}

_dni_comprobar(){
  # Verifica la letra oficial (tabla TRWAGMYFPDXBNJZSQVHLCKE sobre n%23) de
  # los cuatro formatos admitidos: 12345678Z, 12345678-Z, 12345678z,
  # 12345678-z. Imprime el veredicto; sale 0 válido / 1 letra incorrecta /
  # 2 formato no reconocido.
  python3 - "$1" <<'PY'
import re
import sys
v = sys.argv[1].strip()
m = re.fullmatch(r"(\d{8})-?([A-Za-z])", v)
if not m:
    print("formato no reconocido: se espera 12345678Z, 12345678-Z, "
          "12345678z o 12345678-z")
    sys.exit(2)
num, letra = m.group(1), m.group(2).upper()
ok = "TRWAGMYFPDXBNJZSQVHLCKE"[int(num) % 23]
if letra == ok:
    print(f"DNI válido: la letra oficial de {num} es {ok}")
    sys.exit(0)
print(f"DNI NO válido: a {num} le corresponde {ok}, no {letra}")
sys.exit(1)
PY
}

_dni_aleatorio(){
  # $1 DNIs aleatorios (0..99 999 999, ocho dígitos con ceros a la
  # izquierda + letra oficial); secrets, no random: sin semilla predecible
  python3 - "${1:-1}" <<'PY'
import secrets
import sys
LET = "TRWAGMYFPDXBNJZSQVHLCKE"
for _ in range(int(sys.argv[1])):
    n = secrets.randbelow(10**8)
    print(f"{n:08d}{LET[n % 23]}")
PY
}

bucle_cert_gpu_wl(){
  # Diccionario por GPU (sólo PKCS#12 compatible): el binario lee las líneas
  # (--wl ruta o «-» = stdin), salta --desde y reporta el índice de línea,
  # comparable con la ruta CPU. Deja CERT_REANUDA como bucle_cert.
  local ruta=$1 wl=$2 desde=${3:-0} bin rf rc
  bin=$(bin_gpu) || return 2
  CERT_REANUDA= CERT_HINT_MAX=
  rf=$(mktemp)
  if [ "$wl" = - ]; then
    CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" --wl - \
        --max "$CERT_MAX_INTENTOS" --desde "$desde"
  else
    CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" --wl "$wl" \
        --max "$CERT_MAX_INTENTOS" --desde "$desde"
  fi
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  # rc==1 con tope = el índice llegó a la cota (una interrupción sale con
  # señal, no con 1): reanudar con el mismo tope sería un rango vacío
  [ "$rc" = 1 ] && [ "$CERT_MAX_INTENTOS" != 0 ] && CERT_HINT_MAX=0 || CERT_HINT_MAX=
  return $rc
}

bucle_cert(){
  # Delegado a cert_bucle.py: CPU en paralelo (ningún motor tiene kernel GPU
  # para PKCS#12/JKS/OpenSSH/PKCS#7; el cuello es el arranque de proceso).
  # El driver imprime sus mensajes por stderr y devuelve 0 hallada / 1 agotada / 2 error
  # $3 = desplazamiento de índice global (reanudación / modo híbrido); deja
  # en CERT_REANUDA la última palabra probada si el motor se quedó sin éxito.
  local tipo=$1 ruta=$2 desde=${3:-0} clave rc rf
  CERT_REANUDA= CERT_HINT_MAX=
  rf=$(mktemp)
  clave=$(CERT_RESUME_FILE="$rf" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo "$tipo" --ruta "$ruta" \
          --max "$CERT_MAX_INTENTOS" --desde "$desde" --par "${AUDITOR_CERT_PAR:-$(nproc)}")
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  unset clave
  return $rc
}

preguntar_wordlist(){
  # Ruta de wordlist; responder «listar» muestra las del kit (WL_DIR) y elige
  # por número; la última opción (o responder «todos») usa TODAS las del kit
  # y devuelve el centinela @todos, que cada consumidor sabe expandir.
  local r f i=1 sel rc=0
  local -a wls=()
  r=$(preguntar 'Ruta de la wordlist (o «listar» para ver las del kit)' '') || return 141
  case "$r" in
    @todos|todos|TODOS|Todos)
      printf '@todos';;
    listar|Lista|lista|LISTAR)
      while IFS= read -r f; do wls+=("$f"); done < <(
        find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
      if [ "${#wls[@]}" -eq 0 ]; then err "no hay wordlists en $WL_DIR"; return 2; fi
      printf 'Wordlists en %s:\n' "$WL_DIR" >&2
      for f in "${wls[@]}"; do
        printf '  %d) %s (%s líneas)\n' "$i" "$f" "$(wc -l < "$WL_DIR/$f" 2>/dev/null || echo '?')" >&2
        i=$((i+1))
      done
      printf '  %d) Usar todos los diccionarios\n' "$i" >&2
      sel=$(preguntar 'Número de wordlist' 1) || return 141
      if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "$i" ]; then
        err 'número fuera de rango'; return 2
      fi
      if [ "$sel" = "$i" ]; then printf '@todos'
      else printf '%s' "$WL_DIR/${wls[$((sel-1))]}"; fi;;
    *)
      r=$(ruta_guiada "$r") || return 2
      printf '%s' "$r";;
  esac
}

probar_clave_manual(){
  local tipo=$1 ruta=$2 clave estado
  if [ ! -t 0 ]; then
    err 'Introduce la contraseña desde un terminal interactivo'
    return 0
  fi
  IFS= read -r -s -p 'Contraseña (se comprueba al dar Intro): ' clave
  estado=$?
  printf '\n' >&2
  [ "$estado" -eq 0 ] || return 0
  cert_verificar "$tipo" "$ruta" "$clave"; estado=$?
  unset clave
  case $estado in
    0) ok 'La contraseña coincide';;
    1) aviso 'La contraseña no coincide o el archivo está dañado';;
    2) if [ "$CERT_MSG" = 'sin-MAC' ]; then
         aviso 'El archivo no contiene un código de integridad (MAC) para verificar la contraseña'
       else
         err 'No se pudo verificar: revisa el formato y la compatibilidad de OpenSSL'
       fi;;
  esac
}

probar_clave_diccionario(){
  # $3 = wordlist ya elegida (CLI; vacío → preguntar), $4 = --ultima-palabra,
  # $5 = motor (cpu|gpu; vacío = preguntar en terminal si hay GPU y el
  # fichero es PKCS#12, con CPU por defecto)
  local tipo=$1 ruta=$2 wl=${3:-} ultima=${4:-} motor=${5:-} rc=0 f j k desde
  if [ -z "$wl" ]; then
    wl=$(preguntar_wordlist) || rc=$?
    [ "$rc" -eq 0 ] || return 0
  fi
  if [ -z "$motor" ] && [ "$tipo" = pkcs12 ] && [ -t 0 ] \
     && [ -n "$(bin_gpu 2>/dev/null)" ]; then
    local mp
    mp=$(preguntar 'Motor: 1) CPU 2) GPU (PKCS#12)' 1) || mp=1
    [ "$mp" = 2 ] && motor=gpu || motor=cpu
  fi
  if [ "$motor" = gpu ]; then
    local bing
    bing=$(bin_gpu) || { err 'motor GPU no disponible'; return 2; }
    "$bing" --ruta "$ruta" --comprobar >/dev/null 2>&1 || {
      err 'este fichero no es compatible con la GPU (PBMAC1, sin MAC u otro digest); usa el motor CPU'
      return 2; }
  fi
  local motor_flag=
  [ "$motor" = gpu ] && motor_flag=' --motor gpu'
  if [ "$wl" = "@todos" ]; then
    local -a todas=()
    while IFS= read -r f; do todas+=("$WL_DIR/$f"); done < <(
      find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
    if [ "${#todas[@]}" -eq 0 ]; then err "no hay wordlists en $WL_DIR"; return 0; fi
    j=0; k=0; desde=0
    if [ -n "$ultima" ]; then
      for ((j=0; j<${#todas[@]}; j++)); do
        k=$(grep -n -F -x -m1 -- "$ultima" "${todas[$j]}" 2>/dev/null | cut -d: -f1)
        [ -n "$k" ] && break
      done
      if [ "$j" -ge "${#todas[@]}" ]; then
        err 'la última palabra no está en ninguna lista; no se puede reanudar'
        return 2
      fi
      desde=0
      for ((f=0; f<j; f++)); do desde=$((desde + $(wc -l < "${todas[$f]}"))); done
      desde=$((desde + k))
      info "Reanudando tras la lista $((j+1))/${#todas[@]} línea $k (índice global $desde)"
    fi
    info "Diccionario contra $(basename -- "$ruta"): ${#todas[@]} listas concatenadas de $WL_DIR · límite $CERT_MAX_INTENTOS intentos"
    # sustitución de procesos: si bucle_cert halla pronto, el cat muere por
    # SIGPIPE sin contaminar el código de salida (pipefail)
    if [ "$motor" = gpu ]; then
      bucle_cert_gpu_wl "$ruta" - "$desde" < <(
        if [ "$desde" -gt 0 ]; then tail -n +"$((k+1))" -- "${todas[$j]}"
        else cat -- "${todas[0]}"; fi
        for ((f=j+1; f<${#todas[@]}; f++)); do cat -- "${todas[$f]}"; done)
    else
      bucle_cert "$tipo" "$ruta" "$desde" < <(
        if [ "$desde" -gt 0 ]; then tail -n +"$((k+1))" -- "${todas[$j]}"
        else cat -- "${todas[0]}"; fi
        for ((f=j+1; f<${#todas[@]}; f++)); do cat -- "${todas[$f]}"; done)
    fi
    rc=$?
    [ "$rc" != 0 ] && hint_reanudar "--modo dictionary --ruta '$ruta' --wl all$motor_flag"
    return $rc
  fi
  [[ "$wl" = /* ]] || wl="$PWD/$wl"
  if [ ! -f "$wl" ] || [ ! -r "$wl" ]; then
    err 'La wordlist no existe o no se puede leer'
    return 0
  fi
  desde=0
  if [ -n "$ultima" ]; then
    desde=$(grep -n -F -x -m1 -- "$ultima" "$wl" | cut -d: -f1)
    [ -n "$desde" ] || { err 'la última palabra no está en la wordlist; no se puede reanudar'; return 2; }
    info "Reanudando tras la línea $desde de $(basename -- "$wl")"
  fi
  info "Diccionario contra $(basename -- "$ruta"): límite $CERT_MAX_INTENTOS intentos"
  if [ "$motor" = gpu ]; then
    # el binario salta las líneas él mismo (--desde), mismo índice de línea
    bucle_cert_gpu_wl "$ruta" "$wl" "$desde"
  elif [ "$desde" -gt 0 ]; then
    bucle_cert "$tipo" "$ruta" "$desde" < <(tail -n +"$((desde+1))" -- "$wl")
  else
    bucle_cert "$tipo" "$ruta" 0 < "$wl"
  fi
  rc=$?
  [ "$rc" != 0 ] && hint_reanudar "--modo dictionary --ruta '$ruta' --wl '$wl'$motor_flag"
  return $rc
}

preguntar_juego_bruta(){
  # define CS_BF y LONG_BF (compartido por fuerza bruta CPU y GPU)
  local conjunto
  printf 'Juegos de caracteres (fuerza bruta acotada):\n  1) dígitos (0-9)\n  2) minúsculas (a-z)\n  3) minúsculas + dígitos\n  4) mayúsculas (A-Z)\n  5) mayúsculas + dígitos\n  6) mayúsculas + minúsculas\n  7) mayúsculas + minúsculas + dígitos\n  8) mayúsculas + minúsculas + dígitos + símbolos\n'
  conjunto=$(preguntar 'Juego' 2) || return 1
  case $conjunto in
    1) CS_BF='0123456789';;
    2) CS_BF='abcdefghijklmnopqrstuvwxyz';;
    3) CS_BF='abcdefghijklmnopqrstuvwxyz0123456789';;
    4) CS_BF='ABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    5) CS_BF='ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    6) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';;
    7) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';;
    8) CS_BF='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !"#$%&()*+,-./:;<=>?@[]^_{|}~';;
    *) err 'juego desconocido'; return 1;;
  esac
  LONG_BF=$(preguntar 'Longitud máxima (1-24)' 4) || return 1
  if ! [[ "$LONG_BF" =~ ^([1-9]|1[0-9]|2[0-4])$ ]]; then err 'longitud entre 1 y 24'; return 1; fi
}

probar_clave_bruta(){
  # $3/$4 = cs y longitud ya resueltas (CLI), $5 = --ultima-palabra
  local tipo=$1 ruta=$2 cs=${3:-} longitud=${4:-} ultima=${5:-} espacio espacio_txt desde=0
  if [ -z "$cs" ]; then
    preguntar_juego_bruta || return 0
    cs=$CS_BF; longitud=$LONG_BF
  fi
  espacio=$(python3 - "$cs" "$longitud" <<'PY'
import sys
print(sum(len(sys.argv[1]) ** i for i in range(1, int(sys.argv[2]) + 1)))
PY
)
  espacio_txt=$(python3 - "$espacio" <<'PY'
import sys
k = int(sys.argv[1])
print(f"{k:.2e}" if k >= 10**9 else f"{k:,}")
PY
)
  info "Espacio de búsqueda: $espacio_txt candidatos (longitudes 1-$longitud)"
  # bash -gt desborda int64 con espacios de 10^19+; la comparación va en Python
  if [ "$CERT_MAX_INTENTOS" != 0 ] && python3 -c 'import sys; sys.exit(0 if int(sys.argv[1]) > int(sys.argv[2]) else 1)' \
       "$espacio" "$CERT_MAX_INTENTOS"; then
    aviso "Se cortará en $CERT_MAX_INTENTOS intentos (ajusta con AUDITOR_CERT_MAX)"
  fi
  if [ -n "$ultima" ]; then
    desde=$(_decode_idx_bf "$cs" "$longitud" "$ultima") \
      || { err 'la última palabra no pertenece a este espacio; no se puede reanudar'; return 2; }
    info "Reanudando tras el candidato $desde"
  fi
  python3 - "$cs" "$longitud" "$CERT_MAX_INTENTOS" "$desde" <<'PY' | bucle_cert "$tipo" "$ruta" "$desde"
import itertools, sys
cs, n, maxn, desde = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
it = itertools.chain.from_iterable(
    itertools.product(cs, repeat=i) for i in range(1, n + 1))
total = 0
for t in itertools.islice(it, desde, None):
    print(''.join(t))
    total += 1
    if maxn and total >= maxn:
        break
PY
  local rc=$?
  if [ "$rc" != 0 ]; then
    local j; j=$(_cs_a_juego "$cs")
    [ -n "$j" ] && hint_reanudar "--modo brute-cpu --ruta '$ruta' --juego $j --longitud $longitud"
  fi
  return $rc
}

bin_gpu(){
  # Imprime la ruta del motor GPU HIP (resuelta o compilada bajo demanda) o
  # avisa y devuelve 1. AUDITOR_GPU_CRACK fuerza una ruta alternativa.
  local bin="${AUDITOR_GPU_CRACK:-}" c home hip
  hip="$SCRIPT_DIR/gpu/pkcs12_bf.hip"
  # bajo sudo $HOME=/root: compartir la caché del usuario real (un solo
  # binario, siempre el más reciente, no uno rancio compilado como root)
  home="$HOME"
  if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    [ -n "$home" ] || home="$HOME"
  fi
  if [ -z "$bin" ]; then
    for c in "$SCRIPT_DIR/gpu/pkcs12_bf" "$home/.cache/kit-auditoria-claves/pkcs12_bf"; do
      [ -x "$c" ] || continue
      # binario obsoleto (fuente HIP más reciente): recompilar si se puede
      if command -v hipcc >/dev/null 2>&1 && [ -f "$hip" ] && [ "$hip" -nt "$c" ]; then
        continue
      fi
      printf '%s' "$c"; return 0
    done
  fi
  if [ -z "$bin" ] && [ -f "$hip" ] && command -v hipcc >/dev/null 2>&1; then
    local gfx out="$home/.cache/kit-auditoria-claves/pkcs12_bf"
    gfx=$(rocminfo 2>/dev/null | grep -oE 'gfx[0-9a-z]+' | head -1)
    mkdir -p "$home/.cache/kit-auditoria-claves"
    info "compilando el motor GPU (una sola vez)…" 1>&2
    if hipcc -O2 ${gfx:+--offload-arch=$gfx} -Wl,-rpath,/opt/rocm/lib \
         -o "$out" "$hip" 2>"$out.compile.log"; then
      bin=$out
      # compilado bajo sudo: que pueda recompilarlo el usuario sin permisos root
      [ -n "${SUDO_UID:-}" ] && chown "$SUDO_UID":"${SUDO_GID:-$SUDO_UID}" \
        "$out" "$out.compile.log" 2>/dev/null
    else
      aviso 'la compilación del motor GPU falló; usa la fuerza bruta de CPU (opción 3)' 1>&2
      tail -2 "$out.compile.log" >&2
      return 1
    fi
  fi
  if [ -z "$bin" ]; then
    aviso 'motor GPU no disponible (hipcc/ROCm ausentes); usa la fuerza bruta de CPU (opción 3)' 1>&2
    return 1
  fi
  printf '%s' "$bin"
}

probar_clave_gpu(){
  # Fuerza bruta PKCS#12 en GPU (kernel HIP: MAC-only, mismo orden de
  # candidatos que la ruta CPU). $3 = formato DNI (espacio DNI en vez de
  # juego/longitud), $4 = --ultima-palabra para reanudar, $5/$6 = cs y
  # longitud ya resueltas por la CLI (sin ellas se pregunta en el menú).
  local tipo=$1 ruta=$2 bin dnifmt=${3:-} ultima=${4:-} cs=${5:-} longitud=${6:-} desde=0 rf rc j
  if [ "$tipo" != "pkcs12" ]; then
    err 'la ruta GPU sólo cubre PKCS#12 (.p12/.pfx); para los demás tipos usa la fuerza bruta de CPU'
    return 0
  fi
  bin=$(bin_gpu) || return 0
  local -a args=()
  if [ -n "$dnifmt" ]; then
    _dni_fmt_num "$dnifmt" >/dev/null || { err "formato DNI inválido: $dnifmt"; return 2; }
    args+=(--dni "$dnifmt")
    if [ -n "$ultima" ]; then
      desde=$(_dni_desde "$ultima") || { err 'la última palabra no es un DNI válido; no se puede reanudar'; return 2; }
    fi
  else
    if [ -z "$cs" ] || [ -z "$longitud" ]; then
      preguntar_juego_bruta || return 0
      cs=$CS_BF; longitud=$LONG_BF
    fi
    args+=(--cs "$cs" --longitud "$longitud")
    if [ -n "$ultima" ]; then
      desde=$(_decode_idx_bf "$cs" "$longitud" "$ultima") \
        || { err 'la última palabra no pertenece a este espacio; no se puede reanudar'; return 2; }
    fi
  fi
  [ "$desde" != 0 ] && info "Reanudando desde el índice $desde"
  rf=$(mktemp)
  CERT_RESUME_FILE="$rf" "$bin" --ruta "$ruta" "${args[@]}" \
      --max "$CERT_MAX_INTENTOS" --desde "$desde"
  rc=$?
  CERT_REANUDA=$(head -n1 "$rf" 2>/dev/null)
  rm -f "$rf"
  CERT_HINT_MAX=
  [ "$rc" = 1 ] && [ "$CERT_MAX_INTENTOS" != 0 ] && CERT_HINT_MAX=0
  if [ "$rc" != 0 ] && [ -n "$CERT_REANUDA" ]; then
    if [ -n "$dnifmt" ]; then
      hint_reanudar "--modo brute-gpu --ruta '$ruta' --dni-formato $dnifmt"
    else
      j=$(_cs_a_juego "$cs")
      [ -n "$j" ] && hint_reanudar "--modo brute-gpu --ruta '$ruta' --juego $j --longitud $longitud"
    fi
  fi
  return $rc
}

probar_clave_dni_cpu(){
  # Espacio DNI (100 000 000 números, letra oficial n%23) en CPU. Mismo
  # orden de candidatos que el kernel GPU (--dni): índice global = número.
  local tipo=$1 ruta=$2 fmt=$3 ultima=${4:-} desde=0 rc f
  f=$(_dni_fmt_num "$fmt") || { err "formato DNI inválido: $fmt"; return 2; }
  if [ -n "$ultima" ]; then
    desde=$(_dni_desde "$ultima") || { err 'la última palabra no es un DNI válido; no se puede reanudar'; return 2; }
    info "Reanudando desde el índice $desde"
  fi
  info "DNI contra $(basename -- "$ruta"): formato $fmt · espacio 100 000 000 candidatos · límite $CERT_MAX_INTENTOS intentos"
  # OJO: con `gen_dni | bucle_cert` el CERT_REANUDA se escribiría en el
  # subshell de la tubería y el hint final no lo vería; sustitución de
  # procesos para que bucle_cert corra en el shell principal.
  bucle_cert "$tipo" "$ruta" "$desde" < <(gen_dni "$desde" 100000000 "$f")
  rc=$?
  [ "$rc" != 0 ] && hint_reanudar "--modo brute-cpu --ruta '$ruta' --dni-formato $fmt"
  return $rc
}

probar_clave_hibrida(){
  # Fuerza bruta CPU+GPU particionando el espacio por índice global: GPU
  # [1..x], CPU [x+1..total]. El ratio 84/16 sale de los rendimientos
  # medidos (GPU ~760k c/s, CPU ~146k c/s), de modo que ambos rangos se
  # agotan a la vez. El primero que halla mata al otro; el índice reportado
  # es global y comparable con las opciones 3 y 4.
  local tipo=$1 ruta=$2 bin cs= longitud= total x gpu_d cpu_d pid_g pid_c rc_g= rc_c= rc
  local dnifmt=${3:-} cs_cli=${4:-} long_cli=${5:-} _hib_int=0
  if [ "$tipo" != "pkcs12" ]; then
    err 'la ruta CPU+GPU sólo cubre PKCS#12 (.p12/.pfx); para los demás tipos usa la fuerza bruta de CPU'
    return 0
  fi
  bin=$(bin_gpu) || return 0
  if [ -z "$dnifmt" ]; then
    if [ -n "$cs_cli" ] && [ -n "$long_cli" ]; then
      cs=$cs_cli; longitud=$long_cli
    else
      preguntar_juego_bruta || return 0
      cs=$CS_BF; longitud=$LONG_BF
    fi
  fi
  read -r total x x1 < <(python3 - "$cs" "$longitud" "$CERT_MAX_INTENTOS" "$dnifmt" <<'PY'
import sys
cs, n, maxn, dnifmt = (sys.argv[1], int(sys.argv[2] or 0), int(sys.argv[3]),
                       sys.argv[4])
total = 10**8 if dnifmt else sum(len(cs) ** i for i in range(1, n + 1))
if maxn:
    total = min(total, maxn)
x = total * 84 // 100
print(total, x, x + 1)
PY
)
  # x puede tener más dígitos que intmax (espacios >2^63): comparar como
  # cadena; x == 0 es el unico caso «demasiado pequeño para partirlo»
  if [ "$x" = "0" ]; then
    aviso 'espacio demasiado pequeño para partirlo; usa la opción 3 o 4'
    return 0
  fi
  # criba previa: si el fichero no es compatible con la GPU (PBMAC1, BER
  # raro, sin MAC), la CPU recorre el espacio COMPLETO — partirlo dejaría
  # el 84 % sin probar y un «no hallada» engañoso
  local rc_g=
  if ! "$bin" --ruta "$ruta" --comprobar 2>/dev/null; then
    aviso 'la GPU no es compatible con este fichero; la CPU recorrerá el espacio completo'
    x=0; rc_g=2
  fi
  gpu_d=$(mktemp -d); cpu_d=$(mktemp -d)
  local pid_g=
  # job control SOLO alrededor de los dos lanzamientos: cada motor (y la
  # tubería generador|cert_bucle entera, workers incluidos) queda en su
  # propio grupo de procesos y se puede matar de golpe; sin esto, matar a
  # cert_bucle deja al generador bloqueado escribiendo en la tubería llena
  # y el wait final no vuelve (con espacios >2^64 el CPU nunca se acaba
  # solo, que es lo que ocultaba el bug en espacios pequeños).
  set -m
  trap '_hib_int=1' INT
  if [ "$x" != "0" ]; then
    info "partición: GPU candidatos 1..$x · CPU candidatos $x1..$total"
    if [ -n "$dnifmt" ]; then
      CERT_RESUME_FILE="$gpu_d/resume" "$bin" --ruta "$ruta" --dni "$dnifmt" \
          --max "$x" >"$gpu_d/out" 2>"$gpu_d/err" & pid_g=$!
    else
      CERT_RESUME_FILE="$gpu_d/resume" "$bin" --ruta "$ruta" --cs "$cs" \
          --longitud "$longitud" --max "$x" >"$gpu_d/out" 2>"$gpu_d/err" & pid_g=$!
    fi
  else
    info "CPU recorre el espacio completo 1..$total"
  fi
  if [ -n "$dnifmt" ]; then
    gen_dni "$x" "$total" "$(_dni_fmt_num "$dnifmt")" | \
  CERT_RESUME_FILE="$cpu_d/resume" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo pkcs12 --ruta "$ruta" --max 0 \
      --par "${AUDITOR_CERT_PAR:-$(( $(nproc) > 1 ? $(nproc) - 1 : 1 ))}" \
      --desde "$x" >"$cpu_d/out" 2>"$cpu_d/err" & pid_c=$!
  else
  python3 - "$cs" "$longitud" "$x" "$total" <<'PY' | \
  CERT_RESUME_FILE="$cpu_d/resume" python3 "$SCRIPT_DIR/cert_bucle.py" --tipo pkcs12 --ruta "$ruta" --max 0 \
      --par "${AUDITOR_CERT_PAR:-$(( $(nproc) > 1 ? $(nproc) - 1 : 1 ))}" \
      --desde "$x" >"$cpu_d/out" 2>"$cpu_d/err" & pid_c=$!
import sys
cs, n, desde, hasta = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
cnt, acc = [], 1
for _ in range(n):
    acc *= len(cs)
    cnt.append(acc)
buf = []
for i in range(desde, hasta):
    x, l = i, 0
    while l < n and x >= cnt[l]:
        x -= cnt[l]; l += 1
    if l >= n:
        break
    l += 1
    digs = []
    for _ in range(l):
        digs.append(cs[x % len(cs)]); x //= len(cs)
    buf.append(''.join(reversed(digs)))
    if len(buf) >= 8192:
        sys.stdout.write('\n'.join(buf) + '\n'); buf.clear()
if buf:
    sys.stdout.write('\n'.join(buf) + '\n')
PY
  fi
  while :; do
    if [ "$_hib_int" = 1 ]; then
      aviso 'interrumpido (Ctrl-C): deteniendo ambos motores…'
      break
    fi
    [ -n "$rc_g" ] || { kill -0 "$pid_g" 2>/dev/null || { wait "$pid_g"; rc_g=$?; }; }
    [ -n "$rc_c" ] || { kill -0 "$pid_c" 2>/dev/null || { wait "$pid_c"; rc_c=$?; }; }
    { [ "$rc_g" = 0 ] || [ "$rc_c" = 0 ]; } && break
    [ -n "$rc_g" ] && [ -n "$rc_c" ] && break
    sleep 1
  done
  # $! de «gen | cert_bucle &» es el último elemento de la tubería: hay que
  # matar el GRUPO entero (generador, cert_bucle y sus workers). Con set -m
  # activo arriba cada lanzamiento tiene pgid propio; se comprueba que no sea
  # el del propio shell antes de matar por grupo.
  _mata_familia(){
    local p=$1 g self
    [ -n "$p" ] || return 0
    self=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]')
    g=$(ps -o pgid= -p "$p" 2>/dev/null | tr -d '[:space:]')
    [ -n "$g" ] && [ "$g" != "$self" ] && kill -- "-$g" 2>/dev/null
    kill "$p" 2>/dev/null
  }
  [ "$rc_g" != 0 ] && _mata_familia "$pid_g"
  _mata_familia "$pid_c"
  wait "$pid_g" 2>/dev/null; wait "$pid_c" 2>/dev/null
  set +m
  trap 'INT=1' INT
  if [ "$_hib_int" = 1 ]; then
    local uv j2
    if [ -s "$gpu_d/resume" ]; then
      uv=$(head -n1 "$gpu_d/resume")
      info "La GPU paró en '$uv': AUDITOR_CERT_MAX=$CERT_MAX_INTENTOS $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack --modo brute-gpu --ruta '$ruta' ${dnifmt:+--dni-formato $dnifmt} --ultima-palabra '$uv'"
    fi
    if [ -s "$cpu_d/resume" ]; then
      uv=$(head -n1 "$cpu_d/resume")
      j2=$(_cs_a_juego "$cs")
      info "La CPU paró en '$uv': AUDITOR_CERT_MAX=$CERT_MAX_INTENTOS $SCRIPT_DIR/auditor_generico.sh --tipo cert-crack --modo brute-cpu --ruta '$ruta' ${dnifmt:+--dni-formato $dnifmt}${j2:+ --juego $j2 --longitud $longitud} --ultima-palabra '$uv'"
    fi
    rm -rf "$gpu_d" "$cpu_d"
    return 130
  fi
  if [ "$rc_g" = 0 ] || [ "$rc_c" = 0 ]; then
    # el «Ninguna coincide» del rango que no halló solo confunde tras el hallazgo
    cat "$gpu_d/err" "$cpu_d/err" | grep -v '^\[!\] Ninguna' 1>&2 || true
    [ "$rc_g" = 0 ] && cat "$gpu_d/out" || cat "$cpu_d/out"
    rc=0
  else
    cat "$gpu_d/err" "$cpu_d/err" >&2
    [ "$rc_g" = 2 ] && [ "$rc_c" != 2 ] && [ "$x" -gt 0 ] && aviso 'el rango GPU quedó sin probar (fichero o GPU no compatible): resultado parcial'
    [ "$rc_c" = 2 ] && [ "$rc_g" != 2 ] && aviso 'el rango CPU quedó sin probar: resultado parcial'
    if [ "$rc_g" = 2 ] && [ "$rc_c" = 2 ]; then rc=2; else rc=1; fi
  fi
  rm -rf "$gpu_d" "$cpu_d"
  return $rc
}

probar_clave_dni(){
  # submenú DNI: formato del candidato y motor
  local tipo=$1 ruta=$2 fmt motor
  printf 'Formato del DNI (letra oficial = tabla[n%%23]):\n  1) 00000000T\n  2) 00000000t\n  3) 00000000-T\n  4) 00000000-t\n'
  fmt=$(preguntar 'Formato' 1) || return 0
  case $fmt in
    1) fmt=mayus;; 2) fmt=min;; 3) fmt=guion-mayus;; 4) fmt=guion-min;;
    *) err 'formato desconocido'; return 0;;
  esac
  motor=$(preguntar 'Motor: 1) CPU 2) GPU (PKCS#12) 3) CPU+GPU (PKCS#12)' 1) || return 0
  case $motor in
    1) probar_clave_dni_cpu "$tipo" "$ruta" "$fmt";;
    2) probar_clave_gpu "$tipo" "$ruta" "$fmt";;
    3) probar_clave_hibrida "$tipo" "$ruta" "$fmt";;
    *) err 'motor desconocido';;
  esac
}

menu_metodo_cert(){
  local tipo=$1 ruta=$2 opcion
  while true; do
    printf '\n=== Método · %s (%s) ===\n' "$(basename -- "$ruta")" "$(cert_desc_tipo "$tipo")"
    printf '  1) Introducir la contraseña manualmente\n  2) Diccionario / wordlist\n  3) Fuerza bruta (acotada)\n  4) Fuerza bruta por GPU (PKCS#12)\n  5) Fuerza bruta CPU+GPU (particionada, PKCS#12)\n  6) Fuerza bruta DNI (00000000T y variantes)\n  0) Volver\n'
    opcion=$(preguntar 'Método' 0)
    case $opcion in
      0) return 0;;
      1) probar_clave_manual "$tipo" "$ruta";;
      2) probar_clave_diccionario "$tipo" "$ruta";;
      3) probar_clave_bruta "$tipo" "$ruta";;
      4) probar_clave_gpu "$tipo" "$ruta";;
      5) probar_clave_hibrida "$tipo" "$ruta";;
      6) probar_clave_dni "$tipo" "$ruta";;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_certificados(){
  local -a nombres=('PKCS#12 (.p12 / .pfx)' 'Certificado X.509 en PEM (.cer/.crt/.pem)'
    'Certificado X.509 en DER (.cer/.crt)' 'PKCS#7/CMS cifrado con contraseña (.p7b/.p7c/.p7m)'
    'Clave privada cifrada en PEM (PKCS#8 o RSA/EC tradicional)'
    'Clave privada OpenSSH con passphrase' 'Java KeyStore (.jks)')
  local -a ids=(pkcs12 x509_pem x509_der pkcs7 pemkey openssh jks)
  local opcion tipo ruta detectado rc i
  if ! command -v openssl >/dev/null 2>&1; then
    err 'Esta opción requiere OpenSSL'
    return 0
  fi
  while true; do
    printf '\n=== Certificados y claves cifradas ===\n'
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    printf '  0) Volver\n'
    opcion=$(preguntar 'Tipo' 0)
    [ "$opcion" = 0 ] && return 0
    if ! [[ "$opcion" =~ ^[1-9][0-9]*$ ]] || [ "$opcion" -gt "${#ids[@]}" ]; then
      err "opción desconocida: $opcion"
      continue
    fi
    tipo="${ids[$((opcion-1))]}"
    rc=0
    ruta=$(preguntar "Ruta del fichero ($(cert_desc_tipo "$tipo"))" '') || rc=$?
    [ "$rc" -eq 0 ] || continue
    [ -n "$ruta" ] || continue
    rc=0
    ruta=$(ruta_guiada "$ruta") || rc=$?
    [ "$rc" -eq 0 ] || continue
    [[ "$ruta" = /* ]] || ruta="$PWD/$ruta"
    if [ ! -f "$ruta" ] || [ ! -r "$ruta" ]; then
      err 'El fichero no existe o no se puede leer'
      continue
    fi
    if [ "$DRY" -eq 1 ]; then
      info "Simulación: se comprobarían contraseñas contra $ruta"
      continue
    fi
    detectado=$(cert_detectar "$ruta")
    if [ "$detectado" != "$tipo" ] && [ "$detectado" != unknown ]; then
      aviso "El fichero tiene pinta de $(cert_desc_tipo "$detectado"): se verificará como tal"
      tipo="$detectado"
    fi
    if ! cert_analizar "$tipo" "$ruta"; then continue; fi
    menu_metodo_cert "$tipo" "$ruta"
  done
}

menu_ficheros(){
  local -a nombres=('Fichero cifrado (rar/zip/7z/pdf/keepass)' 'Office / Excel' 'Hash suelto'
           'Formato propio con verificador externo' 'ZIP ZipCrypto: texto conocido'
           'PDF: permisos y clave de apertura' 'Máscaras largas reanudables')
  local -a ids=(1 2 4 5 8 9 22)
  local opcion
  while true; do
    printf '\n=== Auditoría de ficheros ===\n'
    local i
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    printf '  %d) Certificados y claves cifradas: comprobar contraseña (.p12/.pfx, .cer, .p7b, PEM, OpenSSH, .jks)\n  0) Volver\n' "$((${#nombres[@]}+1))"
    opcion=$(preguntar 'Auditoría' 0)
    [ "$opcion" = 0 ] && return 0
    if [ "$opcion" = "$((${#nombres[@]}+1))" ]; then
      ( set +x +a; menu_certificados )
    elif [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      ejecutar_ronda "${ids[$((opcion-1))]}"
    else
      err "opción desconocida: $opcion"
    fi
  done
}

menu_php(){
  local opcion
  while true; do
    printf '\n=== Auditoría Web · PHP ===\n'
    printf '  1) Auditoría PHP: versión, CVE-2026-109618/109619, phpinfo, LFI php://filter\n  2) Checklist de exploits clásicos de PHP\n  3) php2shell: sonda de la primitiva CVE-2026-109618/109619 (vendor Masriyan)\n  4) Análisis estático de código PHP (fuentes propias)\n  0) Volver\n'
    opcion=$(preguntar 'Opción' 0)
    case "$opcion" in
      0) return 0;;
      1) ejecutar_ronda 40;;
      2) ejecutar_ronda 41;;
      3) ejecutar_ronda 45;;
      4) ejecutar_ronda 46;;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_web(){
  local -a nombres=('Acceso tipo WordPress' 'Autenticación HTTP Basic' 'SQLi booleana en formulario GET' 'PHP: apartado propio (auditoría y exploits clásicos)' 'Barrido OWASP rápido (cabeceras, XSS, SQLi, redirect, CRLF, XXE…)' 'Node2Shell: RCE por Brotli en Node.js (CVE-2026-111497)' 'LiteLLM 1.107.0: cadena de suministro (cook.pth/PRIVCOLLECT)')
  local -a ids=(10 17 11 menu_php 47 48 49)
  local opcion i
  while true; do
    printf '\n=== Auditoría Web ===\n'
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    printf '  0) Volver\n'
    opcion=$(preguntar 'Auditoría' 0)
    [ "$opcion" = 0 ] && return 0
    if [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      if [ "${ids[$((opcion-1))]}" = menu_php ]; then menu_php
      else ejecutar_ronda "${ids[$((opcion-1))]}"; fi
    else
      err "opción desconocida: $opcion"
    fi
  done
}

menu_osint_url(){
  # Otros → OSINT: análisis de URL (phishing). Delega en osint_url.sh.
  local url priv extra
  url=$(preguntar 'URL o dominio a analizar (ej. https://bito.li/ELV2Z)' '') || return 0
  [ -n "$url" ] || return 0
  priv=$(preguntar 'Privacidad: 1) directo 2) DNS cifrado (DoH) 3) Tor (el destino no ve tu IP)' 1) || priv=1
  case "$priv" in 2) priv=doh;; 3) priv=tor;; *) priv=directo;; esac
  extra=$(preguntar '¿Incluir ping y traceroute (más lento)? 1) sí 2) no' 2) || extra=2
  local -a args=()
  [ "$extra" = 1 ] && args=(--todo)
  bash "$SCRIPT_DIR/osint_url.sh" "$url" --privado "$priv" "${args[@]}"
}

menu_dni_utilidades(){
  # submenú nativo (sin objetivo ni red): comprobación de la letra oficial
  # y generación aleatoria. CLI equivalente: --tipo dni-utils.
  local opcion valor salida rc
  while true; do
    printf '\n=== Utilidades DNI ===\n  1) Comprobación de DNI\n  2) Generación aleatoria de DNI\n  0) Volver\n'
    opcion=$(preguntar 'Utilidad' 0)
    case $opcion in
      0) return 0;;
      1)
        valor=$(preguntar 'DNI (12345678Z, 12345678-Z, 12345678z, 12345678-z)' '')
        [ -z "$valor" ] && continue
        rc=0; salida=$(_dni_comprobar "$valor") || rc=$?
        case $rc in
          0) info "$salida";;
          1) err "$salida";;
          *) err "$salida";;
        esac;;
      2) info "DNI aleatorio: $(_dni_aleatorio 1)";;
      *) err "opción desconocida: $opcion";;
    esac
  done
}

menu_otros(){
  local -a nombres=('SSH: prueba de contraseña' 'FTP: prueba de contraseña'
           'Buscar credenciales expuestas' 'Inventario WASM'
           'MITM ARP' '*sshole: bypass sshd en Alpine/musl (CVE-2026-123158)'
           'Utilidades: demo / variantes / tests'
           'Java4Shell: auditoría local de JVM (CVE-2026-114938)')
  local -a ids=(15 24 16 12 18 50 23 51)
  local opcion i
  while true; do
    printf '\n=== Otros ===\n'
    for ((i=0; i<${#nombres[@]}; i++)); do printf '  %d) %s\n' "$((i+1))" "${nombres[$i]}"; done
    printf '  %d) Utilidades DNI (comprobación y aleatorio)\n' "$((${#nombres[@]}+1))"
    printf '  %d) OSINT: análisis de URL / dominio (phishing)\n  0) Volver\n' "$((${#nombres[@]}+2))"
    opcion=$(preguntar 'Auditoría' 0)
    [ "$opcion" = 0 ] && return 0
    if [ "$opcion" = "$((${#nombres[@]}+1))" ]; then
      ( set +x +a; menu_dni_utilidades )
    elif [ "$opcion" = "$((${#nombres[@]}+2))" ]; then
      ( set +x +a; menu_osint_url )
    elif [[ "$opcion" =~ ^[1-9][0-9]*$ ]] && [ "$opcion" -le "${#ids[@]}" ]; then
      ejecutar_ronda "${ids[$((opcion-1))]}"
    else
      err "opción desconocida: $opcion"
    fi
  done
}

seleccionar_objetivo(){
  # centinela de una ejecución anterior: el menú principal es el punto de
  # entrada interactivo y lo limpia AQUÍ (en guia() ya sería tarde: el primer
  # prompt del menú vería el centinela viejo y despacharía el defecto sin
  # abrir ningún diálogo — así se «murieron» los accesores GUI de la R36S)
  rm -f -- "$(sesion_condenada_file)" 2>/dev/null
  # idioma: la primera vez (sin flag, sin entorno y sin preferencia guardada)
  # se pregunta al entrar por el menú interactivo; con stdin pipeado no se
  # consume ni una línea y manda español
  if [ "$IDIOMA_EXPLICITO" -eq 0 ] && [ ! -f "$IDIOMA_FILE" ] && \
     { [ -t 0 ] || [ "$UI" != consola ]; }; then
    seleccionar_idioma
  fi
  # política de secretos: se pregunta SIEMPRE al entrar en el menú (tty real o
  # diálogos GUI); con stdin pipeado o --yes manda la CLI. Se responde una vez
  # por sesión y aplica a todos los ataques de esta ejecución.
  if [ "$SI" -eq 0 ] && { [ -t 0 ] || [ "$UI" != consola ]; }; then
    if confirmar "¿MOSTRAR la contraseña en pantalla cuando se encuentre? (cuidado si alguien mira la sesión)"; then
      MOSTRAR_SECRETOS=1
    fi
    if confirmar "¿GUARDAR la contraseña hallada en el registro (resultado.txt y pot)? Sólo en entorno privado"; then
      GUARDAR_SECRETOS=1
    fi
  fi
  if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
    export AUDITOR_MOSTRAR_SECRETOS=1
  fi
  local grupo _gt _gf _gw _gweb _go _g0 _gg
  while true; do
    t _gt menu.main.title 'Auditoría guiada'
    t _gf menu.main.files 'Auditoría de ficheros'
    t _gw menu.main.wifi 'Auditoría WiFi'
    t _gweb menu.main.web 'Auditoría Web'
    t _go menu.main.other 'Otros'
    t _g0 menu.main.exit 'Salir'
    printf '=== %s ===\n' "$_gt"
    printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  0) %s\n' \
      "$_gf" "$_gw" "$_gweb" "$_go" "$_g0"
    t _gg menu.main.group 'Grupo'
    grupo=$(preguntar "$_gg" 0)
    case "$grupo" in
      0) exit 0;;
      1) menu_ficheros;;
      2) menu_wifi;;
      3) menu_web;;
      4) menu_otros;;
      *) t _gt menu.main.unknown 'grupo desconocido: {group}' group "$grupo"
         err "$_gt";;
    esac
  done
}

guia(){
  # Requiere que el llamador ya haya fijado OP_GUIA (vía seleccionar_objetivo).
  local op=$OP_GUIA
  case "$op" in
    6|7|8|9|10|11|12|13|14|15|16|17|18|19|20|21|22|23|24|25|26|27|28|29|30|31|32|33|34|35|36|37|38|39|40|41|42|43|44|45|46|47|48|49|50|51|52)
      guia_extra "$op"
      return 0;;
  esac
  case "$op" in
    1) TIPO_ARG=archivo;;
    2) TIPO_ARG=office;;
    3) TIPO_ARG=wifi;;
    4) TIPO_ARG=hash;;
    5) TIPO_ARG=externo;;
    *) err "opción de menú desconocida: $op"; exit 2;;
  esac
  RUTA=$(ruta_guiada "$(preguntar_ruta 'Ruta del fichero' '')") || RUTA=
  while [ -n "$RUTA" ] && { [ -z "$RUTA" ] || [ ! -f "$RUTA" ]; }; do
    err "el fichero no existe"
    RUTA=$(ruta_guiada "$(preguntar_ruta 'Ruta del fichero' '')") || RUTA=
  done
  [ -n "$RUTA" ] && [ -f "$RUTA" ] || { err "sin fichero que auditar"; exit 1; }
  NIVEL=$(preguntar "Niveles (1, 1-3, 1-5)" "1-3")
  MOTOR_ARG=$(preguntar "Motor (auto/hashcat/john)" "auto")
  if [ "$TIPO_ARG" = externo ]; then
    EXT_CMD=$(preguntar "Verificador (CMD con %P para la contraseña)" "") || EXT_CMD=
    while [ -z "$EXT_CMD" ]; do
      err "hace falta un verificador"
      EXT_CMD=$(preguntar "Verificador (CMD con %P)" "") || { EXT_CMD=; break; }
    done
    [ -n "$EXT_CMD" ] || { err "sin verificador"; exit 1; }
  fi
}

guia_extra(){
  local opcion=$1 tipo= accion= valor= ruta_java=
  local -a parametros=()
  case "$opcion" in
    6|7)
      if [ "$opcion" = 6 ]; then
        tipo=wifi-wps-pin
        parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      else
        tipo=wifi-pmkid
        parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor (la necesita pmkid)')")
      fi
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      if [ "$opcion" = 6 ]; then
        if confirmar '¿Pixie Dust (captura de nonces y crack offline, sin fuerza bruta)?'; then
          parametros+=(--pixie)
        else
          parametros+=(--limite-intentos "$(preguntar 'Máximo de intentos PIN (1-50)' 3)")
        fi
      else
        parametros+=(--segundos "$(preguntar 'Duración en segundos (5-600)' 30)")
      fi;;
    8)
      tipo=zip-conocido
      parametros+=("$(ruta_guiada "$(preguntar 'Ruta del ZIP' "$SCRIPT_DIR/ejemplos/extras/zipcrypto_demo.zip")")")
      parametros+=(--entrada "$(preguntar 'Nombre de la entrada cifrada' texto_conocido.txt)")
      parametros+=(--plano "$(ruta_guiada "$(preguntar 'Ruta del texto conocido' "$SCRIPT_DIR/ejemplos/extras/texto_conocido.txt")")");;
    9)
      tipo=pdf-permisos
      parametros+=("$(ruta_guiada "$(preguntar 'Ruta del PDF' "$SCRIPT_DIR/ejemplos/extras/pdf_restringido_demo.pdf")")");;
    10)
      tipo=web-login
      parametros+=(--url "$(preguntar 'URL de wp-login.php' http://127.0.0.1:8769/wp-login.php)")
      parametros+=(--usuario "$(preguntar 'Usuario autorizado' demo)")
      parametros+=(--wl "$(ruta_guiada "$(preguntar 'Lista de candidatos ficticios o autorizados' "$SCRIPT_DIR/ejemplos/candidatos_web_ficticios.txt")")")
      parametros+=(--limite-intentos "$(preguntar 'Máximo de intentos (1-50)' 3)");;
    11)
      tipo=web-sqli
      parametros+=(--url "$(preguntar 'URL del formulario GET' http://127.0.0.1:8769/buscar-vulnerable)")
      parametros+=(--param "$(preguntar 'Nombre del parámetro' q)")
      parametros+=(--valor "$(preguntar 'Valor base ficticio' libro_ficticio)")
      parametros+=(--indicador "$(preguntar 'Texto que identifica el resultado' RESULTADO_FICTICIO)");;
    12)
      tipo=wasm
      parametros+=("$(ruta_guiada "$(preguntar 'Ruta del módulo WASM' "$SCRIPT_DIR/ejemplos/extras/modulo_ficticio.wasm")")");;
    13)
      tipo=wifi-deauth
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--bssid "$(preguntar_bssid)")
      valor=$(preguntar 'MAC del cliente (vacío = todos)' '')
      [ -n "$valor" ] && parametros+=(--cliente "$valor")
      parametros+=(--golpes "$(preguntar 'Desautenticaciones a enviar (1-200)' 10)");;
    14)
      tipo=wifi-wps-scan
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      valor=$(preguntar 'Canal (vacío = barrido)' '')
      [ -n "$valor" ] && parametros+=(--canal "$valor")
      parametros+=(--segundos "$(preguntar 'Segundos de observación (10-1200)' 20)");;
    15)
      tipo=ssh-brute
      parametros+=(--host "$(preguntar 'Destino SSH (host o host:puerto) autorizado' 127.0.0.1)")
      parametros+=(--usuario "$(preguntar 'Usuario' demo)")
      parametros+=(--wl "$(ruta_guiada "$(preguntar 'Lista de candidatos ficticios o autorizados' "$SCRIPT_DIR/ejemplos/candidatos_web_ficticios.txt")")")
      parametros+=(--limite-intentos "$(preguntar 'Máximo de intentos (1-200)' 3)");;
    24)
      tipo=ftp-brute
      parametros+=(--host "$(preguntar 'Destino FTP (host o host:puerto) autorizado' 127.0.0.1)")
      parametros+=(--usuario "$(preguntar 'Usuario' anonymous)")
      parametros+=(--wl "$(ruta_guiada "$(preguntar 'Lista de candidatos ficticios o autorizados' "$SCRIPT_DIR/ejemplos/candidatos_web_ficticios.txt")")")
      parametros+=(--limite-intentos "$(preguntar 'Máximo de intentos (1-200)' 3)");;
    16)
      tipo=cred-scan
      parametros+=("$(ruta_guiada "$(preguntar 'Ruta a escanear (fichero o carpeta)' "$SCRIPT_DIR/ejemplos")")")
      valor=$(preguntar 'Guardar candidatos en fichero (ruta o vacío)' '')
      [ -n "$valor" ] && parametros+=(--generar "$(ruta_guiada "$valor")");;
    17)
      tipo=web-basic
      parametros+=(--url "$(preguntar 'URL protegida con HTTP Basic' http://127.0.0.1:8769/admin)")
      parametros+=(--usuario "$(preguntar 'Usuario autorizado' demo)")
      parametros+=(--wl "$(ruta_guiada "$(preguntar 'Lista de candidatos ficticios o autorizados' "$SCRIPT_DIR/ejemplos/candidatos_web_ficticios.txt")")")
      parametros+=(--limite-intentos "$(preguntar 'Máximo de intentos (1-200)' 3)");;
    18)
      tipo=mitm-arp
      parametros+=(--interfaz "$(preguntar_interfaz_red)" )
      valor=$(preguntar 'IPv4 del equipo objetivo (vacío = toda la LAN)' '')
      [ -n "$valor" ] && parametros+=(--objetivo "$valor")
      valor=$(preguntar 'IPv4 del gateway (vacío = el por defecto del sistema)' '')
      [ -n "$valor" ] && parametros+=(--gateway "$valor")
      parametros+=(--segundos "$(preguntar 'Duración del envenenamiento en segundos (10-3600)' 60)");;
    19)
      tipo=captura-wifi
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz WiFi (monitor o gestionada)')")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--minutos "$(preguntar 'Minutos de captura (1-600)' 10)")
      parametros+=(--mantener-monitor);;
    20)
      tipo=captura-wps
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz WiFi (monitor o gestionada)')")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)");;
    21)
      tipo=reaver-largo
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--intentos-ronda "$(preguntar 'PINs por ronda' 10)")
      parametros+=(--retardo "$(preguntar 'Segundos entre PINs' 15)");;
    22)
      tipo=mascara-larga
      parametros+=(--hash "$(ruta_guiada "$(preguntar_ruta 'Ruta del archivo de hash (.22000 u otro modo)' '')")")
      parametros+=(--modo "$(preguntar 'Modo numérico de hashcat' 22000)");;
    23)
      case "$(preguntar 'Utilidad (demo / variantes / test)' demo)" in
        demo) tipo=demo;;
        test) tipo=test;;
        variantes)
          tipo=variantes
          parametros+=(--salida "$(ruta_guiada "$(preguntar 'Directorio de salida de variantes' '~/auditoria_variantes')")")
          parametros+=("$(ruta_guiada "$(preguntar 'Lista semilla' "$SCRIPT_DIR/ejemplos/semillas_ficticias.txt")")");;
        *) err "utilidad desconocida"; exit 2;;
      esac;;
    28)
      tipo=wifi-wpsplinter
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--ssid "$(preguntar_ssid)");;
    29)
      tipo=wpsplinter-probar
      aviso 'RIESGO: cada golpe puede tumbar el WPS Monitor o reiniciar el AP'
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--golpes "$(preguntar 'Golpes (1-5)' 2)")
      parametros+=(--fragmentos "$(preguntar 'Fragmentos de continuación por golpe (2-48)' 12)")
      parametros+=(--espera "$(preguntar 'Segundos de espera para comprobar salud (5-120)' 25)");;
    31)
      tipo=wifi-wep
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$(preguntar 'Segundos capturando IVs (15-900)' 90)");;
    32)
      tipo=wifi-wpa3
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$(preguntar 'Segundos de captura SAE (10-600)' 60)");;
    33)
      tipo=wifi-evil-twin
      aviso 'El clon usa la interfaz gestionada: perderás el WiFi durante la prueba'
      interfaz_def=$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      [ -z "$interfaz_def" ] && interfaz_def=$(ls -d /sys/class/net/*/wireless 2>/dev/null | head -1 | cut -d/ -f5)
      parametros+=(--interfaz "$(preguntar_interfaz_wifi 'Interfaz WiFi en modo gestionado (el clon AP no usa monitor)' "$interfaz_def")")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$(preguntar 'Segundos abierto escuchando asociaciones (10-600)' 60)");;
    34)
      tipo=wifi-enterprise
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--segundos "$(preguntar 'Segundos de barrido (10-120)' 20)");;
    35)
      tipo=wifi-krack;;
    36)
      tipo=wps-pins
      parametros+=(--interfaz "$(preguntar_interfaz_mon 'Interfaz ya en modo monitor')")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--limite-intentos "$(preguntar 'Máximo de PINes a probar (1-18)' 10)");;
    37)
      tipo=ble-recon
      parametros+=(--segundos "$(preguntar 'Segundos de escaneo BLE (5-300)' 30)");;
    38)
      tipo=sdr-check;;
    42)
      tipo=wifi-reset
      interfaz_reset=$(preguntar_interfaz_wifi)
      [ -n "$interfaz_reset" ] && parametros+=(--interfaz "$interfaz_reset")
      confirmar '¿Rebind completo del driver PCI (tarjeta entera apaga y enciende)?' \
        && parametros+=(--con-driver);;
    52)
      tipo=wifi-conectar
      interfaz_conex=$(preguntar_interfaz_wifi)
      [ -n "$interfaz_conex" ] && parametros+=(--interfaz "$interfaz_conex")
      ssid_red=$(preguntar_ssid)
      [ -n "$ssid_red" ] && parametros+=(--ssid "$ssid_red")
      clave_wifi=$(preguntar_password 'Contraseña WiFi (no se ve al escribirla)') || clave_wifi=
      [ -n "$clave_wifi" ] && parametros+=(--pass "$clave_wifi")
      ruta_guion=$(preguntar 'Guion .sh a generar (vacío = ~/wifi-<ssid>.sh)' '')
      [ -n "$ruta_guion" ] && parametros+=(--script "$ruta_guion");;
    44)
      tipo=wifi-mac
      parametros+=(--interfaz "$(preguntar_interfaz_wifi)")
      mac_nueva=$(preguntar 'MAC nueva (vacía = aleatoria, «original» = la de fábrica)' '')
      case "$mac_nueva" in
        original|restaurar) parametros+=(--restaurar);;
        '') ;;
        *) parametros+=(--mac "$mac_nueva");;
      esac;;
    43)
      tipo=live-scan;;
    45)
      tipo=php-cve
      parametros+=(--url "$(preguntar 'URL objetivo (http(s)://…)' 'http://127.0.0.1/')")
      confirmar '¿Modo active del vendor (evasión de filtros + carrera, sigue sin ejecutar código)?' \
        && parametros+=(--activo)
      confirmar '¿Buscar también sumideros include()/LFI (--sink-scan)?' \
        && parametros+=(--sink-scan);;
    50)
      tipo=sshole
      confirmar '¿Comprobar ESTA máquina (musl/Alpine, sshd -T, shadow)?' \
        && parametros+=(--sistema)
      h=$(preguntar 'Host SSH remoto (vacío = no)' '')
      if [ -n "$h" ]; then
        parametros+=(--host "$h")
        v=$(preguntar 'Puerto SSH' 22); parametros+=(--puerto "$v")
        v=$(preguntar 'Usuario a probar (cuenta sin contraseña: root, alpine, deploy…)' root)
        parametros+=(--usuario "$v")
        fase=$(preguntar_fase_ataque)
        [ "$fase" = ataque ] && parametros+=(--explotar)
      fi
      [ ${#parametros[@]} -eq 0 ] && parametros+=(--sistema);;
    51)
      tipo=java-audit
      ruta_java=$(preguntar 'Ruta del proyecto Java a inspeccionar (vacía = sólo JVM del sistema)' '')
      [ -n "$ruta_java" ] && parametros+=(--ruta "$(ruta_guiada "$ruta_java")");;
    49)
      tipo=litellm-check
      url_l=$(preguntar 'URL del proxy LiteLLM (vacío = no)' '')
      [ -n "$url_l" ] && parametros+=(--url "$url_l")
      ruta_l=$(preguntar 'Ruta del entorno Python a inspeccionar (vacío = no)' '')
      [ -n "$ruta_l" ] && parametros+=(--ruta "$ruta_l")
      confirmar '¿Comprobar también los site-packages y /tmp de ESTA máquina?' \
        && parametros+=(--sistema)
      [ ${#parametros[@]} -eq 0 ] && parametros+=(--sistema);;
    48)
      tipo=node2shell
      parametros+=(--url "$(preguntar 'Endpoint que procesa cuerpos (http(s)://…:3000/submit-form)' 'http://127.0.0.1/')")
      fase=$(preguntar_fase_ataque)
      parametros+=(--accion "$fase");;
    46)
      tipo=php-static
      parametros+=(--ruta "$(ruta_guiada "$(preguntar 'Raíz del código PHP a analizar' "$HOME")")");;
    47)
      tipo=web-owasp
      parametros+=(--url "$(preguntar 'URL objetivo (http(s)://…)' 'http://127.0.0.1/')")
      valor=$(preguntar 'Parámetro a sondear (vacío = id,q,page)' '')
      [ -n "$valor" ] && parametros+=(--param "$valor")
      valor=$(preguntar 'Endpoint XML para XXE (vacío = omitir)' '')
      [ -n "$valor" ] && parametros+=(--xml-url "$valor");;
    40)
      tipo=php-audit
      parametros+=(--url "$(preguntar 'URL objetivo (http(s)://…)' 'http://127.0.0.1/')");;
    41)
      tipo=php-checklist;;
    39)
      tipo=wifi-evil-capture
      aviso 'El clon suplanta al AP real (mismo BSSID): los clientes pueden desconectarse un momento'
      interfaz_def=$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -1)
      [ -z "$interfaz_def" ] && interfaz_def=$(ls -d /sys/class/net/*/wireless 2>/dev/null | head -1 | cut -d/ -f5)
      parametros+=(--interfaz "$(preguntar_interfaz_wifi 'Interfaz WiFi en modo gestionado (el clon AP no usa monitor)' "$interfaz_def")")
      parametros+=(--ssid "$(preguntar_ssid)")
      parametros+=(--bssid "$(preguntar_bssid)")
      parametros+=(--canal "$(preguntar_canal)")
      parametros+=(--segundos "$(preguntar 'Segundos de caza de handshakes (30-300)' 90)");;
    30)
      tipo=firmware-yara
      ruta=$(ruta_guiada "$(preguntar 'Ruta del firmware (o guárdalo luego con --url)' './firmware.bin')")
      parametros+=("$ruta")
      valor=$(preguntar 'URL de descarga si el fichero no existe (vacío = no)' '')
      [ -n "$valor" ] && parametros+=(--url "$valor")
      if confirmar '¿Extraer contenedores (zip/7z/squashfs) antes de escanear?'; then
        parametros+=(--extraer)
      fi;;
    25)
      tipo=wifi-monitor
      python3 "$SCRIPT_DIR/extras_wifi.py" wifi-monitor --listar
      mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$tipo" --listar
      exit 0;;
    26|27)
      tipo=wifi-monitor
      parametros+=(--interfaz "$(preguntar_interfaz_wifi)")
      if [ "$opcion" = 26 ]; then
        parametros+=(--accion activar)
        if confirmar '¿Seguro? si es tu interfaz de internet/SSH se desconectará'; then
          parametros+=(--forzar)
        fi
      else
        parametros+=(--accion desactivar)
      fi;;
  esac
  if [ "$DRY" -eq 1 ]; then
    accion=plan
  else
    accion=$(preguntar_accion) || exit 2
  fi
  case "$accion" in
    plan) parametros+=(--dry-run);;
    prueba) ;;
    *) err "acción desconocida: $accion"; exit 2;;
  esac
  # --- monitor diferido («retrasar» en preguntar_interfaz_mon) ------------
  # el centinela @retrasar@<base> solo se resuelve aquí, cuando ya se sabe
  # si es plan (ensayo con la base en gestionada, sin tocar hardware) o
  # prueba (ciclo desasado activar -> ataque -> desactivar + reconectar)
  local mon_diferido=0 mon_base= idx_p
  for idx_p in "${!parametros[@]}"; do
    case "${parametros[$idx_p]}" in
      @retrasar@*) mon_diferido=1; mon_base=${parametros[$idx_p]#@retrasar@};;
    esac
  done
  if [ "$mon_diferido" -eq 1 ]; then
    if [ "$accion" = plan ]; then
      for idx_p in "${!parametros[@]}"; do
        case "${parametros[$idx_p]}" in
          @retrasar@*) parametros[$idx_p]=$mon_base;;
        esac
      done
      aviso "monitor diferido: el plan ensaya con $mon_base en gestionada; la prueba la pondrá en monitor SOLO durante el ataque y la restaurará al terminar"
    else
      # destino pendiente: ofrecer rellenarlo en el sitio (o volver) en vez
      # de cancelar en seco — el error duro de lanzar_monitor_diferido queda
      # como red de seguridad para la CLI no interactiva
      local r_dest nuevo
      while diferido_faltan_destino "$tipo" "${parametros[@]}"; do
        printf 'El lanzamiento diferido necesita un destino («%s» exige BSSID o canal):\n  1) Introducir BSSID (o «escanear» para escanear y elegir)\n  2) Introducir canal\n  3) Elegir de la última lista guardada (sin reescanear)\n  0) Volver atrás (no lanzar)\n' "$tipo" >&2
        r_dest=$(preguntar 'Destino (1/2/3/0)' 0) || break
        case "$r_dest" in
          1) nuevo=$(preguntar_bssid); [ -n "$nuevo" ] && param_set --bssid "$nuevo";;
          2) nuevo=$(preguntar_canal); [ -n "$nuevo" ] && param_set --canal "$nuevo";;
          3) if nuevo=$(escanear_ultima_lista); then
               escanear_elegir "$(grep '^AP ' "$nuevo")" "${OBJ_MON:-la guardada en el log}"
               [ -n "$OBJ_BSSID" ] && param_set --bssid "$OBJ_BSSID"
               [ -n "$OBJ_CANAL" ] && param_set --canal "$OBJ_CANAL"
             else
               err "no hay ninguna lista guardada: lanza antes un escaneo (Escaneo → 1 o 2)"
               break
             fi;;
          *) break;;
        esac
      done
      if diferido_faltan_destino "$tipo" "${parametros[@]}"; then
        aviso "lanzamiento diferido cancelado: sin destino; vuelvo al menú sin haber tocado el monitor"
        return 1
      fi
      lanzar_monitor_diferido "$tipo" "$mon_base" "${parametros[@]}"
      exit $?
    fi
  fi
  mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$tipo" "${parametros[@]}"
  if [ -e "$(sesion_condenada_file)" ]; then
    aviso "ciclo diferido en marcha: cancelo este ataque. Al reconectar: Escaneo → 4) reelegir objetivo del último escaneo, y repite el ataque (verás además la opción 3 del bloque de destino)"
    return 1
  fi
  despachar_extra --tipo "$tipo" "${parametros[@]}"
}

parsear_nivel(){
  case "$NIVEL" in
    *-*) NIVEL_DE=${NIVEL%-*}; NIVEL_HA=${NIVEL#*-};;
    *) NIVEL_DE=$NIVEL; NIVEL_HA=$NIVEL;;
  esac
  if ! [[ "$NIVEL_DE" =~ ^[1-5]$ && "$NIVEL_HA" =~ ^[1-5]$ ]]; then
    err "nivel inválido: $NIVEL (usa 1..5 o 1-3)"; exit 2
  fi
  [ "$NIVEL_DE" -le "$NIVEL_HA" ] || { err "rango de niveles invertido"; exit 2; }
  return 0
}

parsear(){
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) printf 'auditor_generico %s\n' "$VERSION"; exit 0;;
      --help|-h) uso; exit 0;;
      --modo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { err "falta valor para $1"; exit 2; }
        if [[ "$2" =~ ^[0-9]+$ ]]; then MODO_ARG=$2; else TIPO_ARG=$(alias_modo "$2"); fi
        shift 2;;
      --tiempo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { err "falta valor para $1"; exit 2; }
        [[ "$2" =~ ^[0-9]+$ ]] || { err "--tiempo debe ser un entero"; exit 2; }
        TIEMPO_ARG=$2; shift 2;;
      --tipo|--nivel|--motor|--tool|--formato|--max-min|--wl|--externo-cmd|--rainbow-dir|--cpu|--carga|--desde-trabajo)
        [ $# -ge 2 ] && [[ "$2" != --* ]] || { err "falta valor para $1"; exit 2; }
        case "$1" in
          --tipo) TIPO_ARG=$2;; --nivel) NIVEL=$2;;
          --motor|--tool) MOTOR_ARG=$2;;
          --formato) FMTJ_ARG=$2;;
          --max-min) MAXMIN=$2;; --wl) WL_ARG=$2;;
          --externo-cmd) EXT_CMD=$2;; --rainbow-dir) RC_TAB=$2;;
          --cpu) CPU_LIMIT=$2;;
          --carga) CARGA=$2;;
          --desde-trabajo) DESDE_TRABAJO=$2;;
        esac
        shift 2;;
      --dry-run) DRY=1; shift;;
      --ampliar) AMPLIAR=1; shift;;
      --guardar-secretos) GUARDAR_SECRETOS=1; shift;;
      --mostrar-secretos) MOSTRAR_SECRETOS=1; shift;;
      --yes|-y) SI=1; shift;;
      --sin-calibrar) SIN_CAL=1; shift;;
      --) shift; break;;
      -*) err "opción desconocida: $1"; uso; exit 2;;
      *) RUTA=$1; shift;;
    esac
  done
  if [ $# -gt 0 ]; then RUTA=$1; fi
  [[ "$MAXMIN" =~ ^[0-9]+$ ]] || { err "--max-min debe ser un entero no negativo"; exit 2; }
  [ "${#MAXMIN}" -le 7 ] || { err "--max-min demasiado grande"; exit 2; }
  MAXMIN=$((10#$MAXMIN))
  if [ -n "$TIEMPO_ARG" ]; then
    if [ "$MAXMIN" -gt 0 ]; then err "--tiempo y --max-min son incompatibles"; exit 2; fi
    MAXMIN=$((10#$TIEMPO_ARG))
  fi
  [ -z "$MODO_ARG" ] || [[ "$MODO_ARG" =~ ^[0-9]+$ ]] || { err "--modo debe ser numérico"; exit 2; }
  case "$TIPO_ARG" in auto|archivo|office|wifi|hash|externo) ;; *) err "--tipo desconocido: $TIPO_ARG"; exit 2;; esac
  case "$MOTOR_ARG" in auto|hashcat|john) ;; *) err "--motor desconocido: $MOTOR_ARG"; exit 2;; esac
  case "$CPU_LIMIT" in auto) ;; *[!0-9]*|'') err "--cpu debe ser auto o un entero"; exit 2;; esac
  if [[ "$CPU_LIMIT" =~ ^[0-9]+$ ]]; then
    [ "${#CPU_LIMIT}" -le 5 ] || { err "--cpu demasiado grande"; exit 2; }
    CPU_LIMIT=$((10#$CPU_LIMIT))
    if ! command -v taskset >/dev/null 2>&1; then
      aviso "--cpu ignorado: taskset no está instalado"
    else
      local cpus
      cpus=$(python3 - "$CPU_LIMIT" <<'PY'
import os, sys
disponibles = sorted(os.sched_getaffinity(0))
n = int(sys.argv[1])
if not 1 <= n <= len(disponibles):
    sys.exit(f'--cpu debe estar entre 1 y {len(disponibles)}')
print(','.join(map(str, disponibles[:n])))
PY
      ) || exit 2
      CPU_PREFIX=(taskset -c "$cpus")
    fi
  fi
  case "$CARGA" in [1-4]) ;; *) err "--carga debe ser 1..4"; exit 2;; esac
  parsear_nivel
  WL_CUSTOM=()
  if [ -n "$WL_ARG" ]; then
    IFS=',' read -r -a WL_CUSTOM <<<"$WL_ARG"
    local -a wexp=()
    local wl
    for wl in "${WL_CUSTOM[@]}"; do
      if [ "$wl" = "@todos" ]; then
        # todas las wordlists del kit, en orden alfabético
        local f
        while IFS= read -r f; do wexp+=("$WL_DIR/$f"); done < <(
          find "$WL_DIR" -maxdepth 1 -type f -name '*.txt' -printf '%f\n' 2>/dev/null | sort)
      else
        wexp+=("$wl")
      fi
    done
    WL_CUSTOM=("${wexp[@]}")
    for wl in "${WL_CUSTOM[@]}"; do
      [ -f "$wl" ] || { err "lista no encontrada: $wl"; exit 2; }
      [[ "$wl" != *'|'* && "$wl" != *$'\n'* ]] || { err "ruta de lista no admitida: $wl"; exit 2; }
    done
  fi
}

mostrar_plan_seco(){
  local nivel wl regla
  printf 'Plan orientativo (sin motores, verificadores ni archivos nuevos): %s · niveles %s\n' "$FMT" "$NIVEL"
  for ((nivel=NIVEL_DE; nivel<=NIVEL_HA; nivel++)); do
    if [ "$nivel" -le 4 ]; then
      while IFS='|' read -r wl regla; do
        [ -n "$wl" ] && printf '  nivel %s: %s%s\n' "$nivel" "$(basename "$wl")" "${regla:+ + regla $regla}"
      done < <(lista_nivel "$nivel")
    else
      printf '  nivel 5: máscaras; tablas rainbow sólo para MD5/SHA1 sin salt\n'
    fi
    if [ "$AMPLIAR" -eq 1 ] && [ "$FMT" != externo ]; then
      case "$nivel" in
        1) printf '  extra: máscara de PIN de 4 cifras (offline)\n';;
        2) printf '  extra: cambios de caso, años, dos cifras, uniones y PIN de 6 cifras (offline)\n';;
      esac
    fi
  done
  printf 'El modo, las velocidades y la compatibilidad se comprueban al ejecutar.\n'
  imprimir_pistas
}

limpiar_sensibles(){
  if [ "$GUARDAR_SECRETOS" -eq 0 ] && [ -n "${DIR:-}" ] && [ -d "$DIR" ]; then
    find "$DIR" -maxdepth 1 -type f ! -name resultado.txt -delete
  fi
}

cert_crack_cli(){
  # CLI del bloque certificados (opción 8 del menú) para poder reanudar y
  # automatizar: --modo dictionary|brute-cpu|brute-gpu|brute-both, con
  # --wl (diccionario), --dni-formato (espacio DNI) o --juego/--longitud.
  local ruta= modo= wl= ultima= dnifmt= juego= long= motor= seco=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --ruta) [ $# -ge 2 ] || { err 'falta valor para --ruta'; return 2; }; ruta=$2; shift 2;;
      --modo) [ $# -ge 2 ] || { err 'falta valor para --modo'; return 2; }; modo=$2; shift 2;;
      --wl|--word-list|--wordlist) [ $# -ge 2 ] || { err 'falta valor para --wl'; return 2; }; wl=$2; shift 2;;
      --motor) [ $# -ge 2 ] || { err 'falta valor para --motor'; return 2; }; motor=$2; shift 2;;
      --ultima-palabra) [ $# -ge 2 ] || { err 'falta valor para --ultima-palabra'; return 2; }; ultima=$2; shift 2;;
      --dni-formato) [ $# -ge 2 ] || { err 'falta valor para --dni-formato'; return 2; }; dnifmt=$2; shift 2;;
      --juego) [ $# -ge 2 ] || { err 'falta valor para --juego'; return 2; }; juego=$2; shift 2;;
      --longitud) [ $# -ge 2 ] || { err 'falta valor para --longitud'; return 2; }; long=$2; shift 2;;
      --yes|-y) shift;;
      --dry-run) seco=1; shift;;
      *) err "opción desconocida: $1"; return 2;;
    esac
  done
  if [ -z "$ruta" ] || [ ! -f "$ruta" ]; then
    err 'falta --ruta o el fichero no existe'
    return 2
  fi
  if [ -n "$dnifmt" ]; then
    _dni_fmt_num "$dnifmt" >/dev/null || { err '--dni-formato: mayus|min|guion-mayus|guion-min'; return 2; }
  fi
  local tipo cs=
  tipo=$(cert_detectar "$ruta")
  case "$modo" in
    dictionary)
      [ -n "$wl" ] || { err 'falta --wl (ruta de wordlist o «all»)'; return 2; }
      [ "$wl" = all ] && wl=@todos
      if [ "$seco" = 1 ]; then
        echo "Plan: diccionario $wl contra $ruta (detectado: $tipo, límite $CERT_MAX_INTENTOS)"
        return 0
      fi
      case "$motor" in cpu|gpu) ;; "") ;; *) err '--motor: cpu|gpu'; return 2;; esac
      probar_clave_diccionario "$tipo" "$ruta" "$wl" "$ultima" "$motor";;
    brute-cpu|brute-gpu|brute-both)
      if [ -z "$dnifmt" ]; then
        cs=$(_juego_a_cs "$juego") || { err 'falta --juego (1-8) o --dni-formato'; return 2; }
        [[ "$long" =~ ^([1-9]|1[0-9]|2[0-4])$ ]] || { err 'falta --longitud (1-24)'; return 2; }
      fi
      if [ "$seco" = 1 ]; then
        echo "Plan: $modo contra $ruta (detectado: $tipo, límite $CERT_MAX_INTENTOS)"
        return 0
      fi
      case "$modo" in
        brute-cpu)
          if [ -n "$dnifmt" ]; then
            probar_clave_dni_cpu "$tipo" "$ruta" "$dnifmt" "$ultima"
          else
            probar_clave_bruta "$tipo" "$ruta" "$cs" "$long" "$ultima"
          fi;;
        brute-gpu) probar_clave_gpu "$tipo" "$ruta" "$dnifmt" "$ultima" "$cs" "$long";;
        brute-both) probar_clave_hibrida "$tipo" "$ruta" "$dnifmt" "$cs" "$long";;
      esac;;
    *) err '--modo: dictionary|brute-cpu|brute-gpu|brute-both'; return 2;;
  esac
}

dni_utils_cli(){
  # CLI del submenú «Utilidades DNI» (Otros → Utilidades DNI)
  local modo= valor= cantidad=1 seco=0 salida rc
  while [ $# -gt 0 ]; do
    case "$1" in
      --modo) [ $# -ge 2 ] || { err 'falta valor para --modo'; return 2; }; modo=$2; shift 2;;
      --dni) [ $# -ge 2 ] || { err 'falta valor para --dni'; return 2; }; valor=$2; shift 2;;
      --cantidad) [ $# -ge 2 ] || { err 'falta valor para --cantidad'; return 2; }; cantidad=$2; shift 2;;
      --yes|-y) shift;;
      --dry-run) seco=1; shift;;
      *) err "opción desconocida: $1"; return 2;;
    esac
  done
  # `--modo dni --dni X` (alias sin modo interno) comprueba; `--modo dni`
  # a secas genera uno aleatorio
  if [ -z "$modo" ]; then
    if [ -n "$valor" ]; then modo=comprobar; else modo=aleatorio; fi
  fi
  case "$modo" in
    comprobar)
      [ -n "$valor" ] || { err 'falta --dni (p. ej. 12345678Z)'; return 2; }
      if [ "$seco" = 1 ]; then echo "Plan: comprobar la letra oficial de $valor"; return 0; fi
      rc=0; salida=$(_dni_comprobar "$valor") || rc=$?
      if [ "$rc" = 0 ]; then info "$salida"; else err "$salida"; fi
      return "$rc";;
    aleatorio)
      [[ "$cantidad" =~ ^[1-9][0-9]{0,3}$ ]] || { err '--cantidad admite 1-10000'; return 2; }
      if [ "$seco" = 1 ]; then echo "Plan: generar $cantidad DNI(s) aleatorio(s) con letra oficial"; return 0; fi
      local d
      while IFS= read -r d; do info "DNI: $d"; done < <(_dni_aleatorio "$cantidad")
      return 0;;
    *) err '--modo: comprobar|aleatorio'; return 2;;
  esac
}

despachar_extra(){
  local tipo= modulo= arg tiempo= modo_val=
  local -a restantes=()
  while [ $# -gt 0 ]; do
    if [ "$1" = --tipo ]; then
      [ $# -ge 2 ] || { err "falta valor para --tipo"; exit 2; }
      tipo=$2
      shift 2
    elif [ "$1" = --modo ] && [[ "${2:-}" != [0-9]* ]]; then
      [ $# -ge 2 ] || { err "falta valor para --modo"; exit 2; }
      # igual que en main: solo pisa el tipo si el nombre es un modo extra
      modo_val=$2
      if es_modo_extra "$2"; then tipo=$(alias_modo "$2"); fi
      shift 2
    elif [ "$1" = --tiempo ]; then
      [ $# -ge 2 ] || { err "falta valor para --tiempo"; exit 2; }
      tiempo=$2
      shift 2
    elif [ "$1" = --guardar-secretos ]; then
      GUARDAR_SECRETOS=1; shift
    elif [ "$1" = --mostrar-secretos ]; then
      MOSTRAR_SECRETOS=1; shift
    else
      restantes+=("$1")
      shift
    fi
  done
  tipo=$(alias_modo "$tipo")
  # los módulos leen la política de secretos por entorno (no conocen las
  # banderas del auditor; mostrar y guardar se responden igual que en el menú)
  if [ "$GUARDAR_SECRETOS" -eq 1 ] || [ "$MOSTRAR_SECRETOS" -eq 1 ]; then
    export AUDITOR_MOSTRAR_SECRETOS=1
  fi
  # --- «--interfaz retrasar[:iface]»: paridad CLI del «retrasar» del menú --
  # solo en modos WiFi que van con monitor; con --dry-run se sustituye por
  # la base resuelta (el módulo valida y imprime su Plan:); sin dry-run el
  # ciclo se desasa (la activación puede tumbar el propio SSH)
  local i_if
  for i_if in "${!restantes[@]}"; do
    if [ "$i_if" -gt 0 ] && [ "${restantes[$((i_if-1))]}" = --interfaz ]; then
      case "${restantes[$i_if]}" in
        retrasar|retrasar:*)
          local t_ok=0 t
          for t in wifi-wps-pin wifi-pmkid wifi-deauth wifi-wps-scan wifi-escanear \
                   captura-wifi captura-wps reaver-largo wpsplinter-probar \
                   wifi-wpsplinter wifi-wep wifi-wpa3 wifi-enterprise wps-pins; do
            [ "$tipo" = "$t" ] && t_ok=1
          done
          [ "$t_ok" -eq 1 ] || { err "--interfaz retrasar vale solo en los modos WiFi de monitor (no en «$tipo»)"; exit 2; }
          local base_dry=
          case "${restantes[$i_if]}" in
            retrasar:*)
              base_dry=${restantes[$i_if]#retrasar:}
              [ -e "/sys/class/net/$base_dry/wireless" ] \
                || { err "«$base_dry» no es una interfaz WiFi en /sys/class/net"; exit 2; }
              ;;
            *)
              base_dry=$(mon_base_por_defecto) \
                || { err "sin interfaz WiFi base para --interfaz retrasar (usa retrasar:<interfaz> o AUDITOR_MON_BASE)"; exit 2; }
              ;;
          esac
          # misma guarda que el menú (mon_retrasar_marcar): no armar sobre una
          # base que ya está en monitor (no sería NUESTRA monitora que
          # restaurar)
          if [ "$(monitor_activo)" = "$base_dry" ]; then
            err "«$base_dry» ya está en modo monitor: usa su nombre o desactívala antes de usar retrasar"
            exit 2
          fi
          local seco_dry=0 a_dry
          for a_dry in "${restantes[@]}"; do
            [ "$a_dry" = --dry-run ] && seco_dry=1
          done
          if [ "$seco_dry" -eq 1 ]; then
            restantes[$i_if]="$base_dry"
            aviso "monitor diferido: el plan ensaya con $base_dry en gestionada; sin --dry-run la prueba se lanzará en diferido (activar -> prueba -> desactivar + reconectar)"
          else
            restantes[$i_if]="@retrasar@$base_dry"
            lanzar_monitor_diferido "$tipo" "$base_dry" "${restantes[@]}"
            exit $?
          fi
          ;;
      esac
    fi
  done
  if [ "$tipo" = cert-crack ]; then
    # --modo se consume arriba: reinyectárselo al CLI (dictionary|brute-*)
    local -a re=()
    [ -n "$modo_val" ] && re=(--modo "$modo_val")
    cert_crack_cli "${re[@]}" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = osint ]; then
    bash "$SCRIPT_DIR/osint_url.sh" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = dni-utils ]; then
    # --modo dni es el alias del TIPO (no un modo interno): solo se reinyecta
    # si es comprobar|aleatorio
    local -a re=()
    case "$modo_val" in
      comprobar|aleatorio) re=(--modo "$modo_val");;
    esac
    dni_utils_cli "${re[@]}" "${restantes[@]}"
    exit $?
  fi
  if [ "$tipo" = live-scan ]; then
    local seco=0
    for arg in "${restantes[@]}"; do
      [ "$arg" = --dry-run ] && seco=1
    done
    if ! command -v watch >/dev/null 2>&1 || ! command -v nmcli >/dev/null 2>&1; then
      err "falta watch o nmcli: usa --tipo wifi-escanear (airodump, necesita monitor)"
      exit 2
    fi
    if [ "$seco" -eq 1 ]; then
      echo "Plan: watch -n 5 --color -d 'nmcli --colors yes -f IN-USE,NAME,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY,DEVICE,ACTIVE device wifi list --rescan yes' (Ctrl-C para salir)"
      exit 0
    fi
    if [ -n "$(monitor_activo)" ]; then
      err "hay una interfaz en modo monitor: nmcli no ve redes así; desactívala primero o usa wifi-escanear"
      exit 3
    fi
    if [ ! -t 1 ]; then
      err "sin terminal interactiva para watch: usa --tipo wifi-escanear"
      exit 2
    fi
    exec watch -n 5 --color -d 'nmcli --colors yes -f IN-USE,NAME,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY,DEVICE,ACTIVE device wifi list --rescan yes'
  fi
  case "$tipo" in
    captura-wifi|captura-wps|reaver-largo|mascara-larga|variantes|demo|test)
      # estos lanzadores no conocen --dry-run: se intercepta aquí
      local -a sin_dry=() target=()
      local seco=0
      for arg in "${restantes[@]}"; do
        if [ "$arg" = --dry-run ]; then seco=1; else sin_dry+=("$arg"); fi
      done
      case "$tipo" in
        captura-wifi) target=(bash "$SCRIPT_DIR/run_captura_wifi.sh");;
        captura-wps) target=(bash "$SCRIPT_DIR/run_captura_wifi_wps.sh");;
        reaver-largo) target=(bash "$SCRIPT_DIR/run_reaver_largo.sh");;
        mascara-larga) target=(bash "$SCRIPT_DIR/run_mascara_larga.sh");;
        variantes) target=(python3 "$SCRIPT_DIR/generar_variantes.py");;
        demo) target=(python3 "$SCRIPT_DIR/demo_controles.py");;
        test) target=(python3 -m unittest -v test_kit test_extras
                       test_extras_web test_wifi_capture test_wps_capture
                       test_wifi_monitor test_escaneo_wpsplinter
                       test_oui_lookup test_regresiones);;
      esac
      if [ "$seco" -eq 1 ]; then
        printf 'Plan: %s %s\n' "${target[*]}" "${sin_dry[*]}"
        exit 0
      fi
      [ "$tipo" != test ] || cd "$SCRIPT_DIR" || exit 2
      exec "${target[@]}" ${sin_dry[@]+"${sin_dry[@]}"};;
  esac
  if [ -n "$tiempo" ]; then
    case "$tipo" in
      wifi-pmkid|wifi-wps-scan|mitm-arp)
        [[ "$tiempo" =~ ^[0-9]+$ ]] || { err "--tiempo debe ser un entero"; exit 2; }
        restantes+=(--segundos "$tiempo");;
      zip-conocido)
        [[ "$tiempo" =~ ^[0-9]+$ ]] || { err "--tiempo debe ser un entero"; exit 2; }
        restantes+=(--max-seg "$tiempo");;
      *) err "--tiempo no aplica al modo $tipo"; exit 2;;
    esac
  fi
  case "$tipo" in
    eventos)
      # post-mortem: las últimas líneas del diario de eventos del kit
      local lineas=40 i
      for ((i=0; i<${#restantes[@]}-1; i++)); do
        [ "${restantes[i]}" = "--lineas" ] && lineas="${restantes[i+1]}"
      done
      [[ "$lineas" =~ ^[0-9]+$ ]] || lineas=40
      local f; f=$(eventos_log)
      if [ -s "$f" ]; then
        printf 'Diario de eventos (%s, últimas %s líneas):\n' "$f" "$lineas"
        tail -n "$lineas" -- "$f"
      else
        info "sin eventos registrados todavía ($f)"
      fi
      return 0;;
    web-login|web-sqli|web-basic) modulo=extras_web.py;;
    zip-conocido|pdf-permisos) modulo=extras_archivos.py;;
    wifi-wps-pin|wifi-pmkid|wifi-deauth|wifi-wps-scan|wifi-monitor|wifi-reset|wifi-conectar|wifi-mac|wifi-escanear|wifi-wpsplinter|wifi-wep|wifi-wpa3|wifi-evil-twin|wifi-evil-capture|wifi-enterprise|wifi-krack|wps-pins) modulo=extras_wifi.py;;
    ble-recon|sdr-check) modulo=extras_rf.py;;
    php-audit|php-checklist|php-cve|php-static) modulo=extras_php.py;;
    node2shell) modulo=extras_node.py;;
    litellm-check) modulo=extras_litellm.py;;
    java-audit) modulo=extras_java.py;;
    sshole) modulo=extras_sshole.py;;
    web-owasp) modulo=extras_web.py;;
    wpsplinter-probar) exec python3 "$SCRIPT_DIR/wpsplinter_probe.py" "${restantes[@]}";;
    firmware-yara) exec python3 "$SCRIPT_DIR/extras_firmware.py" "${restantes[@]}";;
    mitm-arp) modulo=extras_mitm.py;;
    ssh-brute) modulo=extras_ssh.py;;
    ftp-brute) modulo=extras_ftp.py;;
    cred-scan) modulo=extras_credenciales.py;;
    wasm) modulo=extras_wasm.py;;
    *) return 1;;
  esac
  # en modo guiado, una captura con artefacto crackable se ofrece al motor
  # offline en el sitio: sin volver a navegar el menú
  case "$tipo" in
    wifi-pmkid|wifi-wpa3|wifi-evil-capture)
      if [ -n "${OP_GUIA:-}" ] && [[ " ${restantes[*]-} " != *" --dry-run "* ]]; then
        local bitacora arte rc
        bitacora=$(mktemp)
        python3 "$SCRIPT_DIR/$modulo" "$tipo" "${restantes[@]}" | tee "$bitacora"
        rc=${PIPESTATUS[0]}
        arte=$(grep -oE '^ARTEFACTO=.*' "$bitacora" | tail -1 | cut -s -d= -f2-)
        rm -f "$bitacora"
        if [ -n "$arte" ] && [ -f "$arte" ] \
            && confirmar '¿Crackear ahora con el motor offline (hashcat/john)?'; then
          bash "${BASH_SOURCE[0]}" --tipo wifi --yes "$arte"
        fi
        return "$rc"
      fi;;
  esac
  if [ "$tipo" = wasm ]; then
    exec python3 "$SCRIPT_DIR/$modulo" "${restantes[@]}"
  elif [ "$tipo" = ssh-brute ]; then
    exec python3 "$SCRIPT_DIR/$modulo" ssh-brute "${restantes[@]}"
  elif [ "$tipo" = ftp-brute ]; then
    exec python3 "$SCRIPT_DIR/$modulo" ftp-brute "${restantes[@]}"
  elif [ "$tipo" = cred-scan ]; then
    exec python3 "$SCRIPT_DIR/$modulo" cred-scan "${restantes[@]}"
  else
    exec python3 "$SCRIPT_DIR/$modulo" "$tipo" "${restantes[@]}"
  fi
}

# Pipeline de fichero/hash (niveles, conversión, motores, ejecución). La
# usan tanto la invocación directa por CLI (--tipo archivo ... ruta) como
# el menú guiado (vía ronda_guiada); en ambos casos un `exit N` aquí sólo
# termina la ronda actual cuando se llama dentro de un subshell.
ejecutar_archivo(){
  if [ ! -f "$RUTA" ]; then err "no existe el fichero: $RUTA"; exit 2; fi
  RUTA=$(readlink -f "$RUTA")
  OBJ_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
  detectar_fmt
  if [ "$DRY" -eq 1 ]; then
    mostrar_plan_seco
    return 0
  fi
  case "$FMT" in
    office) TIPO=office;;
    wifi*) TIPO=wifi;;
    raw|pre) TIPO=hash;;
    externo) TIPO=externo;;
    *) TIPO=archivo;;
  esac
  if [ "$FMT" = externo ]; then
    if [ -z "$EXT_CMD" ] && [ "$SI" -eq 0 ] && [ -t 0 ]; then
      EXT_CMD=$(preguntar "Formato no reconocido. Verificador (CMD con %P)" "")
    fi
    if [ -z "$EXT_CMD" ]; then
      err "formato no reconocido: $RUTA"
      err "define un verificador: --externo-cmd 'herramienta %F %P'"
      exit 2
    fi
  fi
  if ! confirmar "¿Preparar y ejecutar la auditoría?"; then
    info "cancelado"
    exit 0
  fi

  umask 077
  mkdir -p "$DIR_BASE"
  DIR=$(mktemp -d "$DIR_BASE/$(date +%Y%m%d_%H%M%S)_objetivo_${OBJ_ID}.XXXXXX") || exit 2
  trap 'limpiar_sensibles; ui_buf_cleanup' EXIT
  POT="$DIR/hashcat.pot"
  JPOT="$DIR/john.pot"
  PASSFILE="$DIR/password.txt"
  touch "$POT" "$JPOT"
  info "objetivo ID: $OBJ_ID · tipo: $FMT · trabajo: $DIR"

  if ! convertir; then
    exit 1
  fi
  if ! elegir_motor; then
    exit 1
  fi
  if [ "$MOTOR" = externo ]; then preparar_externo || exit 2; fi
  if [ "$AMPLIAR" -eq 1 ] && [ "$MOTOR" != externo ] && [ "$NIVEL_DE" -le 2 ] && [ "$NIVEL_HA" -ge 2 ]; then
    preparar_variantes || exit 1
  fi
  detectar_formato_john

  if [ "$MOTOR" = hashcat ]; then calibrar_hashcat "$MODO"; fi
  if [ "$MOTOR" = john ]; then calibrar_john; fi
  if [ "$MOTOR" = externo ]; then calibrar_externo; fi

  planificar

  if [ "$MAXMIN" -gt 0 ]; then
    local j nom mot cand idx=0
    for j in "${JOBS[@]}"; do
      IFS='|' read -r nom mot cand <<<"$j"
      if [ "$(tiempo_trabajo "$cand" "$mot")" -gt $((MAXMIN*60)) ]; then
        info "omitido por --max-min: $nom"
        JOB_SKIP[$idx]=1
      elif [ "$cand" -eq 0 ]; then
        aviso "--max-min no puede estimar $nom; permanece en el plan"
      fi
      idx=$((idx+1))
    done
  fi

  if [ -n "$DESDE_TRABAJO" ]; then
    local j nom mot cand idx=0 omitidos=0
    for j in "${JOBS[@]}"; do
      IFS='|' read -r nom mot cand <<<"$j"
      [ "$nom" = "$DESDE_TRABAJO" ] && break
      JOB_SKIP[$idx]=1
      idx=$((idx+1))
      omitidos=$((omitidos+1))
    done
    if [ "$idx" -eq "${#JOBS[@]}" ]; then
      err "--desde-trabajo: ningún trabajo del plan se llama $DESDE_TRABAJO"
      exit 2
    fi
    info "reanudando desde $DESDE_TRABAJO ($omitidos trabajos ya omitidos)"
  fi

  mostrar_plan
  local activos=0 idx
  for idx in "${!JOBS[@]}"; do
    [ "${JOB_SKIP[$idx]:-0}" -eq 0 ] && activos=$((activos+1))
  done
  if [ "$activos" -eq 0 ]; then
    err "no hay trabajos que ejecutar"
    exit 1
  fi
  if ejecutar && [ -s "$PASSFILE" ]; then
    resumen_final
    exit $?
  fi
  if [ "$INT" -eq 1 ] && [ -n "$FASE_INTERRUMPIDA" ]; then
    # el equivalente reconstruye el plan: mismos niveles, motor y wordlists
    local -a c=("$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" --tipo "$TIPO_ARG"
                --motor "$MOTOR" --nivel "$NIVEL_DE-$NIVEL_HA")
    [ "$MAXMIN" -gt 0 ] && c+=(--max-min "$MAXMIN")
    local w
    for w in "${WL_CUSTOM[@]}"; do c+=(--wl "$w"); done
    c+=(--desde-trabajo "$FASE_INTERRUMPIDA" "$RUTA")
    printf '\n[i] Continúa la búsqueda con:'
    local a
    for a in "${c[@]}"; do
      case "$a" in
        *[!A-Za-z0-9._/:=@%+-]*) printf ' %q' "$a";;
        *) printf ' %s' "$a";;
      esac
    done
    printf '\n'
  fi
  resumen_final
  exit $?
}

# Una ronda completa del menú guiado, para la opción ya elegida en OP_GUIA.
# Se invoca siempre dentro de un subshell: cualquier `exit` de aquí abajo
# (incluido el de ejecutar_archivo o el de despachar_extra/guia_extra) sólo
# termina esa ronda, nunca el proceso principal ni el menú.
ronda_guiada(){
  guia
  [ -n "$RUTA" ] || return 0
  parsear_nivel
  local -a equivalente=(--tipo "$TIPO_ARG" --nivel "$NIVEL" --motor "$MOTOR_ARG")
  [ "$DRY" -eq 1 ] && equivalente+=(--dry-run)
  [ "$SI" -eq 1 ] && equivalente+=(--yes)
  [ -n "$EXT_CMD" ] && equivalente+=(--externo-cmd "$EXT_CMD")
  equivalente+=("$RUTA")
  mostrar_equivalente "$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")" "${equivalente[@]}"
  ejecutar_archivo
}

main(){
  local modo_extra= i
  local -a entrada=("$@")
  for ((i=0; i+1<${#entrada[@]}; i++)); do
    case "${entrada[$i]}" in
      --tipo) modo_extra=${entrada[$((i+1))]};;
      # --modo sólo reemplaza el modo si el nombre ES un modo extra conocido
      # (así `--tipo cert-crack --modo dictionary` no se pisa a sí mismo)
      --modo) [[ "${entrada[$((i+1))]}" =~ ^[0-9]+$ ]] || {
                es_modo_extra "${entrada[$((i+1))]}" && modo_extra=${entrada[$((i+1))]}; };;
    esac
  done
  # --ui <consola|whiptail|dialog|zenity|kdialog>: se retira de los argumentos
  # (los módulos no lo conocen) y se queda sólo en UI; AUDITOR_UI hace lo
  # mismo para los clones sin pasar argumentos
  local ui_cli=0 idioma_cli=0
  for ((i=0; i+1<${#entrada[@]}; i++)); do
    [ "${entrada[$i]}" = --ui ] && { UI=${entrada[$((i+1))]}; ui_cli=1; }
    [ "${entrada[$i]}" = --idioma ] && { IDIOMA_CLI=${entrada[$((i+1))]}; idioma_cli=1; }
  done
  # --idioma preguntar: fuerza el selector aunque exista entorno/preferencia
  if [ "${IDIOMA_CLI:-}" = preguntar ]; then IDIOMA_FORZAR=1; IDIOMA_CLI=; fi
  if [ "$ui_cli" -eq 1 ] || [ "$idioma_cli" -eq 1 ]; then
    local -a filtrado=()
    for ((i=0; i<${#entrada[@]}; i++)); do
      case "${entrada[$i]}" in
        --ui|--idioma) i=$((i+1)); continue;;
      esac
      filtrado+=("${entrada[$i]}")
    done
    set -- "${filtrado[@]}"
  fi
  case "$UI" in
    consola|whiptail|dialog|zenity|kdialog) ;;
    *) err "UI desconocida: $UI (válida: consola|whiptail|dialog|zenity|kdialog)"; exit 2;;
  esac
  # el idioma se resuelve ANTES de cualquier mensaje, ayuda o despacho a
  # módulos (AUDITOR_IDIOMA exportado es el canal hacia los extras_*.py)
  resolver_idioma
  if [ "$IDIOMA_FORZAR" -eq 1 ]; then
    if [ "$UI" != consola ] || [ -t 0 ]; then
      seleccionar_idioma
    else
      err "--idioma preguntar necesita terminal o interfaz gráfica"; exit 2
    fi
  fi
  if es_modo_extra "$modo_extra"; then
    despachar_extra "$@"
    exit $?
  fi
  parsear "$@"
  if [ -z "$RUTA" ]; then
    if [ "$SI" -eq 1 ]; then uso; exit 2; fi
    # Menú guiado: vuelve a mostrarse tras cada ronda. Sólo "0) Salir" en
    # seleccionar_objetivo termina el proceso (exit 0); todo lo demás ocurre
    # en un subshell para que ningún `exit` de la ronda cierre el menú.
    ui_init
    cargar_objetivo
    refrescar_monitor
    seleccionar_objetivo
  fi
  ejecutar_archivo
}

main "$@"
