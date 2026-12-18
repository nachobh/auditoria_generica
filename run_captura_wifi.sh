#!/usr/bin/env bash
# Captura dirigida de una red WiFi propia o expresamente autorizada.
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
source "$SCRIPT_DIR/i18n.sh"
i18n_cargar
INTERFAZ=
SSID=
BSSID=
CANAL=
BANDA=abg
ESCANEO_SEG=20
MINUTOS=10
SALIDA_DIR=${AUDITOR_CAPTURAS_DIR:-}
DEAUTH=0
SECO=0
SOLO_CAPTURA=0
RUN_DIR=
MON_IFACE=
MON_CREADA=0
MANTENER_MONITOR=0
SCAN_PID=
CAP_PID=

error(){ printf 'Error: %s\n' "$*" >&2; exit 2; }
info(){ printf '[i] %s\n' "$*"; }

uso(){
_aux_text=
t _aux_text aux.run_captura_wifi.help 'Captura WiFi dirigida para auditoría autorizada. Sólo observa por defecto.{newline}{newline}Uso:{newline}  sudo ./run_captura_wifi.sh --interfaz wlan0 --ssid '"'"'Mi red'"'"' [opciones]{newline}  sudo ./run_captura_wifi.sh --interfaz wlan0mon --bssid AA:BB:CC:DD:EE:FF --canal 6 [opciones]{newline}{newline}Opciones:{newline}  --interfaz NOMBRE        interfaz WiFi; acepta una ya en modo monitor{newline}  --mantener-monitor       no desactivar el modo monitor al terminar{newline}  --ssid NOMBRE           nombre exacto de la red; si falta BSSID/canal, escanea{newline}  --bssid MAC             selecciona un AP concreto; obligatorio para --deauth{newline}  --canal N               escanea sólo ese canal y selecciona su AP (1..233){newline}  --banda bg|a|abg        bandas del escaneo (por defecto abg){newline}  --escaneo-seg N         duración del escaneo (5..1200, por defecto 20){newline}  --minutos N             duración de captura (1..600, por defecto 10){newline}  --salida DIR            directorio privado de capturas{newline}  --solo-captura          conserva el .cap sin convertirlo a formato 22000{newline}  --deauth N              envía N tandas de desconexión al BSSID explícito (1..3){newline}  --dry-run               valida y muestra el plan; no pide root ni crea archivos{newline}  --help                  esta ayuda{newline}{newline}Sin --deauth no se transmiten tramas para forzar un handshake. La captura no{newline}ejecuta el auditor de contraseñas. Usa esta herramienta sólo sobre tu red o{newline}con autorización expresa del titular.' newline $'\n'
printf '%s\n' "$_aux_text"
}

valor(){
  [ $# -ge 2 ] && [[ "$2" != --* ]] || { _aux_text= ; t _aux_text capture.args.missing_value 'falta valor para {value}' value "$1"; error ''"$_aux_text"''; }
}

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) uso; exit 0;;
    --dry-run) SECO=1; shift;;
    --solo-captura) SOLO_CAPTURA=1; shift;;
    --mantener-monitor) MANTENER_MONITOR=1; shift;;
    --interfaz|--ssid|--bssid|--canal|--banda|--escaneo-seg|--minutos|--salida|--deauth)
      valor "$@"
      case "$1" in
        --interfaz) INTERFAZ=$2;; --ssid) SSID=$2;; --bssid) BSSID=$2;;
        --canal) CANAL=$2;; --banda) BANDA=$2;;
        --escaneo-seg) ESCANEO_SEG=$2;; --minutos) MINUTOS=$2;;
        --salida) SALIDA_DIR=$2;; --deauth) DEAUTH=$2;;
      esac
      shift 2;;
    *) { _aux_text= ; t _aux_text capture.args.unknown 'opción o argumento desconocido: {value}' value "$1"; error ''"$_aux_text"''; };;
  esac
done

[[ "$INTERFAZ" =~ ^[A-Za-z0-9_.-]+$ ]] || { _aux_text= ; t _aux_text capture.args.interface 'indica una --interfaz válida'; error ''"$_aux_text"''; }
[[ -n "$SSID" || -n "$BSSID" ]] || { _aux_text=; t _aux_text capture.args.target 'indica --ssid o --bssid'; error ''"$_aux_text"; }
[[ "$SSID" != *$'\n'* && "$SSID" != *$'\r'* ]] || { _aux_text= ; t _aux_text capture.args.ssid 'SSID no admitido'; error ''"$_aux_text"''; }
if [ -n "$BSSID" ]; then
  [[ "$BSSID" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || { _aux_text= ; t _aux_text capture.args.bssid 'BSSID inválido'; error ''"$_aux_text"''; }
  BSSID=${BSSID^^}
fi
for nombre in CANAL ESCANEO_SEG MINUTOS DEAUTH; do
  valor=${!nombre}
  if [ -n "$valor" ]; then
    [[ "$valor" =~ ^[0-9]+$ ]] && [ "${#valor}" -le 4 ] || { _aux_text= ; t _aux_text capture.args.integer '{value} debe ser un entero' value "$nombre"; error ''"$_aux_text"''; }
    printf -v "$nombre" '%d' "$((10#$valor))"
  fi
done
[ -z "$CANAL" ] || { [ "$CANAL" -ge 1 ] && [ "$CANAL" -le 233 ]; } || { _aux_text= ; t _aux_text capture.args.channel 'canal fuera de 1..233'; error ''"$_aux_text"''; }
[ "$ESCANEO_SEG" -ge 5 ] && [ "$ESCANEO_SEG" -le 1200 ] || { _aux_text= ; t _aux_text capture.args.scan 'escaneo fuera de 5..1200 s'; error ''"$_aux_text"''; }
[ "$MINUTOS" -ge 1 ] && [ "$MINUTOS" -le 600 ] || { _aux_text= ; t _aux_text capture.args.duration 'duración fuera de 1..600 min'; error ''"$_aux_text"''; }
[ "$DEAUTH" -ge 0 ] && [ "$DEAUTH" -le 3 ] || { _aux_text= ; t _aux_text capture.args.deauth_count '--deauth admite 1..3'; error ''"$_aux_text"''; }
case "$BANDA" in bg|a|abg) ;; *) { _aux_text= ; t _aux_text capture.args.band '--banda debe ser bg, a o abg'; error ''"$_aux_text"''; };; esac
[ "$DEAUTH" -eq 0 ] || [ -n "$BSSID" ] || { _aux_text= ; t _aux_text capture.args.deauth_target '--deauth requiere --bssid explícito'; error ''"$_aux_text"''; }
[ -n "$SSID" ] || [ -n "$CANAL" ] || { _aux_text= ; t _aux_text capture.args.channel_required 'con sólo --bssid indica también --canal'; error ''"$_aux_text"''; }

if [ -z "$SALIDA_DIR" ]; then
  usuario=${SUDO_USER:-${USER:-root}}
  casa=$(getent passwd "$usuario" | cut -d: -f6 || true)
  [ -n "$casa" ] || casa=$HOME
  SALIDA_DIR="$casa/capturas_wifi"
fi

if [ "$SECO" -eq 1 ]; then
  info "interfaz=$INTERFAZ · SSID=${SSID:-sin indicar} · BSSID=${BSSID:-por resolver} · canal=${CANAL:-por resolver}"
  info "banda=$BANDA · escaneo=${ESCANEO_SEG}s · captura=${MINUTOS}min · deauth=$DEAUTH"
  { _aux_text= ; t _aux_text capture.plan.format 'salida de captura={value}' value "$([ "$SOLO_CAPTURA" -eq 1 ] && printf 'cap' || printf 'cap + 22000')"; info ''"$_aux_text"''; }
  info "salida=$SALIDA_DIR"
  if [ -z "$BSSID" ] || [ -z "$CANAL" ]; then
    _aux_channel_suffix=
    if [ -n "$CANAL" ]; then
      t _aux_channel_suffix capture.plan.channel_suffix 'en el canal {channel}' channel "$CANAL"
      _aux_channel_suffix=" $_aux_channel_suffix"
    fi
    { _aux_text= ; t _aux_text capture.plan.scan 'se hará un escaneo pasivo para resolver el AP{value}' value "$_aux_channel_suffix"; info ''"$_aux_text"''; }
  fi
  exit 0
fi

[ "$EUID" -eq 0 ] || { _aux_text= ; t _aux_text capture.check.root 'ejecuta la captura con sudo; --dry-run funciona sin root'; error ''"$_aux_text"''; }
for herramienta in airodump-ng iw python3; do
  command -v "$herramienta" >/dev/null 2>&1 || { _aux_text=; t _aux_text capture.check.missing_tool 'falta {tool}' tool "$herramienta"; error ''"$_aux_text"; }
done
[ "$SOLO_CAPTURA" -eq 1 ] || command -v hcxpcapngtool >/dev/null 2>&1 || { _aux_text= ; t _aux_text capture.check.converter 'falta hcxpcapngtool; usa --solo-captura si quieres conservar sólo el .cap'; error ''"$_aux_text"''; }
[ "$DEAUTH" -eq 0 ] || command -v aireplay-ng >/dev/null 2>&1 || { _aux_text= ; t _aux_text capture.check.aireplay 'falta aireplay-ng'; error ''"$_aux_text"''; }
umask 077
[ ! -L "$SALIDA_DIR" ] || { _aux_text= ; t _aux_text capture.check.output_symlink 'el directorio de salida no puede ser un enlace simbólico'; error ''"$_aux_text"''; }
BASE_NUEVA=0
if [ ! -d "$SALIDA_DIR" ]; then mkdir -p -- "$SALIDA_DIR"; BASE_NUEVA=1; fi
SALIDA_DIR=$(readlink -f -- "$SALIDA_DIR")
RUN_DIR=$(mktemp -d "$SALIDA_DIR/$(date +%Y%m%d_%H%M%S)_wifi.XXXXXX")

parar_pid(){
  local pid=$1
  if [ -n "$pid" ]; then
    if kill -0 "$pid" 2>/dev/null; then kill -INT "$pid" 2>/dev/null || true; fi
    wait "$pid" 2>/dev/null || true
  fi
}

limpiar(){
  local rc=$?
  trap - EXIT INT TERM
  parar_pid "$SCAN_PID"
  parar_pid "$CAP_PID"
  if [ "$MANTENER_MONITOR" -eq 1 ]; then
    [ -n "$MON_IFACE" ] && { _aux_text= ; t _aux_text capture.monitor.kept 'modo monitor mantenido activo en {value} (así lo pediste)' value "$MON_IFACE"; info ''"$_aux_text"''; }
  elif [ "$MON_CREADA" -eq 1 ] && [ -n "$MON_IFACE" ]; then
    airmon-ng stop "$MON_IFACE" >/dev/null 2>&1 || true
  fi
  if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then
    find "$RUN_DIR" -maxdepth 1 -type f \( -name 'scan-*' -o -name 'captura-*.csv' -o -name 'todos.22000' \) -delete
    if [[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "${SUDO_GID:-}" =~ ^[0-9]+$ ]]; then
      chown -R "${SUDO_UID}:${SUDO_GID}" "$RUN_DIR" || true
      [ "$BASE_NUEVA" -eq 0 ] || chown "${SUDO_UID}:${SUDO_GID}" "$SALIDA_DIR" || true
    fi
    { _aux_text= ; t _aux_text capture.output.saved 'archivos conservados en {value}' value "$RUN_DIR"; info ''"$_aux_text"''; }
  fi
  exit "$rc"
}
trap limpiar EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

monitores(){ iw dev | awk '$1=="Interface" {nombre=$2} $1=="type" && $2=="monitor" {print nombre}'; }
es_monitor(){ iw dev "$1" info 2>/dev/null | awk '$1=="type" && $2=="monitor" {ok=1} END {exit !ok}'; }

if es_monitor "$INTERFAZ"; then
  MON_IFACE=$INTERFAZ
else
  command -v airmon-ng >/dev/null 2>&1 || { _aux_text= ; t _aux_text capture.monitor.missing_airmon 'falta airmon-ng'; error ''"$_aux_text"''; }
  antes=$(monitores)
  { _aux_text= ; t _aux_text capture.monitor.activating 'activando modo monitor en {value}' value "$INTERFAZ"; info ''"$_aux_text"''; }
  airmon-ng start "$INTERFAZ" >"$RUN_DIR/monitor.log" 2>&1 || { _aux_text= ; t _aux_text capture.monitor.failed 'airmon-ng no pudo activar monitor; revisa {value}/monitor.log' value "$RUN_DIR"; error ''"$_aux_text"''; }
  if es_monitor "$INTERFAZ"; then
    MON_IFACE=$INTERFAZ
  else
    nuevos=()
    while IFS= read -r candidato; do
      [ -n "$candidato" ] || continue
      if ! printf '%s\n' "$antes" | grep -Fxq -- "$candidato"; then nuevos+=("$candidato"); fi
    done < <(monitores)
    [ ${#nuevos[@]} -eq 1 ] || { _aux_text= ; t _aux_text capture.monitor.ambiguous 'no se pudo identificar una única interfaz monitor nueva'; error ''"$_aux_text"''; }
    MON_IFACE=${nuevos[0]}
  fi
  MON_CREADA=1
fi
info "monitor=$MON_IFACE"

if [ -z "$BSSID" ] || [ -z "$CANAL" ]; then
  sintonizacion=(--band "$BANDA")
  if [ -n "$CANAL" ]; then
    sintonizacion=(--channel "$CANAL")
    { _aux_text= ; t _aux_text capture.scan.channel 'escaneando {value}s en canal {detail}' value "${ESCANEO_SEG}" detail "$CANAL"; info ''"$_aux_text"''; }
  else
    { _aux_text= ; t _aux_text capture.scan.band 'escaneando {value}s en banda {detail}' value "${ESCANEO_SEG}" detail "$BANDA"; info ''"$_aux_text"''; }
  fi
  # airodump-ng repinta la pantalla sin parar; redirigirla a un archivo puede
  # consumir decenas de GB aun durante una captura breve.
  airodump-ng "${sintonizacion[@]}" --output-format csv --write-interval 1 \
    -w "$RUN_DIR/scan" "$MON_IFACE" >/dev/null 2>&1 &
  SCAN_PID=$!
  sleep "$ESCANEO_SEG"
  parar_pid "$SCAN_PID"; SCAN_PID=
  [ -f "$RUN_DIR/scan-01.csv" ] || { _aux_text= ; t _aux_text capture.scan.no_csv 'el escaneo no creó CSV; comprueba la interfaz'; error ''"$_aux_text"''; }
  selector=(seleccionar "$RUN_DIR/scan-01.csv")
  [ -z "$SSID" ] || selector+=(--ssid "$SSID")
  [ -z "$BSSID" ] || selector+=(--bssid "$BSSID")
  [ -z "$CANAL" ] || selector+=(--canal "$CANAL")
  seleccion=$(python3 "$SCRIPT_DIR/wifi_capture_utils.py" "${selector[@]}") || exit 2
  read -r mac_encontrada canal_encontrado <<<"$seleccion"
  BSSID=$mac_encontrada
  CANAL=$canal_encontrado
fi
info "objetivo: BSSID=$BSSID · canal=$CANAL · SSID=${SSID:-no indicado}"

airodump-ng --channel "$CANAL" --bssid "$BSSID" --output-format pcap,csv \
  -w "$RUN_DIR/captura" "$MON_IFACE" >/dev/null 2>&1 &
CAP_PID=$!
if [ "$DEAUTH" -gt 0 ]; then
  sleep 5
  { _aux_text= ; t _aux_text capture.deauth.sending 'enviando {value} tandas de desconexión al BSSID indicado expresamente' value "$DEAUTH"; info ''"$_aux_text"''; }
  aireplay-ng --ignore-negative-one -0 "$DEAUTH" -a "$BSSID" "$MON_IFACE" >"$RUN_DIR/deauth.log" 2>&1 || \
    { _aux_text= ; t _aux_text capture.deauth.failed 'no se pudo completar --deauth; la captura pasiva continúa'; info ''"$_aux_text"''; }
fi
{ _aux_text= ; t _aux_text capture.run.duration 'capturando durante {value} min' value "$MINUTOS"; info ''"$_aux_text"''; }
sleep "$((MINUTOS * 60))"
parar_pid "$CAP_PID"; CAP_PID=
CAP_FILE="$RUN_DIR/captura-01.cap"
[ -s "$CAP_FILE" ] || { _aux_text= ; t _aux_text capture.run.no_capture 'no se generó una captura .cap'; error ''"$_aux_text"''; }

if [ "$SOLO_CAPTURA" -eq 1 ]; then
  { _aux_text= ; t _aux_text capture.output.unconverted 'captura guardada sin conversión WPA 22000'; info ''"$_aux_text"''; }
  { _aux_text= ; t _aux_text capture.output.next_step 'Siguiente paso, por separado:'; printf '%s%s%s' '' "$_aux_text" '
  '; }
  printf '%q ' "$SCRIPT_DIR/auditor_generico.sh" --tipo wifi "$CAP_FILE"
  printf '\n'
  exit 0
fi

HASH_TODOS="$RUN_DIR/todos.22000"
HASH_OBJETIVO="$RUN_DIR/objetivo.22000"
if ! hcxpcapngtool -o "$HASH_TODOS" "$CAP_FILE" >"$RUN_DIR/conversion.log" 2>&1 || [ ! -s "$HASH_TODOS" ]; then
  { _aux_text= ; t _aux_text capture.output.no_material 'captura guardada; no se obtuvo material WPA 22000 utilizable'; info ''"$_aux_text"''; }
  exit 3
fi
set +e
filtro=(filtrar "$HASH_TODOS" "$HASH_OBJETIVO" --bssid "$BSSID")
[ -z "$SSID" ] || filtro+=(--ssid "$SSID")
resumen=$(python3 "$SCRIPT_DIR/wifi_capture_utils.py" "${filtro[@]}")
filtrado_rc=$?
set -e
rm -f -- "$HASH_TODOS"
if [ "$filtrado_rc" -ne 0 ]; then
  { _aux_text= ; t _aux_text capture.output.no_target_material 'captura guardada; no hay PMKID/EAPOL válido del objetivo seleccionado'; info ''"$_aux_text"''; }
  exit 3
fi
{ _aux_text= ; t _aux_text capture.output.material 'material del objetivo: {value}' value "$resumen"; info ''"$_aux_text"''; }
{ _aux_text= ; t _aux_text capture.output.next_step 'Siguiente paso, por separado:'; printf '%s%s%s' '' "$_aux_text" '
  '; }
printf '%q ' "$SCRIPT_DIR/auditor_generico.sh" --tipo wifi --motor hashcat "$HASH_OBJETIVO"
printf '\n'
