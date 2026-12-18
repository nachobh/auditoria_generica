#!/usr/bin/env bash
# Evidencia pasiva de WPS en un AP propio o expresamente autorizado.
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
source "$SCRIPT_DIR/i18n.sh"
i18n_cargar
INTERFAZ=
BSSID=
CANAL=
OBSERVAR_SEG=20
CAPTURA_SEG=15
SALIDA_DIR=${AUDITOR_CAPTURAS_DIR:-}
SECO=0
RUN_DIR=
MON_IFACE=
MON_CREADA=0
CAP_PID=

error(){ printf 'Error: %s\n' "$*" >&2; exit 2; }
info(){ printf '[i] %s\n' "$*"; }

uso(){
_aux_text=
t _aux_text aux.run_captura_wifi_wps.help 'Observa WPS de un AP y guarda una captura breve si lo anuncia.{newline}{newline}Uso:{newline}  sudo ./run_captura_wifi_wps.sh --interfaz wlan0 --bssid 02:11:22:33:44:55 --canal 6{newline}{newline}Opciones:{newline}  --interfaz NOMBRE       interfaz WiFi; acepta una ya en modo monitor{newline}  --bssid MAC            AP elegido expresamente{newline}  --canal N              canal del AP (1..233){newline}  --observar-seg N       duración de observación WPS (5..1200; por defecto 20){newline}  --captura-seg N        duración de la captura de evidencia (5..600; por defecto 15){newline}  --salida DIR           directorio privado de resultados{newline}  --dry-run              muestra el plan sin root, radio ni archivos{newline}  --help                 esta ayuda{newline}{newline}Sólo se observa tráfico. Un anuncio WPS no demuestra que el método PIN esté{newline}habilitado ni que sea vulnerable. No se prueban PIN ni se obtiene la clave WPA.' newline $'\n'
printf '%s\n' "$_aux_text"
}

valor(){ [ $# -ge 2 ] && [[ "$2" != --* ]] || { _aux_text= ; t _aux_text capture.args.missing_value 'falta valor para {value}' value "$1"; error ''"$_aux_text"''; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) uso; exit 0;;
    --dry-run) SECO=1; shift;;
    --interfaz|--bssid|--canal|--observar-seg|--captura-seg|--salida)
      valor "$@"
      case "$1" in
        --interfaz) INTERFAZ=$2;; --bssid) BSSID=$2;; --canal) CANAL=$2;;
        --observar-seg) OBSERVAR_SEG=$2;; --captura-seg) CAPTURA_SEG=$2;;
        --salida) SALIDA_DIR=$2;;
      esac
      shift 2;;
    *) { _aux_text= ; t _aux_text capture.wps.unknown_option 'opción desconocida: {value}' value "$1"; error ''"$_aux_text"''; };;
  esac
done

[[ "$INTERFAZ" =~ ^[A-Za-z0-9_.-]+$ ]] || { _aux_text= ; t _aux_text capture.args.interface 'indica una --interfaz válida'; error ''"$_aux_text"''; }
[[ "$BSSID" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || { _aux_text= ; t _aux_text capture.wps.bssid 'indica un --bssid válido'; error ''"$_aux_text"''; }
BSSID=${BSSID^^}
for nombre in CANAL OBSERVAR_SEG CAPTURA_SEG; do
  numero=${!nombre}
  [[ "$numero" =~ ^[0-9]+$ ]] && [ "${#numero}" -le 4 ] || { _aux_text= ; t _aux_text capture.args.integer '{value} debe ser un entero' value "$nombre"; error ''"$_aux_text"''; }
  printf -v "$nombre" '%d' "$((10#$numero))"
done
[ "$CANAL" -ge 1 ] && [ "$CANAL" -le 233 ] || { _aux_text= ; t _aux_text capture.args.channel 'canal fuera de 1..233'; error ''"$_aux_text"''; }
[ "$OBSERVAR_SEG" -ge 5 ] && [ "$OBSERVAR_SEG" -le 1200 ] || { _aux_text= ; t _aux_text capture.wps.observation_range 'observación fuera de 5..1200 s'; error ''"$_aux_text"''; }
[ "$CAPTURA_SEG" -ge 5 ] && [ "$CAPTURA_SEG" -le 600 ] || { _aux_text= ; t _aux_text capture.wps.capture_range 'captura fuera de 5..600 s'; error ''"$_aux_text"''; }

if [ -z "$SALIDA_DIR" ]; then
  usuario=${SUDO_USER:-${USER:-root}}
  casa=$(getent passwd "$usuario" | cut -d: -f6 || true)
  [ -n "$casa" ] || casa=$HOME
  SALIDA_DIR="$casa/capturas_wifi"
fi

if [ "$SECO" -eq 1 ]; then
  info "interfaz=$INTERFAZ · BSSID=$BSSID · canal=$CANAL"
  { _aux_text= ; t _aux_text capture.wps.plan 'observación pasiva={value}s · captura de evidencia={detail}s si se observa WPS' value "${OBSERVAR_SEG}" detail "${CAPTURA_SEG}"; info ''"$_aux_text"''; }
  info "salida=$SALIDA_DIR"
  exit 0
fi

[ "$EUID" -eq 0 ] || { _aux_text= ; t _aux_text capture.wps.root 'ejecuta la observación con sudo; --dry-run funciona sin root'; error ''"$_aux_text"''; }
WASH_BIN=$(command -v wash || true)
if [ -z "$WASH_BIN" ] && [ -n "${SUDO_USER:-}" ]; then
  casa_sudo=$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)
  if [ -n "$casa_sudo" ] && [ -x "$casa_sudo/.local/bin/wash" ]; then
    WASH_BIN="$casa_sudo/.local/bin/wash"
  fi
fi
[ -n "$WASH_BIN" ] || { _aux_text= ; t _aux_text capture.wps.missing_wash 'falta wash (paquete reaver o instalación en ~/.local/bin/wash)'; error ''"$_aux_text"''; }
for herramienta in airodump-ng iw timeout stdbuf python3; do
  command -v "$herramienta" >/dev/null 2>&1 || { _aux_text=; t _aux_text capture.check.missing_tool 'falta {tool}' tool "$herramienta"; error ''"$_aux_text"; }
done
umask 077
[ ! -L "$SALIDA_DIR" ] || { _aux_text= ; t _aux_text capture.check.output_symlink 'el directorio de salida no puede ser un enlace simbólico'; error ''"$_aux_text"''; }
BASE_NUEVA=0
if [ ! -d "$SALIDA_DIR" ]; then mkdir -p -- "$SALIDA_DIR"; BASE_NUEVA=1; fi
SALIDA_DIR=$(readlink -f -- "$SALIDA_DIR")
RUN_DIR=$(mktemp -d "$SALIDA_DIR/$(date +%Y%m%d_%H%M%S)_wps.XXXXXX")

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
  parar_pid "$CAP_PID"
  if [ "$MON_CREADA" -eq 1 ] && [ -n "$MON_IFACE" ]; then
    airmon-ng stop "$MON_IFACE" >/dev/null 2>&1 || true
  fi
  if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then
    find "$RUN_DIR" -maxdepth 1 -type f -name 'reaver.db*' -delete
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
  airmon-ng start "$INTERFAZ" >"$RUN_DIR/monitor.log" 2>&1 || { _aux_text= ; t _aux_text capture.wps.monitor_failed 'airmon-ng no pudo activar monitor'; error ''"$_aux_text"''; }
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

{ _aux_text= ; t _aux_text capture.wps.observing 'observando WPS de {value} en canal {detail} durante {extra}s' value "$BSSID" detail "$CANAL" extra "${OBSERVAR_SEG}"; info ''"$_aux_text"''; }
# wash en modo survey es pasivo. Su salida se filtra en memoria para no guardar
# otros SSID/BSSID ni repetir el error de logs de decenas de GB.
set +e
( cd "$RUN_DIR" && timeout --signal=INT --kill-after=3s "$OBSERVAR_SEG" \
  stdbuf -oL "$WASH_BIN" -u -i "$MON_IFACE" -c "$CANAL" 2>/dev/null ) | \
  python3 "$SCRIPT_DIR/wps_capture_utils.py" --bssid "$BSSID" --canal "$CANAL" \
    >"$RUN_DIR/estado_wps.txt"
codigos=("${PIPESTATUS[@]}")
set -e
if [ "${codigos[0]}" -ne 0 ] && [ "${codigos[0]}" -ne 124 ]; then
  { _aux_text= ; t _aux_text capture.wps.wash_failed 'wash falló (código {value}); no se puede determinar el estado WPS' value "${codigos[0]}"; error ''"$_aux_text"''; }
fi
if [ "${codigos[1]}" -eq 3 ]; then
  printf 'WPS no observado en %s segundos; resultado no concluyente.\n' \
    "$OBSERVAR_SEG" >"$RUN_DIR/estado_wps.txt"
  { _aux_text= ; t _aux_text capture.wps.unobserved 'no se observó WPS en el AP durante esta ventana; estado no concluyente'; info ''"$_aux_text"''; }
  exit 3
fi
[ "${codigos[1]}" -eq 0 ] || { _aux_text= ; t _aux_text capture.wps.parse_failed 'no se pudo interpretar la salida de wash'; error ''"$_aux_text"''; }
read -r version bloqueo <"$RUN_DIR/estado_wps.txt"
printf 'WPS anunciado: sí\nVersión: %s\nBloqueo informado: %s\nWPS PIN: no verificado\n' \
  "$version" "$bloqueo" >"$RUN_DIR/estado_wps.txt"
{ _aux_text= ; t _aux_text capture.wps.advertised 'WPS anunciado: versión={value} · bloqueo informado={detail}' value "$version" detail "$bloqueo"; info ''"$_aux_text"''; }
{ _aux_text= ; t _aux_text capture.wps.not_verified 'esto no confirma que WPS PIN acepte intentos'; info ''"$_aux_text"''; }

airodump-ng --channel "$CANAL" --bssid "$BSSID" --output-format pcap \
  -w "$RUN_DIR/wps_evidencia" "$MON_IFACE" >/dev/null 2>&1 &
CAP_PID=$!
sleep "$CAPTURA_SEG"
parar_pid "$CAP_PID"; CAP_PID=
[ -s "$RUN_DIR/wps_evidencia-01.cap" ] || { _aux_text= ; t _aux_text capture.wps.no_capture 'no se generó la captura de evidencia'; error ''"$_aux_text"''; }
set +e
( cd "$RUN_DIR" && timeout 10s "$WASH_BIN" -f "$RUN_DIR/wps_evidencia-01.cap" 2>/dev/null ) | \
  python3 "$SCRIPT_DIR/wps_capture_utils.py" --bssid "$BSSID" --canal "$CANAL" \
    >"$RUN_DIR/wps_captura.txt"
verificacion=("${PIPESTATUS[@]}")
set -e
if [ "${verificacion[0]}" -eq 0 ] && [ "${verificacion[1]}" -eq 0 ]; then
  printf 'Anuncio WPS presente en captura: sí\n' >>"$RUN_DIR/estado_wps.txt"
  { _aux_text= ; t _aux_text capture.wps.confirmed 'anuncio WPS confirmado en la captura'; info ''"$_aux_text"''; }
else
  printf 'Anuncio WPS presente en captura: no confirmado\n' >>"$RUN_DIR/estado_wps.txt"
  { _aux_text= ; t _aux_text capture.wps.partial 'la captura no confirmó el anuncio WPS; conserva sólo evidencia parcial'; info ''"$_aux_text"''; }
fi
rm -f -- "$RUN_DIR/wps_captura.txt"
{ _aux_text= ; t _aux_text capture.wps.saved 'captura guardada: {value}/wps_evidencia-01.cap' value "$RUN_DIR"; info ''"$_aux_text"''; }
