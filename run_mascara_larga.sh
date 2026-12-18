#!/usr/bin/env bash
# Ataque de máscara alfanumérica larga (10-12 por defecto) con pausa y
# reanudación. Cada longitud es una sesión hashcat independiente: al
# detenerse (Ctrl-C o --parar) hashcat deja el punto exacto en un .restore
# y la siguiente ejecución continúa donde lo dejó.
#
# Uso:
#   ./run_mascara_larga.sh --hash hash.22000                  # longitudes 10,11,12
#   ./run_mascara_larga.sh --hash h.22000 --longitudes 10-12 --charset '?l?u?d'
#   ./run_mascara_larga.sh --hash h.22000 --parar             # pausa ordenada
#   ./run_mascara_larga.sh --hash h.22000 --estado            # progreso
#
# Estado, log y pot quedan en --dir (por defecto ~/ataques_mascara, fuera
# del repositorio). Las sesiones separan objetivo y configuración.
set -euo pipefail

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
source "$SCRIPT_DIR/i18n.sh"
i18n_cargar
umask 077

HC="${AUDITOR_HASHCAT:-$HOME/.local/share/hashcat-7.1.2/hashcat}"
[ -x "$HC" ] || HC=$(command -v hashcat)
[ -d /opt/rocm/lib ] && export LD_LIBRARY_PATH="/opt/rocm/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

uso(){ _aux_text=; t _aux_text aux.run_mascara_larga.help 'Ataque de máscara alfanumérica larga (10-12 por defecto) con pausa y{newline}reanudación. Cada longitud es una sesión hashcat independiente: al{newline}detenerse (Ctrl-C o --parar) hashcat deja el punto exacto en un .restore{newline}y la siguiente ejecución continúa donde lo dejó.{newline}{newline}Uso:{newline}  ./run_mascara_larga.sh --hash hash.22000                  # longitudes 10,11,12{newline}  ./run_mascara_larga.sh --hash h.22000 --longitudes 10-12 --charset '"'"'?l?u?d'"'"'{newline}  ./run_mascara_larga.sh --hash h.22000 --parar             # pausa ordenada{newline}  ./run_mascara_larga.sh --hash h.22000 --estado            # progreso{newline}{newline}Estado, log y pot quedan en --dir (por defecto ~/ataques_mascara, fuera{newline}del repositorio). Las sesiones separan objetivo y configuración.' newline $'\n'; printf '%s\n' "$_aux_text"; exit "${1:-0}"; }

HASH="" DIR="$HOME/ataques_mascara" LONGS="10,11,12" CHARSET='?l?u?d'
MODO=22000 W="" ACCION="atacar"
while [ $# -gt 0 ]; do
  case "$1" in
    --hash) HASH=${2:?}; shift 2;;
    --dir) DIR=${2:?}; shift 2;;
    --longitudes) LONGS=${2:?}; shift 2;;
    --charset) CHARSET=${2:?}; shift 2;;
    --modo) MODO=${2:?}; shift 2;;
    --workload) W=${2:?}; shift 2;;
    --parar) ACCION=parar; shift;;
    --estado) ACCION=estado; shift;;
    --help|-h) uso 0;;
    *) { _aux_text= ; t _aux_text mask.args.unknown 'opción desconocida: {value}' value "$1"; echo ''"$_aux_text"''; } >&2; uso 2;;
  esac
done
[ -n "$HASH" ] || { { _aux_text=; t _aux_text mask.args.hash_required 'falta --hash'; echo ''"$_aux_text"; } >&2; uso 2; }
[ -f "$HASH" ] || { { _aux_text= ; t _aux_text mask.args.missing_hash 'no existe el hash: {value}' value "$HASH"; echo ''"$_aux_text"''; } >&2; exit 2; }
[[ "$MODO" =~ ^[0-9]{1,8}$ ]] || { { _aux_text= ; t _aux_text mask.args.mode 'modo inválido'; echo ''"$_aux_text"''; } >&2; exit 2; }
MODO=$((10#$MODO))
[[ "$LONGS" =~ ^[0-9]{1,2}([,-][0-9]{1,2})*$ ]] || { { _aux_text= ; t _aux_text mask.args.lengths 'longitudes inválidas'; echo ''"$_aux_text"''; } >&2; exit 2; }
[ -z "$W" ] || [[ "$W" =~ ^[1-4]$ ]] || { { _aux_text= ; t _aux_text mask.args.workload 'workload fuera de 1..4'; echo ''"$_aux_text"''; } >&2; exit 2; }
[ -n "$CHARSET" ] && [ "${#CHARSET}" -le 256 ] || { { _aux_text= ; t _aux_text mask.args.charset 'charset inválido'; echo ''"$_aux_text"''; } >&2; exit 2; }
# resolver a ruta absoluta ANTES de cd: con rutas relativas el hash dejaría
# de apuntar al archivo original tras cambiar de directorio
HASH=$(readlink -f "$HASH")
HC=$(readlink -f "$HC")
mkdir -p "$DIR"
DIR=$(cd "$DIR" && pwd)
cd "$DIR"   # hashcat 7.1.2 escribe <sesion>.restore en el cwd
lista=$(python3 - "$LONGS" "$SCRIPT_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from i18n import t
valor = sys.argv[1]
if '-' in valor:
    if ',' in valor or valor.count('-') != 1:
        sys.exit(t('mask.args.range_or_list', 'usa un rango o una lista de longitudes'))
    inicio, fin = map(int, valor.split('-'))
    if not 1 <= inicio <= fin <= 64:
        sys.exit(t('mask.args.range_bounds', 'rango de longitudes fuera de 1..64'))
    longitudes = range(inicio, fin + 1)
else:
    longitudes = list(dict.fromkeys(map(int, valor.split(','))))
    if any(not 1 <= n <= 64 for n in longitudes):
        sys.exit(t('mask.args.length_bounds', 'longitudes fuera de 1..64'))
print(' '.join(map(str, longitudes)))
PY
)
OBJ_ID=$(python3 - "$HASH" "$MODO" "$CHARSET" "$DIR" "$W" <<'PY'
import hashlib, json, sys
contenido = hashlib.sha256()
with open(sys.argv[1], 'rb') as archivo:
    for bloque in iter(lambda: archivo.read(65536), b''):
        contenido.update(bloque)
identidad = json.dumps([*sys.argv[1:], contenido.hexdigest()], ensure_ascii=True).encode()
print(hashlib.sha256(identidad).hexdigest()[:24])
PY
)
POT="$DIR/$OBJ_ID.potfile"
sesion(){ printf 'm%s_%s_l%s' "$MODO" "$OBJ_ID" "$1"; }

case "$ACCION" in
  parar)
    for L in $lista; do
      if pkill -TERM -f "hashcat.*--session $(sesion "$L")( |$)" 2>/dev/null; then
        { _aux_text= ; t _aux_text mask.run.pause_requested 'pausa pedida a la sesión {value} (SIGTERM; guarda .restore)' value "$(sesion "$L")"; echo '[i] '"$_aux_text"''; }
      fi
    done
    exit 0;;
  estado)
    for L in $lista; do
      s=$(sesion "$L")
      printf '%s: ' "$s"
      if pgrep -f "hashcat.*--session $s( |$)" >/dev/null 2>&1; then
        { _aux_text= ; t _aux_text mask.run.running 'EN EJECUCIÓN.'; printf '%s%s%s' '' "$_aux_text" ' '; }
      fi
      if [ -f "$DIR/$s.restore" ]; then
        { _aux_text= ; t _aux_text mask.run.restore_exists 'hay .restore (se reanuda relanzando el script)'; echo ''"$_aux_text"''; }
        tail -c 4000 "$DIR/$s.log" 2>/dev/null | grep -E 'Status|Progress|Speed' | tail -2 | sed 's/^/    /' || true
      elif [ -f "$DIR/$s.log" ]; then
        { _aux_text=; t _aux_text mask.run.completed 'agotada (ver {path})' path "$DIR/$s.log"; echo ''"$_aux_text"; }
      else
        { _aux_text= ; t _aux_text mask.run.not_started 'sin empezar'; echo ''"$_aux_text"''; }
      fi
    done
    [ -s "$POT" ] && { _aux_text= ; t _aux_text mask.run.private_findings 'hallazgos privados en {value}' value "$POT"; echo ''"$_aux_text"''; } || true
    exit 0;;
esac

for L in $lista; do
  s=$(sesion "$L")
  if pgrep -f "hashcat.*--session $s( |$)" >/dev/null 2>&1; then
    { _aux_text= ; t _aux_text mask.run.already_running '{value} ya en ejecución; usa --parar antes de relanzar' value "$(sesion "$L")"; echo '[i] '"$_aux_text"''; }
    continue
  fi
  mask=""
  for ((posicion=0; posicion<L; posicion++)); do mask+=$CHARSET; done
  wopt=(); [ -n "$W" ] && wopt=(-w "$W")
  rst="$DIR/$s.restore"
  set +e
  if [ -f "$rst" ]; then
    { _aux_text= ; t _aux_text mask.run.resuming 'reanudando longitud {value} desde {detail}' value "$L" detail "$rst"; echo '[i] '"$_aux_text"''; }
    "$HC" --restore --session "$s" \
      --restore-file-path "$rst" --potfile-path "$POT" --status --status-timer 60 \
      2>&1 | tee -a "$DIR/$s.log"
  else
    { _aux_text= ; t _aux_text mask.run.starting 'iniciando longitud {value} (máscara {detail}×{extra})' value "$L" detail "${CHARSET}" extra "${L}"; echo '[i] '"$_aux_text"''; }
    "$HC" -m "$MODO" "$HASH" -a 3 "$mask" "${wopt[@]}" --session "$s" \
      --restore-file-path "$rst" --potfile-path "$POT" --status --status-timer 60 \
      2>&1 | tee -a "$DIR/$s.log"
  fi
  rc=${PIPESTATUS[0]}
  set -e
  case $rc in
    0) { _aux_text= ; t _aux_text mask.run.found 'clave encontrada (longitud {value}); pot: {detail}' value "$L" detail "$POT"; echo '[+] '"$_aux_text"''; }; exit 0;;
    1) { _aux_text= ; t _aux_text mask.run.exhausted 'longitud {value} agotada sin hallazgo' value "$L"; echo '[i] '"$_aux_text"''; };;
    *) { _aux_text= ; t _aux_text mask.run.interrupted 'longitud {value} interrumpida (código {detail}); estado en {extra}/{context}.restore — relanza este script para reanudar' value "$L" detail "$rc" extra "$DIR" context "$s"; echo '[!] '"$_aux_text"''; }; exit "$rc";;
  esac
done
{ _aux_text= ; t _aux_text mask.run.finished 'todas las longitudes agotadas sin hallazgo'; echo '[i] '"$_aux_text"''; }
