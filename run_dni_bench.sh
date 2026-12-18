#!/usr/bin/env bash
# Comparativa secuencial de motores sobre el MISMO espacio DNI (formato
# 00000000T, orden idéntico en los cuatro casos, así que el índice del
# hallazgo y los segundos son directamente comparables).
#
#   1) diccionario   wordlists/dni_mayusculas.txt (10^8 líneas, CPU)
#   2) brute-cpu     espacio DNI generado al vuelo (CPU, multiproceso)
#   3) brute-gpu     kernel HIP (--dni mayus)
#   4) brute-both    particionado 84 % GPU / 16 % CPU
#
# Uso:  ./run_dni_bench.sh [ruta.pfx]   (por defecto, el de MARTINEZ_GOMEZ)
# Cada modo se ejecuta con AUDITOR_CERT_MAX=0 (sin tope) y se cronometra;
# el resumen queda también en bench_dni_<fecha>.log junto al script.
set -u

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
source "$SCRIPT_DIR/i18n.sh"
i18n_cargar

KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUTA=${1:-/home/ignacia/Descargas/MARTINEZ_GOMEZ_GLORIA___48619515E_v2.pfx}
WL="$KIT/wordlists/dni_mayusculas.txt"
SALIDA="$KIT/bench_dni_$(date +%Y%m%d_%H%M%S).log"

[ -f "$RUTA" ] || { { _aux_text= ; t _aux_text bench.check.missing_certificate 'certificado inexistente: {value}' value "$RUTA"; echo '[-] '"$_aux_text"''; } >&2; exit 2; }
[ -f "$WL" ]   || { { _aux_text= ; t _aux_text bench.check.missing_dictionary 'falta {value} (regenera los 10^8 DNIs)' value "$WL"; echo '[-] '"$_aux_text"''; } >&2; exit 2; }

resumen=()
ejec(){  # ejec "nombre" comando…  → ejecuta, cronometra y acumula el resumen
  local nombre=$1; shift
  local t0 t1 rc dur
  printf '\n=== %s ===\n' "$nombre" | tee -a "$SALIDA"
  t0=$(date +%s%N)
  AUDITOR_CERT_MAX=0 "$@" 2>&1 | tee -a "$SALIDA"
  rc=${PIPESTATUS[0]}
  t1=$(date +%s%N)
  dur=$(( (t1 - t0) / 1000000 ))   # milisegundos
  { _aux_text= _aux_field_value= _aux_field_detail= _aux_field_extra=; printf -v _aux_field_value %s "$nombre"; printf -v _aux_field_detail %d "$rc"; printf -v _aux_field_extra %.1f "$(echo "$dur" | awk '{print $1/1000}')"; t _aux_text bench.output.duration '[{value}] rc={detail} duración={extra} s' value "$_aux_field_value" detail "$_aux_field_detail" extra "$_aux_field_extra"; printf '%s%s%s' '' "$_aux_text" '
'; } | tee -a "$SALIDA"
  resumen+=("$(printf '%-46s %8.1f s  (rc=%d)' "$nombre" "$(echo "$dur" | awk '{print $1/1000}')" "$rc")")
}

{ _aux_text= ; t _aux_text bench.output.heading 'Benchmark DNI sobre: {value}' value "$RUTA"; echo ''"$_aux_text"''; } | tee "$SALIDA"
t _aux_text bench.engine.dictionary '1) diccionario dni_mayusculas.txt'
ejec "$_aux_text" \
  "$KIT/auditor_generico.sh" --tipo cert-crack --modo dictionary \
  --ruta "$RUTA" --wl "$WL"
t _aux_text bench.engine.cpu '2) fuerza bruta CPU (00000000T)'
ejec "$_aux_text" \
  "$KIT/auditor_generico.sh" --tipo cert-crack --modo brute-cpu \
  --ruta "$RUTA" --dni-formato mayus
t _aux_text bench.engine.gpu '3) fuerza bruta GPU (00000000T)'
ejec "$_aux_text" \
  "$KIT/auditor_generico.sh" --tipo cert-crack --modo brute-gpu \
  --ruta "$RUTA" --dni-formato mayus
t _aux_text bench.engine.hybrid '4) fuerza bruta mixta CPU+GPU (00000000T)'
ejec "$_aux_text" \
  "$KIT/auditor_generico.sh" --tipo cert-crack --modo brute-both \
  --ruta "$RUTA" --dni-formato mayus

{ _aux_text=; t _aux_text bench.output.summary RESUMEN; printf '%s%s%s' '
=== ' "$_aux_text" ' ===
'; } | tee -a "$SALIDA"
printf '%s\n' "${resumen[@]}" | tee -a "$SALIDA"
{ _aux_text= ; t _aux_text bench.output.log 'log completo: {value}' value "$SALIDA"; echo ''"$_aux_text"''; }
