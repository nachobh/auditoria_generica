#!/usr/bin/env bash
# Cargador no interactivo compartido. El llamador resuelve/exporta el idioma.
# SCRIPT_DIR apunta al directorio del kit, no al directorio de trabajo.
declare -A I18N_TXT=()
I18N_CARGADO=0
IDIOMA=${AUDITOR_IDIOMA:-es}
case "$IDIOMA" in es|en) ;; *) IDIOMA=es;; esac

i18n_cargar(){
  [ "$I18N_CARGADO" -eq 1 ] && return 0
  I18N_CARGADO=1
  local sep=$'\037' marca= rec= resto= lang= clave= txt=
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

# t VARIABLE clave respaldo [campo valor ...]: asigna sin subshell.
t(){
  local _v=$1 _k=$2 _r=$3
  shift 3
  i18n_cargar
  local _tpl="${I18N_TXT[$IDIOMA.$_k]-${I18N_TXT[es.$_k]-$_r}}"
  local _out= _resto= _pre= _nombre= _val= _i= _encontrado= _n=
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

tr_(){ local _x=; t _x "$@"; printf '%s' "$_x"; }
