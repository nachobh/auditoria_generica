#!/usr/bin/env bash
# Clon con diálogos dialog del auditor genérico: ES el mismo guion
# (auditor_generico.sh) arrancado con AUDITOR_UI=dialog. El menú se pinta en la
# terminal y cada pregunta sale además en un diálogo dialog (ncurses, funciona en cualquier terminal sin X): navegable con
# flechas/joystick o con teclado en pantalla (onboard). Cancelar en un menú
# equivale a 0) Volver; cancelar en una caja de texto deja el valor por
# defecto. Ejecutar con sudo para los modos que tocan la tarjeta WiFi.
DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
exec env AUDITOR_UI=dialog bash "$DIR/auditor_generico.sh" "$@"
