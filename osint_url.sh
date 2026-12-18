#!/usr/bin/env bash
# osint_url.sh — análisis de infraestructura de una URL (phishing/OSINT)
# Parte del kit-auditoria-claves (v1.28.0). Sin privilegios ni APIs con cuenta.
#
# Pasos: cadena de redirecciones con cabeceras por salto (Server, X-ServerIndex,
# Via, cookies), certificado TLS, DNS (A/AAAA/CNAME/NS/TXT), rDNS y RDAP de
# cada IP (dueño/ASN/abuse), RDAP del dominio (registrar, alta, caducidad),
# título y marcas bancarias de la página final, y opcionalmente ping/traza.
#
# Privacidad (--privado):
#   directo (def.) — el destino ve tu IP y tu resolver DNS hace las consultas
#   doh           — DNS cifrado (DNS-over-HTTPS, Cloudflare y Quad9 de reserva):
#                   tu ISP no ve las
#                   consultas; el destino sigue viendo tu IP
#   tor           — HTTP y RDAP por el SOCKS5 de Tor (127.0.0.1:9050) y DNS por
#                   DoH sobre Tor: el destino ve la salida de Tor, no tu IP.
#                   ping y traza se desactivan (ICMP/UDP no pasan por Tor).
#
# Códigos de salida: 0 análisis completado (aunque algún paso falle, se avisa),
# 2 error de uso, 3 URL inalcanzable (ni DNS ni HTTP respondieron).
set -u

SCRIPT_DIR=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
source "$SCRIPT_DIR/i18n.sh"
i18n_cargar

VERSION_OSINT=1.0
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
MARCAS='caixa|santander|bbva|unicaja|sabadell|bankinter|openbank|ing\.es|tripleguia|ibercaja|abanca|banco|banca|seguridad social|aeat|agencia tributaria|paypal|movistar|orange|masmovil|endesa|iberdrola|vueling|iberia|renfe'

info(){ printf '[i] %s\n' "$*"; }
ok(){ printf '[+] %s\n' "$*"; }
aviso(){ printf '[!] %s\n' "$*" >&2; }
err(){ printf '[-] %s\n' "$*" >&2; }

uso(){
  _aux_text=
t _aux_text aux.osint_url.help 'uso: osint_url.sh URL|FICHERO [--url URL] [--todo] [--dns] [--http] [--asn]{newline}                   [--whois] [--ping] [--traza] [--privado directo|doh|tor]{newline}                   [--max-saltos N] [--dry-run]{newline}  sin banderas de paso se hacen dns+http+asn+whois; --todo añade ping y traza{newline}  --url es equivalente a la posición (útil si la URL empieza por «-»)' newline $'\n'
printf '%s\n' "$_aux_text"
}

# ---------- argumentos ----------
URL= PASO_DNS=1 PASO_HTTP=1 PASO_ASN=1 PASO_WHOIS=1 PASO_PING=0 PASO_TRAZA=0
PRIVADO=directo MAX_SALTOS=10 SECO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --url) [ $# -ge 2 ] || { { _aux_text= ; t _aux_text osint.args.url_value 'falta valor para --url'; err ''"$_aux_text"''; }; exit 2; }; URL=$2; shift 2;;
    --todo) PASO_PING=1 PASO_TRAZA=1; shift;;
    --dns) PASO_DNS=1; shift;;
    --http) PASO_HTTP=1; shift;;
    --asn) PASO_ASN=1; shift;;
    --whois) PASO_WHOIS=1; shift;;
    --ping) PASO_PING=1; shift;;
    --traza) PASO_TRAZA=1; shift;;
    --privado) [ $# -ge 2 ] || { { _aux_text= ; t _aux_text osint.args.privacy_value 'falta valor para --privado'; err ''"$_aux_text"''; }; exit 2; }
             case "$2" in directo|doh|tor) PRIVADO=$2;; *) err '--privado: directo|doh|tor'; exit 2;; esac
             shift 2;;
    --max-saltos) [ $# -ge 2 ] || { { _aux_text= ; t _aux_text osint.args.hops_value 'falta valor para --max-saltos'; err ''"$_aux_text"''; }; exit 2; }
             [[ "$2" =~ ^[0-9]+$ ]] || { { _aux_text= ; t _aux_text osint.args.hops_number '--max-saltos debe ser un número'; err ''"$_aux_text"''; }; exit 2; }
             MAX_SALTOS=$2; shift 2;;
    --dry-run) SECO=1; shift;;
    -h|--help) uso; exit 0;;
    -*) { _aux_text= ; t _aux_text osint.args.unknown 'opción desconocida: {value}' value "$1"; err ''"$_aux_text"''; }; uso; exit 2;;
    *) [ -z "$URL" ] || { { _aux_text= ; t _aux_text osint.args.duplicate_url 'dos URLs'; err ''"$_aux_text"''; }; exit 2; }; URL=$1; shift;;
  esac
done
[ -n "$URL" ] || { { _aux_text= ; t _aux_text osint.args.missing_url 'falta la URL'; err ''"$_aux_text"''; }; uso; exit 2; }
case "$URL" in
  *://*) ;;
  *) URL="https://$URL";;
esac

# SOCKS para curl si Tor
CURL=(curl -s -A "$UA" -m 15)
if [ "$PRIVADO" = tor ]; then
  if ! timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9050' 2>/dev/null; then
    { _aux_text= ; t _aux_text osint.privacy.tor_unavailable 'Tor no escuchando en 127.0.0.1:9050 (arranca tor o usa --privado directo|doh)'; err ''"$_aux_text"''; }
    exit 2
  fi
  CURL+=(--socks5-hostname 127.0.0.1:9050)
  PASO_PING=0 PASO_TRAZA=0
fi

if [ "$SECO" = 1 ]; then
  { _aux_text= ; t _aux_text osint.plan.heading 'Plan para {value} (privado: {detail}, saltos máximos: {extra}):' value "$URL" detail "$PRIVADO" extra "$MAX_SALTOS"; echo ''"$_aux_text"''; }
  [ "$PASO_DNS" = 1 ] && echo "  - DNS $( [ "$PRIVADO" = directo ] && { _aux_text= ; t _aux_text osint.dns.system_resolver '(resolver del sistema)'; echo ''"$_aux_text"''; } || echo '(DoH Cloudflare/Quad9)' )"
  [ "$PASO_HTTP" = 1 ] && { _aux_text= ; t _aux_text osint.plan.http '- cadena HTTP hasta {value} saltos + certificado TLS + título/marcas de la página final' value "$MAX_SALTOS"; echo '  '"$_aux_text"''; }
  [ "$PASO_ASN" = 1 ] && { _aux_text= ; t _aux_text osint.plan.ip '- rDNS + RDAP de cada IP (dueño, ASN, contacto abuse)'; echo '  '"$_aux_text"''; }
  [ "$PASO_WHOIS" = 1 ] && { _aux_text= ; t _aux_text osint.plan.domain '- RDAP del dominio (registrar, alta, caducidad)'; echo '  '"$_aux_text"''; }
  [ "$PASO_PING" = 1 ] && { _aux_text=; t _aux_text osint.plan.ping 'ping (3 paquetes)'; echo '  - '"$_aux_text"; }
  [ "$PASO_TRAZA" = 1 ] && { _aux_text=; t _aux_text osint.plan.trace 'traceroute (16 saltos)'; echo '  - '"$_aux_text"; }
  [ "$PRIVADO" = tor ] && { _aux_text= ; t _aux_text osint.privacy.tor_note 'nota: ping y traza se desactivan con tor'; echo '  '"$_aux_text"''; }
  exit 0
fi

# ---------- utilidades ----------
es_ip(){ [[ "$1" =~ ^(\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(\.[0-9]{1,3}){3})$ ]]; }
host_de(){ printf '%s' "$1" | sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##; s#^[^/@]*@##; s#[:/].*$##; s#^\[##; s#\]$##'; }

doh(){ # doh TIPO NOMBRE -> líneas de respuesta (vacío si nada o fallo)
  # Cloudflare primero: el JSON de Quad9 en :5053 responde vacío a veces
  local t=$1 n=$2 j servidor
  for servidor in cloudflare-dns.com dns.quad9.net; do
    j=$("${CURL[@]}" -H 'accept: application/dns-json' \
        "https://${servidor}/dns-query?name=${n}&type=${t}" 2>/dev/null)
    j=$(printf '%s' "$j" | jq -r '(.Answer // [])[] | select(.type!=5) | .data' 2>/dev/null)
    [ -n "$j" ] && { printf '%s\n' "$j"; return; }
  done
}

dns_consulta(){ # dns_consulta TIPO NOMBRE -> líneas
  local t=$1 n=$2
  if [ "$PRIVADO" != directo ]; then doh "$t" "$n"; return; fi
  dig +short +time=3 +tries=1 "$t" "$n" 2>/dev/null
}

IPS_VISTAS=()
apunta_ip(){ local ip=${1//[\[\]]/}; local v
  for v in "${IPS_VISTAS[@]+"${IPS_VISTAS[@]}"}"; do [ "$v" = "$ip" ] && return; done
  IPS_VISTAS+=("$ip"); }

# ---------- DNS ----------
HOST=$(host_de "$URL")
VIVO=0
if [ "$PASO_DNS" = 1 ]; then
  { _aux_text= ; t _aux_text osint.dns.heading 'DNS de {value}{detail}' value "$HOST" detail "$( [ "$PRIVADO" = directo ] && { _aux_text=; t _aux_text osint.dns.system_resolver '(resolver del sistema)'; printf '%s%s%s' ' ' "$_aux_text" '
'; } || echo ' (DoH Cloudflare/Quad9)' )"; info ''"$_aux_text"''; }
  if es_ip "$HOST"; then
    { _aux_text= ; t _aux_text osint.dns.ip_literal 'el host ya es una IP; paso DNS omitido'; info '  '"$_aux_text"''; }
    apunta_ip "$HOST"; VIVO=1
  else
    a=$(dns_consulta A "$HOST"); aaaa=$(dns_consulta AAAA "$HOST")
    cn=$(dns_consulta CNAME "$HOST"); ns=$(dns_consulta NS "$HOST"); txt=$(dns_consulta TXT "$HOST")
    [ -n "$cn" ] && printf '  CNAME: %s\n' "$cn"
    [ -n "$a" ] && { printf '  A: %s\n' $a; while read -r ip; do apunta_ip "$ip"; done <<<"$a"; VIVO=1; }
    [ -n "$aaaa" ] && printf '  AAAA: %s\n' $aaaa
    [ -n "$ns" ] && printf '  NS: %s\n' $(head -3 <<<"$ns")
    [ -n "$txt" ] && printf '  TXT: %s\n' "$(head -2 <<<"$txt" | cut -c1-100)"
    [ -z "$a$aaaa" ] && { _aux_text= ; t _aux_text osint.dns.unresolved '{value} no resuelve a ninguna dirección' value "$HOST"; aviso '  '"$_aux_text"''; }
  fi
fi

# ---------- HTTP: cadena de redirecciones ----------
CADENA=()
if [ "$PASO_HTTP" = 1 ]; then
  { _aux_text= ; t _aux_text osint.http.heading 'Cadena HTTP (hasta {value} saltos):' value "$MAX_SALTOS"; info ''"$_aux_text"''; }
  u=$URL vistos_url=
  for ((i=0; i<=MAX_SALTOS; i++)); do
    case " $vistos_url " in *" $u "*) { _aux_text= ; t _aux_text osint.http.loop 'bucle de redirecciones en {value}' value "$u"; aviso '  '"$_aux_text"''; }; break;; esac
    vistos_url+=" $u"
    hdr=$(mktemp)
    cuerpo=$("${CURL[@]}" -D "$hdr" -w '\n%{http_code} %{remote_ip}' "$u" 2>/dev/null)
    rc=$?
    if [ "$rc" != 0 ]; then
      case $rc in
        6) t motivo osint.http.reason_unresolved 'nombre no resuelve';;
        7) t motivo osint.http.reason_refused 'conexión rechazada';;
        28) t motivo osint.http.reason_timeout 'sin respuesta (timeout)';;
        35|60) t motivo osint.http.reason_tls 'fallo TLS';;
        *) motivo="curl rc=$rc";;
      esac
      { _aux_text= _aux_field_value= _aux_field_detail=; printf -v _aux_field_value %s "$u"; printf -v _aux_field_detail %s "$motivo"; t _aux_text osint.http.no_response '{value} → sin respuesta ({detail})' value "$_aux_field_value" detail "$_aux_field_detail"; printf '%s%s%s' '  ' "$_aux_text" '
'; }
      rm -f "$hdr"; [ $i = 0 ] || VIVO=1
      break
    fi
    VIVO=1
    est=$(tail -1 <<<"$cuerpo" | cut -d' ' -f1)
    rip=$(tail -1 <<<"$cuerpo" | cut -d' ' -f2)
    [ -n "$rip" ] && apunta_ip "$rip"
    cuerpo=${cuerpo:0:200000}
    srv=$(sed -n 's/^[Ss]erver: *//p' "$hdr" | tr -d '\r' | head -1)
    loc=$(sed -n 's/^[Ll]ocation: *//p' "$hdr" | tr -d '\r' | head -1)
    xsi=$(sed -n -E 's/^[Xx]-[Ss]erver-?[Ii]ndex: *//p' "$hdr" | tr -d '\r' | head -1)
    via=$(sed -n 's/^[Vv]ia: *//p' "$hdr" | tr -d '\r' | head -1)
    ck=$(sed -n 's/^[Ss]et-[Cc]ookie: *\([^=;]*\).*/\1/p' "$hdr" | tr -d '\r' | paste -sd, -)
    extra=""
    [ -n "$srv" ] && extra+=" server=$srv"
    [ -n "$xsi" ] && extra+=" x-server-index=$xsi"
    [ -n "$via" ] && extra+=" via=$via"
    [ -n "$ck" ] && extra+=" cookies=$ck"
    printf '  %s → %s%s\n' "$u" "$est" "$extra"
    CADENA+=("$u|$est")
    if [ -z "$loc" ]; then
      # página final: título y marcas
      titulo=$(printf '%s' "$cuerpo" | grep -oiE '<title>[^<]{1,120}' | head -1 | sed 's/<[Tt][Ii][Tt][Ll][Ee]>//')
      [ -n "$titulo" ] && { _aux_text= _aux_field_value=; printf -v _aux_field_value %s "$titulo"; t _aux_text osint.http.title 'título de la página final: {value}' value "$_aux_field_value"; printf '%s%s%s' '  ' "$_aux_text" '
'; }
      marcas=$(printf '%s' "$cuerpo" | grep -oiE "$MARCAS" | sort -u | paste -sd, - | cut -c1-160)
      [ -n "$marcas" ] && { _aux_text= _aux_field_value=; printf -v _aux_field_value %s "$marcas"; t _aux_text osint.http.brands 'marcas detectadas: {value}' value "$_aux_field_value"; printf '%s%s%s' '  ' "$_aux_text" '
'; }
      # certificado TLS
      if [[ "$u" == https://* ]]; then
        tls=$(echo | timeout 12 openssl s_client -connect "$(host_de "$u"):443" -servername "$(host_de "$u")" 2>/dev/null)
        emisor=$(printf '%s' "$tls" | sed -n 's/^ *issuer=//p' | tail -1 | cut -c1-160)
        cad=$(printf '%s' "$tls" | sed -n '/-----BEGIN CERTIFICATE-----/,$p' \
              | openssl x509 -enddate -noout 2>/dev/null | cut -d= -f2-)
        [ -n "$emisor" ] && { _aux_text= _aux_field_value= _aux_field_detail=; printf -v _aux_field_value %s "$emisor"; printf -v _aux_field_detail %s "$cad"; t _aux_text osint.http.tls 'TLS {value}{newline}  TLS caduca: {detail}' value "$_aux_field_value" detail "$_aux_field_detail" newline $'\n'; printf '%s%s%s' '  ' "$_aux_text" '
'; }
      fi
      rm -f "$hdr"; break
    fi
    # Location relativa → absoluta
    case "$loc" in
      *://*) u=$loc;;
      /*) u=$(printf '%s' "$u" | sed -E 's#^([a-zA-Z][a-zA-Z0-9+.-]*://[^/]+).*#\1#')$loc;;
      *) u=$(printf '%s' "$u" | sed -E 's#^([a-zA-Z][a-zA-Z0-9+.-]*://[^/]+/).*#\1#')$loc;;
    esac
    rm -f "$hdr"
  done
fi

# ---------- ASN / rDNS por IP ----------
if [ "$PASO_ASN" = 1 ] && [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  { _aux_text= ; t _aux_text osint.ip.heading 'Origen de las IPs contactadas:'; info ''"$_aux_text"''; }
  for ip in "${IPS_VISTAS[@]}"; do
    case "$ip" in
      127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|::1)
        { _aux_text= _aux_field_value=; printf -v _aux_field_value %s "$ip"; t _aux_text osint.ip.local '{value} — dirección local/reservada (RDAP omitido)' value "$_aux_field_value"; printf '%s%s%s' '  ' "$_aux_text" '
'; }; continue;;
    esac
    rd=''
    [ "$PRIVADO" != tor ] && rd=$(dig +short -x "$ip" 2>/dev/null | head -1)
    j=$("${CURL[@]}" -L "https://rdap.org/ip/$ip" 2>/dev/null)
    org=$(printf '%s' "$j" | jq -r '[.entities[]? | .vcardArray[1][]? | select(.[0]=="fn")][0][3] // empty' 2>/dev/null | head -1)
    net=$(printf '%s' "$j" | jq -r '.name // empty' 2>/dev/null)
    ab=$(printf '%s' "$j" | jq -r '[.entities[]? | .vcardArray[1][]? | select(.[0]=="email")][0][3] // empty' 2>/dev/null | head -1)
    printf '  %s' "$ip"
    [ -n "$rd" ] && printf '  rdns=%s' "$rd"
    t _aux_net osint.ip.network 'red={value}' value "$net"
    t _aux_owner osint.ip.owner 'dueño={value}' value "$org"
    [ -n "$net" ] && printf '  %s' "$_aux_net"
    [ -n "$org" ] && printf '  %s' "$_aux_owner"
    [ -n "$ab" ] && printf '  abuse=%s' "$ab"
    printf '\n'
  done
fi

# ---------- RDAP del dominio ----------
if [ "$PASO_WHOIS" = 1 ] && ! es_ip "$HOST"; then
  # el dominio registrado es el padre del CNAME/host: quitamos subdominios
  # con heurística simple de dos niveles (si el TLD es de 2 partes, tres)
  dom=$(printf '%s' "$HOST" | awk -F. '{if (NF<=2) print $0; else {n=NF; if ($n ~ /^(co|com|org|gob|edu|net)\.[a-z][a-z]$/) print $(n-2)"."$(n-1)"."$n; else print $(n-1)"."$n}}')
  { _aux_text= ; t _aux_text osint.domain.heading 'Registro de {value}:' value "$dom"; info ''"$_aux_text"''; }
  j=$("${CURL[@]}" -L "https://rdap.org/domain/$dom" 2>/dev/null)
  reg=$(printf '%s' "$j" | jq -r '[.entities[]? | select(.roles? // [] | index("registrar")) | .vcardArray[1][]? | select(.[0]=="fn")][0][3] // "sin dato"' 2>/dev/null)
  alta=$(printf '%s' "$j" | jq -r '[.events[]? | select(.eventAction=="registration")][0].eventDate // "sin dato"' 2>/dev/null)
  cad=$(printf '%s' "$j" | jq -r '[.events[]? | select(.eventAction=="expiration")][0].eventDate // "sin dato"' 2>/dev/null)
  if [ "$reg" = "sin dato" ] && [ "$alta" = "sin dato" ]; then
    { _aux_text= ; t _aux_text osint.domain.no_rdap 'sin RDAP público para la TLD de {value} (quienis de la IANA vía rdap.org)' value "$dom"; aviso '  '"$_aux_text"''; }
  fi
  t _aux_missing osint.domain.missing 'sin dato'
  reg_visible=$reg; alta_visible=$alta; cad_visible=$cad
  [ "$reg" = 'sin dato' ] && reg_visible=$_aux_missing
  [ "$alta" = 'sin dato' ] && alta_visible=$_aux_missing
  [ "$cad" = 'sin dato' ] && cad_visible=$_aux_missing
  t _aux_registration osint.domain.registration 'alta={value}' value "$alta_visible"
  t _aux_expiration osint.domain.expiration 'caduca={value}' value "$cad_visible"
  printf '  registrar=%s\n  %s\n  %s\n' "$reg_visible" "$_aux_registration" "$_aux_expiration"
  if [ "$alta" != "sin dato" ]; then
    dias=$(( ( $(date +%s) - $(date -d "${alta:0:10}" +%s 2>/dev/null || echo 0) ) / 86400 ))
    [ "$dias" -ge 0 ] && [ "$dias" -le 90 ] && { _aux_text= ; t _aux_text osint.domain.young 'dominio de menos de 90 días ({value}): señal típica de phishing' value "$dias"; aviso '  '"$_aux_text"''; }
  fi
fi

# ---------- ping / traza ----------
if [ "$PASO_PING" = 1 ] && [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  t _aux_text osint.ping.heading 'Ping a {ip}:' ip "${IPS_VISTAS[0]}"
  info "$_aux_text"
  ping -c 3 -W 2 "${IPS_VISTAS[0]}" 2>&1 | tail -2 | sed 's/^/  /'
fi
if [ "$PASO_TRAZA" = 1 ] && [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  { _aux_text=; t _aux_text osint.trace.heading 'Traza a {ip} (16 saltos):' ip "${IPS_VISTAS[0]}"; info ''"$_aux_text"; }
  if command -v traceroute >/dev/null 2>&1; then
    traceroute -m 16 -q 1 -w 2 "${IPS_VISTAS[0]}" 2>&1 | sed 's/^/  /'
  else
    { _aux_text= ; t _aux_text osint.trace.missing 'traceroute no instalado'; aviso '  '"$_aux_text"''; }
  fi
fi

# ---------- resumen ----------
echo
{ _aux_text=; t _aux_text osint.summary.heading RESUMEN; info ''"$_aux_text"; }
[ "${#CADENA[@]}" -gt 0 ] && for e in "${CADENA[@]}"; do printf '  %s\n' "${e//|/ → }"; done
if [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  { _aux_text= _aux_field_value=; printf -v _aux_field_value %s "${IPS_VISTAS[*]}"; t _aux_text osint.summary.ips 'IPs contactadas: {value}' value "$_aux_field_value"; printf '%s%s%s' '  ' "$_aux_text" '
'; }
  ultimo=${IPS_VISTAS[-1]}
  case "$ultimo" in
    104.*|172.6[4-9].*|172.7[01].*|173.*|199.*|162.158.*|188.114.9[67].*)
      { _aux_text= ; t _aux_text osint.summary.cloudflare 'la última IP parece de Cloudflare: el hosting original queda oculto tras el proxy'; aviso '  '"$_aux_text"''; }
      ;;
  esac
fi
[ "$VIVO" = 1 ] || { { _aux_text= ; t _aux_text osint.summary.unreachable 'ningún paso alcanzó el destino'; aviso ''"$_aux_text"''; }; exit 3; }
exit 0
