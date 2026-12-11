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

VERSION_OSINT=1.0
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
MARCAS='caixa|santander|bbva|unicaja|sabadell|bankinter|openbank|ing\.es|tripleguia|ibercaja|abanca|banco|banca|seguridad social|aeat|agencia tributaria|paypal|movistar|orange|masmovil|endesa|iberdrola|vueling|iberia|renfe'

info(){ printf '[i] %s\n' "$*"; }
ok(){ printf '[+] %s\n' "$*"; }
aviso(){ printf '[!] %s\n' "$*" >&2; }
err(){ printf '[-] %s\n' "$*" >&2; }

uso(){
  cat <<'EOF'
uso: osint_url.sh URL|FICHERO [--url URL] [--todo] [--dns] [--http] [--asn]
                   [--whois] [--ping] [--traza] [--privado directo|doh|tor]
                   [--max-saltos N] [--dry-run]
  sin banderas de paso se hacen dns+http+asn+whois; --todo añade ping y traza
  --url es equivalente a la posición (útil si la URL empieza por «-»)
EOF
}

# ---------- argumentos ----------
URL= PASO_DNS=1 PASO_HTTP=1 PASO_ASN=1 PASO_WHOIS=1 PASO_PING=0 PASO_TRAZA=0
PRIVADO=directo MAX_SALTOS=10 SECO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --url) [ $# -ge 2 ] || { err 'falta valor para --url'; exit 2; }; URL=$2; shift 2;;
    --todo) PASO_PING=1 PASO_TRAZA=1; shift;;
    --dns) PASO_DNS=1; shift;;
    --http) PASO_HTTP=1; shift;;
    --asn) PASO_ASN=1; shift;;
    --whois) PASO_WHOIS=1; shift;;
    --ping) PASO_PING=1; shift;;
    --traza) PASO_TRAZA=1; shift;;
    --privado) [ $# -ge 2 ] || { err 'falta valor para --privado'; exit 2; }
             case "$2" in directo|doh|tor) PRIVADO=$2;; *) err '--privado: directo|doh|tor'; exit 2;; esac
             shift 2;;
    --max-saltos) [ $# -ge 2 ] || { err 'falta valor para --max-saltos'; exit 2; }
             [[ "$2" =~ ^[0-9]+$ ]] || { err '--max-saltos debe ser un número'; exit 2; }
             MAX_SALTOS=$2; shift 2;;
    --dry-run) SECO=1; shift;;
    -h|--help) uso; exit 0;;
    -*) err "opción desconocida: $1"; uso; exit 2;;
    *) [ -z "$URL" ] || { err 'dos URLs'; exit 2; }; URL=$1; shift;;
  esac
done
[ -n "$URL" ] || { err 'falta la URL'; uso; exit 2; }
case "$URL" in
  *://*) ;;
  *) URL="https://$URL";;
esac

# SOCKS para curl si Tor
CURL=(curl -s -A "$UA" -m 15)
if [ "$PRIVADO" = tor ]; then
  if ! timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9050' 2>/dev/null; then
    err 'Tor no escuchando en 127.0.0.1:9050 (arranca tor o usa --privado directo|doh)'
    exit 2
  fi
  CURL+=(--socks5-hostname 127.0.0.1:9050)
  PASO_PING=0 PASO_TRAZA=0
fi

if [ "$SECO" = 1 ]; then
  echo "Plan para $URL (privado: $PRIVADO, saltos máximos: $MAX_SALTOS):"
  [ "$PASO_DNS" = 1 ] && echo "  - DNS $( [ "$PRIVADO" = directo ] && echo '(resolver del sistema)' || echo '(DoH Cloudflare/Quad9)' )"
  [ "$PASO_HTTP" = 1 ] && echo "  - cadena HTTP hasta $MAX_SALTOS saltos + certificado TLS + título/marcas de la página final"
  [ "$PASO_ASN" = 1 ] && echo "  - rDNS + RDAP de cada IP (dueño, ASN, contacto abuse)"
  [ "$PASO_WHOIS" = 1 ] && echo "  - RDAP del dominio (registrar, alta, caducidad)"
  [ "$PASO_PING" = 1 ] && echo "  - ping (3 paquetes)"
  [ "$PASO_TRAZA" = 1 ] && echo "  - traceroute (16 saltos)"
  [ "$PRIVADO" = tor ] && echo "  nota: ping y traza se desactivan con tor"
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
  info "DNS de $HOST$( [ "$PRIVADO" = directo ] && echo ' (resolver del sistema)' || echo ' (DoH Cloudflare/Quad9)' )"
  if es_ip "$HOST"; then
    info "  el host ya es una IP; paso DNS omitido"
    apunta_ip "$HOST"; VIVO=1
  else
    a=$(dns_consulta A "$HOST"); aaaa=$(dns_consulta AAAA "$HOST")
    cn=$(dns_consulta CNAME "$HOST"); ns=$(dns_consulta NS "$HOST"); txt=$(dns_consulta TXT "$HOST")
    [ -n "$cn" ] && printf '  CNAME: %s\n' "$cn"
    [ -n "$a" ] && { printf '  A: %s\n' $a; while read -r ip; do apunta_ip "$ip"; done <<<"$a"; VIVO=1; }
    [ -n "$aaaa" ] && printf '  AAAA: %s\n' $aaaa
    [ -n "$ns" ] && printf '  NS: %s\n' $(head -3 <<<"$ns")
    [ -n "$txt" ] && printf '  TXT: %s\n' "$(head -2 <<<"$txt" | cut -c1-100)"
    [ -z "$a$aaaa" ] && aviso "  $HOST no resuelve a ninguna dirección"
  fi
fi

# ---------- HTTP: cadena de redirecciones ----------
CADENA=()
if [ "$PASO_HTTP" = 1 ]; then
  info "Cadena HTTP (hasta $MAX_SALTOS saltos):"
  u=$URL vistos_url=
  for ((i=0; i<=MAX_SALTOS; i++)); do
    case " $vistos_url " in *" $u "*) aviso "  bucle de redirecciones en $u"; break;; esac
    vistos_url+=" $u"
    hdr=$(mktemp)
    cuerpo=$("${CURL[@]}" -D "$hdr" -w '\n%{http_code} %{remote_ip}' "$u" 2>/dev/null)
    rc=$?
    if [ "$rc" != 0 ]; then
      case $rc in
        6) motivo='nombre no resuelve';;
        7) motivo='conexión rechazada';;
        28) motivo='sin respuesta (timeout)';;
        35|60) motivo='fallo TLS';;
        *) motivo="curl rc=$rc";;
      esac
      printf '  %s → sin respuesta (%s)\n' "$u" "$motivo"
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
      [ -n "$titulo" ] && printf '  título de la página final: %s\n' "$titulo"
      marcas=$(printf '%s' "$cuerpo" | grep -oiE "$MARCAS" | sort -u | paste -sd, - | cut -c1-160)
      [ -n "$marcas" ] && printf '  marcas detectadas: %s\n' "$marcas"
      # certificado TLS
      if [[ "$u" == https://* ]]; then
        tls=$(echo | timeout 12 openssl s_client -connect "$(host_de "$u"):443" -servername "$(host_de "$u")" 2>/dev/null)
        emisor=$(printf '%s' "$tls" | sed -n 's/^ *issuer=//p' | tail -1 | cut -c1-160)
        cad=$(printf '%s' "$tls" | sed -n '/-----BEGIN CERTIFICATE-----/,$p' \
              | openssl x509 -enddate -noout 2>/dev/null | cut -d= -f2-)
        [ -n "$emisor" ] && printf '  TLS %s\n  TLS caduca: %s\n' "$emisor" "$cad"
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
  info "Origen de las IPs contactadas:"
  for ip in "${IPS_VISTAS[@]}"; do
    case "$ip" in
      127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|::1)
        printf '  %s — dirección local/reservada (RDAP omitido)\n' "$ip"; continue;;
    esac
    rd=''
    [ "$PRIVADO" != tor ] && rd=$(dig +short -x "$ip" 2>/dev/null | head -1)
    j=$("${CURL[@]}" -L "https://rdap.org/ip/$ip" 2>/dev/null)
    org=$(printf '%s' "$j" | jq -r '[.entities[]? | .vcardArray[1][]? | select(.[0]=="fn")][0][3] // empty' 2>/dev/null | head -1)
    net=$(printf '%s' "$j" | jq -r '.name // empty' 2>/dev/null)
    ab=$(printf '%s' "$j" | jq -r '[.entities[]? | .vcardArray[1][]? | select(.[0]=="email")][0][3] // empty' 2>/dev/null | head -1)
    printf '  %s' "$ip"
    [ -n "$rd" ] && printf '  rdns=%s' "$rd"
    [ -n "$net" ] && printf '  red=%s' "$net"
    [ -n "$org" ] && printf '  dueño=%s' "$org"
    [ -n "$ab" ] && printf '  abuse=%s' "$ab"
    printf '\n'
  done
fi

# ---------- RDAP del dominio ----------
if [ "$PASO_WHOIS" = 1 ] && ! es_ip "$HOST"; then
  # el dominio registrado es el padre del CNAME/host: quitamos subdominios
  # con heurística simple de dos niveles (si el TLD es de 2 partes, tres)
  dom=$(printf '%s' "$HOST" | awk -F. '{if (NF<=2) print $0; else {n=NF; if ($n ~ /^(co|com|org|gob|edu|net)\.[a-z][a-z]$/) print $(n-2)"."$(n-1)"."$n; else print $(n-1)"."$n}}')
  info "Registro de $dom:"
  j=$("${CURL[@]}" -L "https://rdap.org/domain/$dom" 2>/dev/null)
  reg=$(printf '%s' "$j" | jq -r '[.entities[]? | select(.roles? // [] | index("registrar")) | .vcardArray[1][]? | select(.[0]=="fn")][0][3] // "sin dato"' 2>/dev/null)
  alta=$(printf '%s' "$j" | jq -r '[.events[]? | select(.eventAction=="registration")][0].eventDate // "sin dato"' 2>/dev/null)
  cad=$(printf '%s' "$j" | jq -r '[.events[]? | select(.eventAction=="expiration")][0].eventDate // "sin dato"' 2>/dev/null)
  if [ "$reg" = "sin dato" ] && [ "$alta" = "sin dato" ]; then
    aviso "  sin RDAP público para la TLD de $dom (quienis de la IANA vía rdap.org)"
  fi
  printf '  registrar=%s\n  alta=%s\n  caduca=%s\n' "$reg" "$alta" "$cad"
  if [ "$alta" != "sin dato" ]; then
    dias=$(( ( $(date +%s) - $(date -d "${alta:0:10}" +%s 2>/dev/null || echo 0) ) / 86400 ))
    [ "$dias" -ge 0 ] && [ "$dias" -le 90 ] && aviso "  dominio de menos de 90 días ($dias): señal típica de phishing"
  fi
fi

# ---------- ping / traza ----------
if [ "$PASO_PING" = 1 ] && [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  info "Ping a ${IPS_VISTAS[0]}:"
  ping -c 3 -W 2 "${IPS_VISTAS[0]}" 2>&1 | tail -2 | sed 's/^/  /'
fi
if [ "$PASO_TRAZA" = 1 ] && [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  info "Traza a ${IPS_VISTAS[0]} (16 saltos):"
  if command -v traceroute >/dev/null 2>&1; then
    traceroute -m 16 -q 1 -w 2 "${IPS_VISTAS[0]}" 2>&1 | sed 's/^/  /'
  else
    aviso "  traceroute no instalado"
  fi
fi

# ---------- resumen ----------
echo
info "RESUMEN"
[ "${#CADENA[@]}" -gt 0 ] && for e in "${CADENA[@]}"; do printf '  %s\n' "${e//|/ → }"; done
if [ "${#IPS_VISTAS[@]}" -gt 0 ]; then
  printf '  IPs contactadas: %s\n' "${IPS_VISTAS[*]}"
  ultimo=${IPS_VISTAS[-1]}
  case "$ultimo" in
    104.*|172.6[4-9].*|172.7[01].*|173.*|199.*|162.158.*|188.114.9[67].*)
      aviso "  la última IP parece de Cloudflare: el hosting original queda oculto tras el proxy"
      ;;
  esac
fi
[ "$VIVO" = 1 ] || { aviso 'ningún paso alcanzó el destino'; exit 3; }
exit 0
