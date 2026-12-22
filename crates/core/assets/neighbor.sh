
SELF=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$SELF" ] || exit 0
probe() {
  ip=$1
  [ "$ip" = "$SELF" ] && return
  raw=$(echo | timeout 4 openssl s_client -connect "$ip:443" -tls1_3 -alpn h2 2>/dev/null | tr -d '\000') || true
  echo "$raw" | grep -q "BEGIN CERTIFICATE" || return
  names=$(echo "$raw" | openssl x509 -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/.*DNS:\([^ ]*\).*/\1/p' | grep -v '^\*' | head -5)
  for n in $names; do
    getent ahostsv4 "$n" 2>/dev/null | awk '{print $1}' | grep -qx "$ip" || continue
    out=$(echo | timeout 4 openssl s_client -connect "$ip:443" -servername "$n" -tls1_3 -alpn h2 -verify_return_error 2>&1 | tr -d '\000') || continue
    echo "$out" | grep -q "ALPN protocol: h2" || continue
    echo "$out" | grep -q "X25519" || continue
    echo "$ip $n"; return
  done
}
export -f probe; export SELF
if [ -n "$CHECK_IP" ]; then probe "$CHECK_IP"; exit 0; fi
seq 1 254 | sed "s/^/${SELF%.*}./" | xargs -P 48 -I{} bash -c 'probe {}' 2>/dev/null
