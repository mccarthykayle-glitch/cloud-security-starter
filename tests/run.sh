#!/usr/bin/env bash
# Test every file here. Needs Linux with these tools: sudo, sshd, nginx,
# openssl, curl, shellcheck, cfn-lint and python3. Works in a new temporary folder and
# leaves it there, so you can look at the results. Your system clears it later.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/sbin"

tmp="$(mktemp -d)"
nginx_pid=""
stop_nginx() {
    [[ -z "$nginx_pid" ]] || kill "$nginx_pid" 2>/dev/null || true
}
trap stop_nginx EXIT

fail() { echo "FAIL  $1" >&2; exit 1; }

echo "1. Secrets and personal data"
python3 tests/scan_secrets.py

echo "2. Shell scripts"
shellcheck tls/check-tls.sh tests/run.sh

echo "3. AWS templates"
cfn-lint aws/*.yaml

echo "4. Checker app"
python3 tests/test_security_check.py

echo "5. SSH settings"
mkdir "$tmp/ssh" "$tmp/web"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/ssh/host_key"
# A later file that turns passwords back on must not win.
echo 'PasswordAuthentication yes' > "$tmp/ssh/50-later.conf"
cp ssh/10-hardening.conf "$tmp/ssh/"
printf 'Include %s/ssh/*.conf\nHostKey %s/ssh/host_key\n' "$tmp" "$tmp" > "$tmp/ssh/sshd_config"
sudo mkdir -p /run/sshd
settings="$(sudo "$(command -v sshd)" -T -f "$tmp/ssh/sshd_config")"
for want in 'passwordauthentication no' 'kbdinteractiveauthentication no' \
    'permitrootlogin no' 'permitemptypasswords no' 'allowtcpforwarding no' 'maxauthtries 4'; do
    grep -qx "$want" <<<"$settings" || fail "sshd is missing: $want"
done
python3 app/security_check.py ssh - <<<"$settings" || fail "the checker app rejected safe SSH settings"
ssh -G -F ssh/client-config.example my-server >/dev/null

echo "6. nginx, with real connections"
web="$tmp/web"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$web/privkey.pem" -out "$web/fullchain.pem" 2>/dev/null
mkdir "$web/www"
echo hello > "$web/www/index.html"
sed -e "s#/etc/letsencrypt/live/example.com#$web#; s#/var/www/html#$web/www#; s#example.com#localhost#g" \
    -e 's/listen 80;/listen 127.0.0.1:18080;/; s/listen 443 ssl;/listen 127.0.0.1:18443 ssl;/' \
    -e '/listen \[::\]/d' tls/nginx-tls.conf > "$web/site.conf"
cat > "$web/nginx.conf" <<CONF
pid $web/nginx.pid;
error_log $web/error.log;
events {}
http {
    access_log off;
    client_body_temp_path $web/body;
    proxy_temp_path $web/proxy;
    fastcgi_temp_path $web/fastcgi;
    uwsgi_temp_path $web/uwsgi;
    scgi_temp_path $web/scgi;
    include $web/site.conf;
}
CONF
chmod a+rx "$tmp" "$web" "$web/www"

start_nginx() {
    nginx -e "$web/error.log" -c "$web/nginx.conf" -g 'daemon off;' &
    nginx_pid=$!
    sleep 1
}
get() { curl --noproxy localhost --cacert "$web/fullchain.pem" -sS "$@"; }

start_nginx
get https://localhost:18443/ | grep -qx hello || fail "HTTPS page did not load"
get -I https://localhost:18443/ | grep -qi '^strict-transport-security: max-age=86400' || fail "no HSTS header"
[[ "$(get -o /dev/null -w '%{http_code} %{redirect_url}' http://localhost:18080/a)" == "301 https://localhost/a" ]] \
    || fail "HTTP does not redirect to HTTPS"

# A weak TLS 1.2 cipher, without forward secrecy, must be refused.
if openssl s_client -connect localhost:18443 -tls1_2 -cipher AES128-SHA </dev/null >/dev/null 2>&1; then
    fail "a weak cipher was accepted"
fi

SSL_CERT_FILE="$web/fullchain.pem" tls/check-tls.sh localhost 18443 || fail "check-tls.sh rejected a good site"
# The same site without its certificate being trusted must be reported.
if tls/check-tls.sh localhost 18443 >/dev/null; then
    fail "check-tls.sh accepted an untrusted certificate"
fi

# A server that still allows TLS 1.1 must be reported.
kill "$nginx_pid"
wait "$nginx_pid" 2>/dev/null || true
sed -i 's/ssl_protocols .*/ssl_protocols TLSv1.1 TLSv1.2;/; s/ssl_ciphers .*/ssl_ciphers "ALL:@SECLEVEL=0";/' "$web/site.conf"
start_nginx
report="$(SSL_CERT_FILE="$web/fullchain.pem" tls/check-tls.sh localhost 18443 || true)"
grep -q 'obsolete tls1.1 is still accepted' <<<"$report" || fail "check-tls.sh missed TLS 1.1"

echo "All checks passed"
