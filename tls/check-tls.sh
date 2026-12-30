#!/usr/bin/env bash
# Check a website's certificate and TLS versions.
# Use it only on sites you run or have permission to test.
#
# Usage: ./check-tls.sh example.com [port]
# Exit code: 0 = all good, 1 = a problem was found, 2 = could not check.
set -euo pipefail

host="${1:-}"
port="${2:-443}"
warn_days=21

if [[ -z "$host" || "$host" == -* || ! "$port" =~ ^[0-9]+$ ]]; then
    echo "Usage: $0 example.com [port]" >&2
    exit 2
fi

connect() {
    timeout 15 openssl s_client -connect "$host:$port" -servername "$host" "$@" </dev/null 2>/dev/null
}

problems=0

if ! cert="$(connect | openssl x509 2>/dev/null)"; then
    echo "Could not get a certificate from $host:$port" >&2
    exit 2
fi

echo "Certificate for $host: $(openssl x509 -noout -enddate <<<"$cert" | sed 's/notAfter=/expires /')"

if ! openssl x509 -noout -checkend 0 <<<"$cert" >/dev/null; then
    echo "PROBLEM  The certificate has expired"
    problems=1
elif ! openssl x509 -noout -checkend $((warn_days * 86400)) <<<"$cert" >/dev/null; then
    echo "PROBLEM  The certificate expires within $warn_days days"
    problems=1
else
    echo "OK       The certificate is valid for more than $warn_days days"
fi

if connect -verify_return_error -verify_hostname "$host" >/dev/null; then
    echo "OK       The certificate is trusted and matches the name"
else
    echo "PROBLEM  The certificate isn't trusted, or is for another name"
    problems=1
fi

modern=0
for version in tls1_3 tls1_2; do
    if connect "-$version" >/dev/null; then
        echo "OK       ${version/_/.} works"
        modern=1
    else
        echo "NOTE     ${version/_/.} isn't offered"
    fi
done
if [[ "$modern" -eq 0 ]]; then
    echo "PROBLEM  Neither TLS 1.2 nor TLS 1.3 works"
    problems=1
fi

# SECLEVEL=0 lets this computer attempt the old versions at all.
for version in tls1_1 tls1; do
    if connect "-$version" -cipher 'ALL:@SECLEVEL=0' >/dev/null; then
        echo "PROBLEM  The obsolete ${version/_/.} is still accepted"
        problems=1
    else
        echo "OK       The obsolete ${version/_/.} was not accepted"
    fi
done

exit "$problems"
