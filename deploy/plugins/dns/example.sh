#!/bin/sh
# Example ngmym DNS plugin. Copy it, fill in the two API calls, and install it
# together with its manifest (example.json) in /etc/ngmym/plugins/dns/:
#
#   install -o root -g root -m 0755 mydns.sh   /etc/ngmym/plugins/dns/
#   install -o root -g root -m 0644 mydns.json /etc/ngmym/plugins/dns/
#
# Then press "reload plugins" in ngmym (POST /api/v1/dns-providers/reload).
#
# ngmym calls the plugin as
#
#   mydns.sh present <fqdn> <value>     create the TXT record
#   mydns.sh cleanup <fqdn> <value>     remove it again
#
# <fqdn> is the record name with a trailing dot, for example
# "_acme-challenge.example.com.". The values of the credential the user
# created arrive as environment variables NGMYM_<FIELD> in upper case (here
# NGMYM_API_URL and NGMYM_API_TOKEN), and NGMYM_DOMAIN holds the domain being
# validated. Nothing else of ngmym's environment is passed on.
#
# Exit 0 on success. On failure exit non-zero and print the reason: it is
# shown as the certificate's error. Any language works; this is only a
# convention of arguments, environment and exit status.

set -eu

action="$1"
fqdn="$2"
value="$3"

case "$action" in
present)
    curl -sf -X POST "$NGMYM_API_URL/records" \
        -H "Authorization: Bearer $NGMYM_API_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{\"type\":\"TXT\",\"name\":\"$fqdn\",\"content\":\"$value\",\"ttl\":60}"
    ;;
cleanup)
    curl -sf -X DELETE "$NGMYM_API_URL/records/TXT/$fqdn" \
        -H "Authorization: Bearer $NGMYM_API_TOKEN"
    ;;
*)
    echo "unknown action: $action" >&2
    exit 2
    ;;
esac
