#!/bin/bash
# Bitwarden's own tool against a server of our own:
# managers.sh BW VAULTWARDEN VW_CERT VW_KEY REGISTER.py TFA.py PYTHON
# (register.py and tfa.py make a user with a login and a two-step code.)
set -e
bw=$(realpath "$1") server=$(realpath "$2") cert=$(realpath "$3") key=$(realpath "$4") reg=$5 tfa=$6 python=$7
t=$(mktemp -d); trap 'kill $pid 2>/dev/null; rm -rf "$t"' EXIT
mkdir "$t/data"
port=$((20000 + RANDOM % 20000)) url=
(cd "$t"; DATA_FOLDER=data ROCKET_PORT=$port ROCKET_ADDRESS=127.0.0.1 WEB_VAULT_ENABLED=false DOMAIN=https://localhost:$port LOG_LEVEL=warn LOGIN_RATELIMIT_MAX_BURST=100 ROCKET_TLS="{certs=\"$cert\",key=\"$key\"}" exec "$server") >"$t/log" 2>&1 & pid=$!
url=https://localhost:$port
for i in $(seq 50); do curl -sko /dev/null $url && break; sleep .1; done
"$python" -W ignore "$reg" $url me@example.org "correct horse" >/dev/null
export NODE_EXTRA_CA_CERTS=$cert SPLASH_PASSWORDS_BW=$bw BW_TEST_SERVER=$url
(export BITWARDENCLI_APPDATA_DIR=$t/cli BW_PASSWORD="correct horse"
 "$bw" config server $url >/dev/null; BW_SESSION=$("$bw" login me@example.org --passwordenv BW_PASSWORD --raw); export BW_SESSION
 echo '{"type":1,"name":"Example","login":{"username":"max","password":"p1 é","uris":[{"match":null,"uri":"https://www.example.com/login"}],"totp":"JBSWY3DPEHPK3PXP"},"notes":"n"}' | base64 -w0 | xargs "$bw" create item >/dev/null)
BW_TEST_CODE=$("$python" -W ignore "$tfa" $url me@example.org "correct horse"); export BW_TEST_CODE
export XDG_DATA_HOME=$t/home
[ -z "$HOLD" ] || { echo "$url $BW_TEST_CODE"; sleep "$HOLD"; exit; }
cargo test --test managers -- --ignored
