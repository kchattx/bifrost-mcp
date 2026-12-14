#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
export COMPOSE_PROJECT_NAME="bifrost-integration-$$"
compose() { docker compose -f tests/compose/compose.yaml "$@"; }
trap 'status=$?; if [ "$status" -ne 0 ]; then compose logs; fi; compose down --volumes' EXIT
compose build ssh
compose up -d --wait
address=$(compose port bifrost 8765)
compose exec -T --user agent bifrost test ! -r /home/bifrost/.bifrost/credentials.json
export BIFROST_TEST_URL="http://$address/mcp"
stage() {
    BIFROST_TEST_STAGE="$1" "${PYTHON:-python}" -m unittest discover -s tests -p test_compose.py \
        -k ComposeFixtureStages -v
}
printf '%s\n' wrong-password | compose exec -T bifrost python -m bifrost_mcp register tester --ssh-password
stage connection_failed
compose exec -T bifrost sh -ec 'test -z "$(find ~/.bifrost -name "host-*.pub" -print -quit)"'
printf '%s\n' test-password test-password |
    compose exec -T bifrost python -m bifrost_mcp register tester --ssh-password --sudo-password
"${PYTHON:-python}" -m unittest discover -s tests -v
printf '%s\n' test-password | compose exec -T bifrost python -m bifrost_mcp register tester --ssh-password
stage no-sudo-password
compose exec -T ssh sh -ec "sed -i 's/(root) /(root) NOPASSWD: /' /etc/sudoers.d/tester"
stage passwordless-policy
compose exec -T ssh sh -ec 'rm /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub'
compose restart ssh
compose up -d --wait
stage untrusted_host_key
if compose logs --no-color bifrost | grep -Eq 'test-password|wrong-password'; then
    printf '%s\n' 'Bifrost logged a fixture credential.' >&2
    exit 1
fi
