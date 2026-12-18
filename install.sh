#!/bin/bash
# Bootstrap the systemd installer from this trusted release checkout.
set -euo pipefail

if (( EUID == 0 )); then
    printf 'Run bash install.sh as your regular user, not with sudo.\n' >&2
    exit 1
fi
if [[ $# != 0 ]]; then
    printf 'Usage: bash install.sh\n' >&2
    exit 2
fi

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
/usr/bin/python3 -I -c 'import sys; sys.exit("Bifrost requires system Python 3.13 or newer.") if sys.version_info < (3, 13) else None'
# The service account needs to traverse the launcher for registration.
staging=$(mktemp -d /var/tmp/bifrost-bootstrap.XXXXXXXX)
keep=0
cleanup() {
    if (( keep )); then
        printf 'Temporary launcher retained at %s for the registration command, if printed above. Remove it after registration or if you abandon setup.\n' "$staging" >&2
    else
        rm -rf -- "$staging"
    fi
}
trap cleanup EXIT
umask 022
printf 'Preparing the installer from %s (no root access yet).\n' "$source_dir" >&2
/usr/bin/python3 -I -m venv "$staging/launcher"
python="$staging/launcher/bin/python"
"$python" -I -m pip --isolated wheel --only-binary=:all: --wheel-dir "$staging/wheels" "$source_dir" >&2
"$python" -I -m pip --isolated install --no-index --find-links "$staging/wheels" bifrost-mcp >&2
chmod 0755 "$staging"
printf 'The next step runs this checkout and its dependencies as root. Continue only if you trust them. [y/N] ' >&2
if ! read -r answer || [[ $answer != [yY] && $answer != [yY][eE][sS] ]]; then
    exit 1
fi
keep=1
sudo -- "$staging/launcher/bin/bifrost" mcp install --trust-release --wheelhouse "$staging/wheels"
keep=0
