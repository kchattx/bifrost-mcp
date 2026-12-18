"""SSH dependency setup and key policy."""

import warnings

from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    # AsyncSSH still imports legacy DSA types even when negotiation excludes them.
    warnings.filterwarnings('ignore', message=r'DSA is deprecated\b',
                            category=CryptographyDeprecationWarning,
                            module=r'asyncssh\.crypto\.(misc|dsa)$')
    import asyncssh


def import_private_key(data: str) -> asyncssh.SSHKey:
    key = asyncssh.import_private_key(data)
    if key.get_algorithm() == 'ssh-dss':
        raise asyncssh.KeyImportError('DSA keys are not supported.')
    return key