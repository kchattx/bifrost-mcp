"""Entry point shipped with the Bifrost release wheel."""

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(prog='bifrost')
    products = parser.add_subparsers(dest='product', required=True)
    mcp = products.add_parser('mcp', help='Manage the Bifrost MCP system service')
    actions = mcp.add_subparsers(dest='action', required=True)
    install = actions.add_parser('install', help='Install or replace the Linux system service')
    install.add_argument('--wheelhouse', type=Path, default=Path('wheelhouse'),
                         help='Trusted directory containing the release and dependency wheels')
    install.add_argument('--trust-release', action='store_true',
                         help='Confirm that the launcher and wheelhouse are trusted as root')
    args = parser.parse_args()

    from .installer import install_service

    raise SystemExit(install_service(args.wheelhouse, trust_release=args.trust_release))
