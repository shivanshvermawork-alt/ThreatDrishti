"""Passive recon support: technology fingerprinting, response parsers, fixtures, recording CLI.

Nothing here contacts a target. Network access (to crt.sh, Shodan, Censys) lives only in
``app/clients/`` and goes through ``app/clients/egress.py``.
"""
