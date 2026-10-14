"""Local NVD mirror: ingestion, offline snapshots, sync orchestration and the CLI.

Run ``python -m app.nvd --help`` (from ``backend/`` or with ``backend`` on PYTHONPATH).
Network access lives only in ``app/clients/nvd_client.py``; nothing in this package imports an
HTTP library.
"""
