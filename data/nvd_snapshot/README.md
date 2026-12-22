# NVD snapshots

One JSON file per product, named `<vendor>__<product>.json` (for example `apache__http_server.json`).

Create them with a real sync:

```powershell
cd backend
..\.venv\Scripts\python.exe -m app.nvd sync --save-snapshot
```

Load them into a database with no network access:

```powershell
cd backend
..\.venv\Scripts\python.exe -m app.nvd load-snapshot
```

The files are raw NVD API 2.0 responses wrapped with a `fetched_at` timestamp. Tests and demos load
them into a temporary database, so they never need the network or an API key.
