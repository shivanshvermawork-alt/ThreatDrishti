# Install ThreatDrishtiAI

The extension talks to a small backend on your own computer. Pick one way to run it.

## Docker (one command)

```
docker run -d --name threatdrishti -p 127.0.0.1:8000:8000 -v td-data:/data ghcr.io/shivanshvermawork-alt/threatdrishti:latest
docker logs threatdrishti
```

The second command prints the one-time pairing code. Type it into the side panel. `-p 127.0.0.1:8000:8000`
keeps the port closed to the rest of your network; do not remove `127.0.0.1`.

The `/pair` web page only works for a program running directly on your computer, not in a container
(the container cannot tell your browser from another machine). In Docker, read the code from the logs.

From a clone of the repository: `docker compose up -d`, then `docker compose logs backend`.
Settings (`LLM_PROVIDER`, `GEMINI_API_KEY`) go in a `.env` file next to `docker-compose.yml`.

## Windows installer

Run `ThreatDrishti-Setup-0.1.0.exe`. It installs for your user only (no administrator rights), starts the
backend, and opens the pairing page in your browser. Data lives in `%LOCALAPPDATA%\ThreatDrishti`.
Windows may show "unknown publisher": the installer is not code-signed.

## From source (developers)

```
powershell -ExecutionPolicy Bypass -File .\setup.ps1
powershell -ExecutionPolicy Bypass -File .\start.ps1 -LoadNvd
```

## Status of this packaging

* Tested: the container start script, and the launcher both from source and as a PyInstaller build
  (Linux): backend starts, offline CVE data loads, the pairing page answers, `--self-check` passes.
* Not yet run: `docker build` (no Docker daemon where this was written), the Windows build script,
  the Inno Setup installer and the GitHub Actions workflow. The first run of each is their test.
