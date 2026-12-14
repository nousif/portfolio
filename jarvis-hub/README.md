# Jarvis hub

A personal assistant that runs on your PC and talks to you from your phone or browser.
Hard rules are enforced in code. Anything that breaks a rule waits for your PIN, pattern or fingerprint.

## Quickstart (Windows PowerShell)

```powershell
cd C:\Users\<you>\portfolio\jarvis-hub
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Optional extras (fingerprint and model access):

```powershell
pip install -r requirements-extras.txt
```

### 1. Set your passkeys (on the PC only)

```powershell
python -m hub.cli set-pin        # 6+ digits
python -m hub.cli set-pattern    # 5+ dots, numbered 0-8 left-to-right, top-to-bottom
```

### 2. Pair your phone

```powershell
python -m hub.cli pair           # prints an 8-digit code, valid 5 minutes, single use
```

Enter the code in the web app on the phone.

### 3. Start the hub

```powershell
python -m hub.cli serve --host 127.0.0.1 --port 8787
```

Open http://localhost:8787 on the PC.

## Models (optional until your hardware is known)

Copy `models.yaml.example` to `models.yaml` and set the model names. API keys are never written
in files. Set them as environment variables for your user account:

- `GEMINI_API_KEY`
- `ANTHROPIC_API_KEY`

```powershell
setx GEMINI_API_KEY "<your key>"
setx ANTHROPIC_API_KEY "<your key>"
```

Open a new terminal after `setx`. Local models need Ollama running on the PC.

## Fingerprint and Windows Hello (needs HTTPS)

Browsers only allow fingerprint and face sign-in on HTTPS. The simplest private route is Tailscale:

1. Install Tailscale from https://tailscale.com/download (needs administrator rights, so do it yourself).
2. In the Tailscale admin console, enable HTTPS certificates for your tailnet.
3. Find your PC's name, for example `mypc.tailnet-name.ts.net`.
4. Start the hub with the origin set to that name:

```powershell
$env:JARVIS_RP_ID = "mypc.tailnet-name.ts.net"
$env:JARVIS_ORIGIN = "https://mypc.tailnet-name.ts.net"
$env:JARVIS_HOSTS = "mypc.tailnet-name.ts.net,localhost,127.0.0.1"
python -m hub.cli serve --host 127.0.0.1 --port 8787
```

5. Expose it over HTTPS with `tailscale serve --bg 8787`, then open the `https://` address on your phone.
6. Enrol a fingerprint: run `python -m hub.cli enroll-fingerprint`, then enter the code in the app.

Without HTTPS the PIN and pattern still work. Only fingerprint is unavailable.

## Privacy: fill in your private folders

Anything read from a path listed in `private_paths` in `policy.yaml` stays on local models.
The list is empty by default, so that protection does nothing until you add your folders:

```yaml
private_paths:
  - "**/Documents/Finance/**"
  - "**/Mail/**"
```

## Rules

Edit `policy.yaml`. It is checked when the hub starts, and a malformed file stops the hub.
Shell commands run without asking only if they are on the `shell_safe` list and have no shell
features. Everything else needs your approval. The hub's own files cannot be changed by any tool.

## Tests

```powershell
pytest -q
```

## Status and audit

```powershell
python -m hub.cli status
python -m hub.cli audit         # shows whether the tamper-evident log is intact
python -m hub.cli devices
python -m hub.cli revoke <id>   # remove a lost phone
```

## Lockout behaviour (read this before relying on it)

- Each paired device is throttled after 5 wrong PINs/patterns from that device: it waits 60 s, then longer after each further miss, up to 1 hour (HTTP 423).
- There is also one shared ceiling across all devices (10 wrong guesses). It exists to stop brute force from many devices, so it is deliberate that it affects everyone.
- Trade-off: a paired device that guesses wrong can delay your PIN on your other devices for up to the lockout window. Revoke a device you don't trust with `python -m hub.cli revoke`.
