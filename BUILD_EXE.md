# Building the Windows .exe

The executable is built by GitHub Actions on a Windows runner — that is the only
reliable way, because PyInstaller embeds the Python runtime and the platform
bootloader and does not cross-compile.

## One-time: create the release tag

```bash
git tag v2.8.0
git push origin v2.8.0
```

That triggers `.github/workflows/build-release.yml`, which:

1. runs the full test suite on Windows (a failing test blocks the release),
2. builds `AegisOne.exe` with the spec in `aegis_one.spec`,
3. attaches the zip to a **GitHub Release**.

Find it under **Releases** in the sidebar of the repo.

## Building locally (Windows)

```powershell
python -m pip install PySide6 psutil watchdog cryptography pyinstaller
pyinstaller aegis_one.spec --noconfirm --clean
```

Output:

```
dist/AegisOne/AegisOne.exe     <- recommended (folder build)
```

For a single file instead:

```powershell
$env:AEGIS_ONEFILE="1"
pyinstaller aegis_one.spec --noconfirm --clean
```

`dist/AegisOne.exe` will be roughly 60-100 MB and takes 1-3 s to start because it
unpacks itself on every launch. The folder build starts in well under a second.

## Why the build is not signed

Code signing needs a certificate that costs money and is issued to a legal
identity. Without it, SmartScreen shows *"Windows protected your PC — unknown
publisher"*. That warning is accurate: it means nobody has vouched for this
binary. Click **More info → Run anyway**, or build it yourself from source.

If you later buy a certificate, add it to the workflow with
`signtool sign /f cert.pfx /p $env:CERT_PASSWORD dist\AegisOne\AegisOne.exe`
before the packaging step.

## Notes

- **UPX is disabled** on purpose: compressed executables are a classic
  antivirus false-positive trigger, and shipping an AV that looks packed would
  be self-defeating.
- `version_info.txt` supplies the Properties → Details fields and the version
  shown by Windows. Keep it in sync with the app version.
- The build bundles `assets/`, `config/app_config.json` and `docs/`. The SQLite
  database is created on first run in the user's app-data directory.
