# Building the Windows app (AWS MFA Login)

The Windows client is a **WPF + WinForms tray app** targeting **.NET 8** (`net8.0-windows`,
x64). It publishes as a **self-contained** app, so end users don't need to install the .NET
runtime.

There are two supported ways to build it:

- **Natively on Windows** — the normal path, using the .NET SDK. Required for signed /
  ReadyToRun / installer builds.
- **Cross-compiled on macOS or Linux via Docker** — handy when you only have a Mac. It
  produces real Windows binaries (it just can't run them locally). This is how the
  `v1.9.0` test build was produced.

The marketing version comes from a single source of truth: the **`VERSION`** file at the
repo root (currently drives `Version` / `FileVersion` / `AssemblyVersion` via
`windows/AWSMFALogin/Directory.Build.props`). Bump that file to change the version — do not
hand-edit the `.csproj`.

---

## Project layout

```
windows/AWSMFALogin/
  AWSMFALogin.sln          # solution
  AWSMFALogin.csproj       # WPF/WinForms app, net8.0-windows, self-contained win-x64
  Directory.Build.props    # stamps version from ../../VERSION
  Sources/ …               # app logic (tray, AWS calls, credential logic, profile editor)
  Views/ …                 # XAML windows (onboarding, profile editor, dialogs)
  dist/                    # release zips land here (git-ignored)
```

---

## Option A — Build natively on Windows

### Prerequisites
- **.NET SDK 8.0** — <https://dotnet.microsoft.com/download/dotnet/8.0>
  (the "Desktop" workload / WPF support ships with the Windows SDK automatically).
- Windows 10 (x64) or newer.

### Quick build (debug, for iterating)
```powershell
cd windows\AWSMFALogin
dotnet build -c Release
```

### Publish a distributable, self-contained app
Loose folder (many files):
```powershell
cd windows\AWSMFALogin
dotnet publish AWSMFALogin.csproj -c Release -r win-x64 --self-contained true `
  -o bin\publish-win-x64
```

Single-file `.exe` (easiest to share):
```powershell
cd windows\AWSMFALogin
dotnet publish AWSMFALogin.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -o bin\single-win-x64
```

The result is `bin\single-win-x64\AWSMFALogin.exe`. On Windows you may also keep
`PublishReadyToRun=true` (the csproj default) for faster startup — crossgen works fine when
building **on** Windows.

---

## Option B — Cross-compile on macOS / Linux with Docker

You cannot build WPF with a locally-installed .NET SDK on macOS, but since .NET 5 you can
**cross-target Windows** from a Linux .NET SDK by setting `EnableWindowsTargeting=true`. Run
that SDK inside Docker. The output is genuine Windows binaries; they simply won't run on the
Mac.

### Prerequisites
- **Docker** with a running daemon. On this machine Docker is provided by **Colima**:
  ```bash
  colima status || colima start
  ```
- Network access (first run pulls the ~1 GB `mcr.microsoft.com/dotnet/sdk:8.0` image and
  restores NuGet packages).

### Build a self-contained folder
Run from the **repo root**:
```bash
docker run --rm \
  -v "$PWD":/src -w /src/windows/AWSMFALogin \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  mcr.microsoft.com/dotnet/sdk:8.0 \
  dotnet publish AWSMFALogin.csproj -c Release -r win-x64 --self-contained true \
    -p:EnableWindowsTargeting=true -p:PublishReadyToRun=false \
    -o /src/windows/AWSMFALogin/bin/publish-win-x64
```

### Build a single-file `.exe`
```bash
docker run --rm \
  -v "$PWD":/src -w /src/windows/AWSMFALogin \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  mcr.microsoft.com/dotnet/sdk:8.0 \
  dotnet publish AWSMFALogin.csproj -c Release -r win-x64 --self-contained true \
    -p:EnableWindowsTargeting=true -p:PublishReadyToRun=false \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
    -o /src/windows/AWSMFALogin/bin/single-win-x64
```

Why the extra flags vs. a native build:

| Flag | Reason |
| --- | --- |
| `-r win-x64` | The csproj sets `SelfContained=true`; without an explicit RID the SDK tries to resolve a `Microsoft.WindowsDesktop.App` runtime pack for the **host** RID (`linux-arm64`) and fails with **NETSDK1082**. |
| `-p:EnableWindowsTargeting=true` | Allows a non-Windows SDK to build a `net8.0-windows` (WPF) project. |
| `-p:PublishReadyToRun=false` | crossgen can't produce Windows R2R images from Linux/arm64. Overrides the csproj default (which is fine on Windows). |
| Target the `.csproj`, not the `.sln` | Publishing the solution triggers a harmless **NETSDK1194** warning about `--output`; pointing at the project avoids it. |

---

## Packaging a release zip

Name the artifact with the version and OS/arch so it's self-describing and never collides,
matching the macOS convention (`AWS-MFA-Login-1.9.0-macos-x86_64.zip`).

```bash
VERSION=$(cat VERSION)                    # run from repo root
mkdir -p windows/AWSMFALogin/dist
ZIP="AWSMFALogin-v${VERSION}-win-x64.zip"
( cd windows/AWSMFALogin/bin/single-win-x64 && \
  zip -j "$OLDPWD/windows/AWSMFALogin/dist/${ZIP}" AWSMFALogin.exe )
shasum -a 256 "windows/AWSMFALogin/dist/${ZIP}"
```

Result: `windows/AWSMFALogin/dist/AWSMFALogin-v1.9.0-win-x64.zip` containing a single
self-contained `AWSMFALogin.exe`.

---

## Version & OS compatibility

- **Version:** read from `/VERSION` (repo root) → shown in the tray's **About** menu.
- **OS:** Windows 10 x64 (build 1607+) and Windows 11. **x64 only** — there is no arm64
  build configured. (To add one, publish with `-r win-arm64`; the same `EnableWindowsTargeting`
  flag applies.)
- **Runtime:** self-contained — the .NET 8 runtime and WPF are bundled, so **no .NET install
  is required** on the target machine.

---

## Caveats

- **Unsigned binaries.** The published `.exe` is not code-signed, so Windows SmartScreen will
  show a *"Windows protected your PC"* prompt — testers click **More info → Run anyway**.
  Signing requires a Windows Authenticode certificate and must be done on Windows
  (`signtool`); it can't be done from the Docker/macOS path.
- **No installer yet.** There is no Inno Setup (`.iss`) script in the repo. The distributable
  is a zipped single-file exe. If an installer is needed, add an `.iss` that reads the same
  `/VERSION` file (mirroring the macOS `make-installer-pkg.sh` approach).
- **ReadyToRun / single-file trimming** should be validated on a real Windows box before wide
  distribution, since the cross-build disables R2R.

---

## Troubleshooting

- **`NETSDK1082: no runtime pack … for RuntimeIdentifier 'linux-arm64'`**
  You omitted `-r win-x64`. The project is self-contained; always pass the Windows RID.
- **`failed to connect to the docker API … docker.sock`**
  The Docker daemon isn't running. Start it: `colima start` (then re-run).
- **`NETSDK1194: --output isn't supported when building a solution`**
  You published the `.sln`. Target `AWSMFALogin.csproj` instead.
- **First Docker run is slow / times out**
  It's pulling the SDK image and restoring NuGet. Subsequent builds reuse the cached image
  and are much faster.
