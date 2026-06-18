; -- Inno Setup script for AWS MFA Login --
;
; Build with:
;   pwsh -File scripts\make-installer.ps1
;
; The compiler must be Inno Setup 6 or later.

#define MyAppName       "AWS MFA Login"
#define MyAppShortName  "AWSMFALogin"
#define MyAppExeName    "AWSMFALogin.exe"
#define MyAppPublisher  "AWSMFALogin"
#define MyAppURL        "https://github.com/yadox666/aws_mfa_login"
#define ProjectRoot     SourcePath + "\.."
#define DistDir         ProjectRoot + "\dist"

; Read the shared VERSION file at the repo root (../../../VERSION from this .iss
; location) so the installer always matches the .NET build output. Falls back to
; "0.0.0" if the file is missing so the compiler doesn't abort.
#define VersionFile ProjectRoot + "\..\..\VERSION"
#if FileExists(VersionFile)
  #define VersionHandle FileOpen(VersionFile)
  #define MyAppVersion Trim(FileRead(VersionHandle))
  #expr FileClose(VersionHandle)
  #undef VersionHandle
#else
  #define MyAppVersion "0.0.0"
  #pragma message "warning: VERSION file not found at " + VersionFile + "; using 0.0.0"
#endif

[Setup]
AppId={{A6D7E2A3-9B7C-4F0F-9F4E-AWSMFALOG2026}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppShortName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir={#DistDir}
OutputBaseFilename={#MyAppShortName}-Setup
SetupIconFile={#ProjectRoot}\AppResources\AppIcon.ico
Compression=lzma
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startupicon"; Description: "Open {#MyAppName} when I sign in to Windows"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "{#DistDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
; Side-car README so users can find the documentation after install.
Source: "{#ProjectRoot}\..\..\README.md"; DestDir: "{app}"; DestName: "README.md"; Flags: ignoreversion isreadme

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: ; Flags: unchecked

[Registry]
; HKCU Run key — only written when the user opts into the "startupicon" task.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AWSMFALogin"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: startupicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Cosmetic cleanup of logs/settings the app writes per-user.
Type: filesandordirs; Name: "{localappdata}\AWSMFALogin"
