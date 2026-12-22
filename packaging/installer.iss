; Inno Setup script. Per-user install: no administrator rights, nothing outside your own folders.
; Not yet compiled on Windows. Build with packaging\build_windows.ps1 after installing Inno Setup.
#define AppName "ThreatDrishtiAI"
#define AppVersion "0.1.0"

[Setup]
AppId={{6E0C3F4A-5B1D-4C77-9A52-7D1E0B7A3C11}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\ThreatDrishti
DefaultGroupName={#AppName}
PrivilegesRequired=lowest
OutputDir=..\dist\installer
OutputBaseFilename=ThreatDrishti-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
UninstallDisplayName={#AppName}

[Files]
Source: "..\dist\ThreatDrishti\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\ThreatDrishti.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\ThreatDrishti.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\ThreatDrishti.exe"; Description: "Start {#AppName} and show the pairing code"; Flags: nowait postinstall skipifsilent

; The database and tokens live in %LOCALAPPDATA%\ThreatDrishti and are NOT removed on uninstall,
; so a reinstall keeps your projects. Delete that folder by hand to remove everything.
