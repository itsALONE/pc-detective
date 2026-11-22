; PC DETECTIVE X — Optional Inno Setup 6 Single-EXE Installer Template
; Security Guarantees:
;   - PrivilegesRequired=lowest (installs per-user to %LOCALAPPDATA%\Programs\PC Detective X; main app NEVER requires Admin).
;   - Optional signed PawnIO v2.2.0 driver task is UNCHECKED by default with explicit anti-cheat warning & separate UAC consent.
;   - Uses ONLY unmodified official PawnIO_setup.exe (-install -silent, restricted WHQL-signed edition).
;   - Never modifies Windows security (VBS, HVCI, Secure Boot, Defender, Vulnerable Driver Blocklist) or creates custom services.

#define MyAppName "PC DETECTIVE X"
#define MyAppVersion "6.16.0-rc1"
#define MyAppPublisher "PC Detective X Systems Engineering"
#define MyAppExeName "pc-detective-x.exe"
#define StageDir "..\dist\PCDetectiveX_NativeSensor_RC_STAGE"

[Setup]
AppId={{7B2B1C4E-8F34-4D4B-A191-5E1E5C0A9D21}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
OutputDir=..\dist\installer_output
OutputBaseFilename=PCDetectiveX-{#MyAppVersion}-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
InfoBeforeFile=..\docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut for PC DETECTIVE X (Standard User)"; GroupDescription: "Shortcuts:"
Name: "installpawnio"; Description: "OPTIONAL: Install signed PawnIO v2.2.0 kernel driver for native Intel CPU temperature without HWiNFO (Requires separate UAC; review anti-cheat notice first)"; GroupDescription: "Optional Native CPU Thermal Driver (Unchecked by Default):"; Flags: unchecked

[Files]
Source: "{#StageDir}\pc-detective-x.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-sensor-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\Uninstall_PC_Detective_X.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\RELEASE_MANIFEST.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\scripts\uninstall_pawnio_rollback.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\*"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion recursesubdirs
Source: "{#StageDir}\tools\PawnIO\*"; DestDir: "{app}\tools\PawnIO"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Strictly optional & explicit opt-in ONLY: invokes unmodified official PawnIO_setup.exe v2.2.0 via normal Windows UAC.
Filename: "{app}\tools\PawnIO\PawnIO_setup.exe"; Parameters: "-install -silent"; Verb: "runas"; StatusMsg: "Installing optional signed PawnIO v2.2.0 driver (restricted WHQL edition)..."; Flags: shellexec waituntilterminated; Tasks: installpawnio
Filename: "{app}\{#MyAppExeName}"; Description: "Launch PC DETECTIVE X (Standard User)"; Flags: nowait postinstall skipifsilent
