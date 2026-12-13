; PC DETECTIVE X V7 — Unified Bilingual All-in-One Windows Setup (Inno Setup 6)
;
; Architecture, Security, Upgrade, Repair & Uninstall Guarantees:
;   1. Installs into protected C:\Program Files\PC Detective X (DisableDirPage=yes,
;      PrivilegesRequired=admin) so verify_recovery_binary() in optimizer/src/worker.rs
;      passes cleanly on UAC Recovery actions without weakening any ACL/path check.
;   2. Main application pc-detective-x.exe embeds level="asInvoker" and launches as the
;      original standard user (Flags: runasoriginaluser) — ZERO permanent services,
;      ZERO kernel drivers, ZERO UAC prompts for everyday diagnostics/simulation.
;   3. Refuses to install, upgrade, repair, or uninstall while active games or anti-cheat
;      processes (ROB RUN, EasyAntiCheat, Vanguard, FACEIT, BattlEye, etc.) are running.
;   4. Never forcibly kills a running PC DETECTIVE X instance (CloseApplications=no).
;   5. Refuses any reparse point / symlink / directory junction in the installation path.
;   6. Post-install verifies pinned SHA-256 of all 4 V7 executables + v7_harden_install_acl.ps1
;      and applies hardened SE_DACL_PROTECTED NTFS ACLs (Administrators/SYSTEM Full, Users RX).
;   7. Cleanly handles fresh install, in-place V7 upgrade, repair, and legacy v6.x detection
;      while strictly preserving %LOCALAPPDATA%\PCDetectiveX and C:\ProgramData\PCDetectiveX\Recovery.
;   8. Recovery-aware uninstall NEVER deletes C:\ProgramData\PCDetectiveX\Recovery or
;      %LOCALAPPDATA%\PCDetectiveX, and warns explicitly if authenticated recovery journals exist.

#ifndef ExpectedMainExeSha256
  #error ExpectedMainExeSha256 must be supplied by package_v7_installer.ps1
#endif
#ifndef ExpectedOptimizerExeSha256
  #error ExpectedOptimizerExeSha256 must be supplied by package_v7_installer.ps1
#endif
#ifndef ExpectedWorkerExeSha256
  #error ExpectedWorkerExeSha256 must be supplied by package_v7_installer.ps1
#endif
#ifndef ExpectedEmergencyExeSha256
  #error ExpectedEmergencyExeSha256 must be supplied by package_v7_installer.ps1
#endif
#ifndef ExpectedHardenScriptSha256
  #error ExpectedHardenScriptSha256 must be supplied by package_v7_installer.ps1
#endif
#ifndef ExpectedGameSafetySha256
  #error ExpectedGameSafetySha256 must be supplied by package_v7_installer.ps1
#endif

#define MyAppName "PC Detective X"
#define MyAppDisplayName "PC Detective"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.4"
#endif
#ifndef MyVersionInfoVersion
  #define MyVersionInfoVersion "1.0.4.0"
#endif
#define MyAppPublisher "PC Detective X Systems Engineering"
#define MyAppExeName "pc-detective-x.exe"
#define MyOptimizerExeName "pcdx-optimizer.exe"
#define MyWorkerExeName "pcdx-optimizer-worker.exe"
#define MyEmergencyExeName "pcdx-emergency-recovery.exe"
#define MyLegacyHelperExeName "pcdx-sensor-helper.exe"
#ifndef StageDir
  #define StageDir "..\dist\PCDetectiveX_V7_INSTALLER_STAGE"
#endif

[Setup]
SetupIconFile=pcdx.ico
WizardImageFile=pcdx-wizard.bmp
WizardSmallImageFile=pcdx-wizard-small.bmp
WizardImageStretch=yes
AppId={{E9C4B812-3D71-4A95-8B2E-7F04C91A5E70}
AppName={#MyAppDisplayName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppDisplayName} ({#MyAppVersion})
AppPublisher={#MyAppPublisher}
DefaultDirName={commonpf64}\{#MyAppName}
DefaultGroupName={#MyAppDisplayName}
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
ShowLanguageDialog=yes
UsePreviousTasks=yes
CloseApplications=no
RestartApplications=no
OutputDir=..\dist\installer_output
OutputBaseFilename=PCDetectiveX-{#MyAppVersion}-Setup
Compression=lzma2/normal
LZMANumBlockThreads=1
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppDisplayName}
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion={#MyVersionInfoVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=PC DETECTIVE X V7 Unified Detective, Optimizer & Recovery Setup
VersionInfoProductName={#MyAppDisplayName}
VersionInfoProductVersion={#MyVersionInfoVersion}
VersionInfoProductTextVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"; InfoBeforeFile: "INFO_BEFORE_V7_EN.txt"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"; InfoBeforeFile: "INFO_BEFORE_V7_AR.txt"

[CustomMessages]
; --- English ---
english.PermissionsGroup=Recommended Setup:
english.DesktopShortcutTask=Create a desktop shortcut for PC Detective
english.AutoStartTask=Start PC Detective silently in the system tray when Windows starts (zero popup, instant background game monitoring)
english.PerfLogUsersTask=Enable automatic game FPS recording permission (adds your user account to Windows Performance Log Users — no driver or background service)
english.InitRecoveryTask=Pre-initialize Protected Recovery store (C:\ProgramData\PCDetectiveX\Recovery) with hardened Admin+SYSTEM ACLs
english.OptionalGroup=Optional:
english.RecoveryShortcutTask=Create a desktop shortcut for Recovery
english.LaunchAppDesc=Launch PC Detective (Standard User — non-elevated)
english.GameActiveBlock=SAFE PAUSE: An active game or anti-cheat process is currently running.%n%nTo avoid any interference with your game or anti-cheat software, setup will stop safely without making any changes. Close all games first and try again.
english.AppRunningRetryPrompt=PC DETECTIVE X (or one of its companion tools) is currently running from this folder and may have an active recording or recovery operation.%n%nThis installer will NOT forcibly close the application. Please save your work and close PC DETECTIVE X normally (including from the system tray), then click Retry — or click Cancel to abort safely.
english.AppRunningAbortMsg=Operation cancelled safely because PC DETECTIVE X is still running. Close the application before installing, upgrading, repairing, or uninstalling.
english.ReparsePointAbort=SECURITY ABORT: A symbolic link or directory junction was detected in the installation path. Setup stopped safely to protect the privileged worker security boundary.
english.UpgradeNotice=An existing PC DETECTIVE X V7 installation was detected and will be cleanly upgraded/repaired.%n%nYour user settings (%LOCALAPPDATA%\PCDetectiveX) and authenticated Recovery store (C:\ProgramData\PCDetectiveX\Recovery) will be strictly preserved untouched.
english.LegacyV6Notice=A legacy per-user PC DETECTIVE X v6.x folder was detected in %LOCALAPPDATA%\Programs\PC DETECTIVE X.%n%nV7 installs into protected C:\Program Files\PC Detective X for hardened UAC Recovery verification. Your telemetry and settings in %LOCALAPPDATA%\PCDetectiveX will be preserved automatically.
english.PostInstallHashMismatch=SECURITY ABORT: Post-install SHA-256 integrity verification failed on one of the installed V7 executables or the ACL hardening script. Unverified privileged binaries have been quarantined/removed safely. Do not run privileged Recovery actions until a verified installation completes.
english.PostInstallAclFailed=SECURITY WARNING: Post-install Program Files ACL hardening did not complete cleanly. The unhardened worker binary has been removed safely so privileged UAC Recovery actions remain fail-closed until Setup (Repair) completes cleanly.
english.UpgradeRestoredNotice=SAFE ROLLBACK COMPLETE: Post-install integrity or ACL verification failed during the upgrade, so Setup automatically restored your previously working PC DETECTIVE X V7 installation and re-verified its protected Program Files ACLs.%n%nYour settings (%LOCALAPPDATA%\PCDetectiveX) and Recovery store (C:\ProgramData\PCDetectiveX\Recovery) remain 100% intact.
english.UpgradeBackupFailedAbort=SAFETY ABORT: Setup could not create a verified pre-upgrade backup of your working PC DETECTIVE X V7 installation before replacing files.%n%nTo protect your existing working installation, Setup stopped safely without modifying Program Files or Recovery data. Check free disk space and permissions, then retry.
english.UninstallGameActiveBlock=SAFE PAUSE: An active game or anti-cheat process or kernel driver is currently running. Uninstall stopped safely without modifying your system. Close all games first and try again.
english.UninstallRecoveryWarning=RECOVERY DATA DETECTED:%n%nAuthenticated PC DETECTIVE X Recovery data exists in C:\ProgramData\PCDetectiveX\Recovery (or HostCanary_VisualAnimation).%n%n• Uninstalling removes the main application from Program Files, while PRESERVING C:\ProgramData\PCDetectiveX\Recovery, %LOCALAPPDATA%\PCDetectiveX, AND a verified standalone copy of pcdx-emergency-recovery.exe inside C:\ProgramData\PCDetectiveX\EmergencyRecovery.%n• If you still have active tweaks applied, click NO to cancel uninstall and roll them back inside PC DETECTIVE X first.%n%nContinue uninstalling while preserving your Recovery store and Emergency Recovery CLI?
english.UninstallPreserveFailed=SAFETY ABORT: Could not verify and preserve standalone pcdx-emergency-recovery.exe while authenticated recovery data exists. Uninstall was aborted safely so Emergency Recovery remains accessible.

; --- Arabic ---
arabic.PermissionsGroup=الإعداد الموصى به:
arabic.DesktopShortcutTask=إنشاء اختصار على سطح المكتب لتطبيق PC Detective
arabic.AutoStartTask=تشغيل PC Detective بصمت في شريط النظام مع بدء تشغيل ويندوز (دون نافذة منبثقة، لمراقبة الألعاب تلقائياً)
arabic.PerfLogUsersTask=تفعيل صلاحية التسجيل التلقائي لمعدل إطارات الألعاب (يضيف حسابك إلى مجموعة Windows Performance Log Users — بدون تعريف نواة أو خدمة خلفية)
arabic.InitRecoveryTask=التهيئة المسبقة لمخزن الاسترداد المحمي (C:\ProgramData\PCDetectiveX\Recovery) بصلاحيات محصّنة (Admin+SYSTEM)
arabic.OptionalGroup=اختياري:
arabic.RecoveryShortcutTask=إنشاء اختصار على سطح المكتب للاسترداد
arabic.LaunchAppDesc=تشغيل PC Detective (مستخدم قياسي — بدون تصعيد مسؤول)
arabic.GameActiveBlock=توقف آمن: تم رصد لعبة أو نظام مكافحة غش نشط حالياً.%n%nحفاظاً على استقرار لعبتك وعدم التداخل مع مضادات الغش، سيتوقف المثبّت بأمان دون إجراء أي تغيير. أغلق جميع الألعاب أولاً ثم أعد المحاولة.
arabic.AppRunningRetryPrompt=تطبيق PC DETECTIVE X (أو إحدى أدواته المرافقة) يعمل حالياً من هذا المجلد وقد يحتوي على جلسة تسجيل نشطة أو عملية استرداد.%n%nلن يقوم هذا المثبّت بإغلاق التطبيق قسراً. يرجى حفظ عملك وإغلاق التطبيق بشكل طبيعي (بما في ذلك من أيقونة شريط المهام)، ثم الضغط على «إعادة المحاولة» — أو «إلغاء» للتوقف بأمان.
arabic.AppRunningAbortMsg=تم إلغاء العملية بأمان لأن PC DETECTIVE X لا يزال يعمل. يرجى إغلاق التطبيق قبل التثبيت أو الترقية أو الإصلاح أو الإزالة.
arabic.ReparsePointAbort=إيقاف أمني: تم اكتشاف رابط رمزي أو نقطة إعادة تحليل (Junction) في مسار التثبيت. توقف المثبّت بأمان لحماية حدود أمان العامل المصعّد.
arabic.UpgradeNotice=تم رصد تثبيت قائم لـ PC DETECTIVE X V7 وسيتم تنفيذ ترقية أو إصلاح نظيف.%n%nستبقى إعداداتك في %LOCALAPPDATA%\PCDetectiveX ومخزن الاسترداد الموثّق في C:\ProgramData\PCDetectiveX\Recovery محفوظة بالكامل دون أي مساس.
arabic.LegacyV6Notice=تم رصد مجلد قديم لإصدار PC DETECTIVE X v6.x داخل %LOCALAPPDATA%\Programs\PC DETECTIVE X.%n%nيُثبّت الإصدار V7 داخل المجلد المحمي C:\Program Files\PC Detective X للتحقق الصارم من صلاحيات الاسترداد، وستبقى بياناتك وإعداداتك في %LOCALAPPDATA%\PCDetectiveX محفوظة تلقائياً.
arabic.PostInstallHashMismatch=إيقاف أمني: فشل التحقق من بصمة SHA-256 بعد التثبيت لأحد ملفات V7 التنفيذية أو سكربت تحصين ACL. تم عزل/حذف ملف العامل غير الموثّق بأمان. لا تشغّل أوامر الاسترداد المصعّدة حتى يكتمل تثبيت موثّق.
arabic.PostInstallAclFailed=تنبيه أمني: لم يكتمل تحصين صلاحيات ACL لمجلد Program Files بنجاح. تم حذف ملف العامل غير المحصّن بأمان وستبقى أوامر الاسترداد المصعّدة محجوبة تلقائياً حتى إعادة تشغيل المثبّت (وضع الإصلاح).
arabic.UpgradeRestoredNotice=اكتمل التراجع الآمن: فشل التحقق من السلامة أو صلاحيات ACL أثناء الترقية، فقام المثبّت تلقائياً باستعادة نسختك السابقة العاملة من PC DETECTIVE X V7 وإعادة توثيق صلاحيات Program Files.%n%nتبقى إعداداتك في %LOCALAPPDATA%\PCDetectiveX ومخزن الاسترداد في C:\ProgramData\PCDetectiveX\Recovery سليمة 100%.
arabic.UpgradeBackupFailedAbort=إيقاف أمان: تعذّر إنشاء نسخة احتياطية موثّقة من تثبيت PC DETECTIVE X V7 العامل حالياً قبل استبدال الملفات.%n%nلحماية تثبيتك العامل، توقف المثبّت بأمان دون تعديل Program Files أو بيانات الاسترداد. تحقق من مساحة القرص والصلاحيات ثم أعد المحاولة.
arabic.UninstallGameActiveBlock=توقف آمن: توجد لعبة أو نظام أو تعريف مكافحة غش نشط حالياً. توقفت الإزالة بأمان دون أي تعديل على النظام. أغلق جميع الألعاب أولاً ثم أعد المحاولة.
arabic.UninstallRecoveryWarning=تم رصد بيانات استرداد محمية:%n%nتوجد بيانات استرداد موثّقة لـ PC DETECTIVE X داخل C:\ProgramData\PCDetectiveX\Recovery (أو مجلد اختبار حركة النوافذ).%n%n• ستزيل عملية الإزالة ملفات التطبيق الرئيسي من Program Files فقط، مع حفظ C:\ProgramData\PCDetectiveX\Recovery و%LOCALAPPDATA%\PCDetectiveX ونسخة مستقلة موثّقة من pcdx-emergency-recovery.exe داخل C:\ProgramData\PCDetectiveX\EmergencyRecovery.%n• إذا كانت لديك تعديلات نشطة لم تتراجع عنها بعد، اختر «لا» لإلغاء الإزالة والتراجع عنها من داخل التطبيق أولاً.%n%nهل تريد المتابعة مع حفظ مخزن الاسترداد وأداة الاسترداد الطارئ المستقلة؟
arabic.UninstallPreserveFailed=إيقاف أمان: تعذّر توثيق وحفظ نسخة مستقلة من pcdx-emergency-recovery.exe أثناء وجود بيانات استرداد موثّقة. تم إلغاء الإزالة بأمان لضمان بقاء الاسترداد الطارئ متاحاً.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcutTask}"; GroupDescription: "{cm:PermissionsGroup}"
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:PermissionsGroup}"
Name: "perflogusers"; Description: "{cm:PerfLogUsersTask}"; GroupDescription: "{cm:PermissionsGroup}"
Name: "initrecovery"; Description: "{cm:InitRecoveryTask}"; GroupDescription: "{cm:PermissionsGroup}"
Name: "recoveryshortcut"; Description: "{cm:RecoveryShortcutTask}"; GroupDescription: "{cm:OptionalGroup}"; Flags: unchecked

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "PCDetectiveX"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Files]
Source: "{#StageDir}\pc-detective-x.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-optimizer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-optimizer-worker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-emergency-recovery.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\RELEASE_MANIFEST.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\scripts\v7_harden_install_acl.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\scripts\v7_harden_install_acl.ps1"; DestDir: "{tmp}"; DestName: "pcdx_setup_helper.ps1"; Flags: dontcopy
Source: "{#StageDir}\scripts\game_safety.ps1"; DestDir: "{tmp}"; DestName: "game_safety.ps1"; Flags: dontcopy
Source: "{#StageDir}\scripts\game_safety.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\PresentMon-2.6.0-x64.exe"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\LICENSE.txt"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-thermal-broker.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\tools\PawnIO\modules\IntelMSR.bin"; DestDir: "{app}\tools\PawnIO\modules"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\docs\V7_ARCHITECTURE_AR.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\docs\V7_INSTALLER_AND_SECURITY_AUDIT.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\docs\V7_USER_GUIDE_AND_TROUBLESHOOTING_AR_EN.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\docs\V7_RELEASE_READINESS_AND_TEST_MATRIX.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppDisplayName}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autoprograms}\{#MyAppDisplayName}\{#MyAppDisplayName} — Recovery"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--area recovery"; WorkingDir: "{app}"
Name: "{autoprograms}\{#MyAppDisplayName}\{cm:UninstallProgram,{#MyAppDisplayName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon
Name: "{autodesktop}\{#MyAppDisplayName} — Recovery"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--area recovery"; WorkingDir: "{app}"; Tasks: recoveryshortcut

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchAppDesc}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: IsPostInstallVerified

[Code]
const
  PCDX_GENERIC_WRITE = $40000000;
  PCDX_OPEN_EXISTING = 3;
  PCDX_FILE_ATTR_NORMAL = $00000080;
  PCDX_FILE_ATTR_REPARSE_POINT = $00000400;
  PCDX_INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
  PCDX_INVALID_HANDLE = -1;
  PCDX_TH32CS_SNAPPROCESS = $00000002;
  PCDX_MAX_PATH = 260;
  PCDX_SC_MANAGER_CONNECT = $0001;
  PCDX_SERVICE_QUERY_STATUS = $0004;
  PCDX_SERVICE_START_PENDING = $00000002;
  PCDX_SERVICE_RUNNING = $00000004;
  PCDX_ERROR_SERVICE_DOES_NOT_EXIST = 1060;

type
  TServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

  TProcessEntry32W = record
    dwSize: DWORD;
    cntUsage: DWORD;
    th32ProcessID: DWORD;
    th32DefaultHeapID: DWORD_PTR;
    th32ModuleID: DWORD;
    cntThreads: DWORD;
    th32ParentProcessID: DWORD;
    pcPriClassBase: Longint;
    dwFlags: DWORD;
    szExeFile: array[0..PCDX_MAX_PATH - 1] of WideChar;
  end;

var
  IsUpgradeOrRepair: Boolean;
  UpgradeBackupCreated: Boolean;
  LegacyV6Detected: Boolean;
  PostInstallVerified: Boolean;
  PostInstallFailed: Boolean;

function CreateFileW(
  lpFileName: string;
  dwDesiredAccess: DWORD;
  dwShareMode: DWORD;
  lpSecurityAttributes: DWORD_PTR;
  dwCreationDisposition: DWORD;
  dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';

function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

function GetFileAttributesW(lpFileName: string): DWORD;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function CreateToolhelp32Snapshot(dwFlags, th32ProcessID: DWORD): THandle;
  external 'CreateToolhelp32Snapshot@kernel32.dll stdcall';

function Process32FirstW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32FirstW@kernel32.dll stdcall';

function Process32NextW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32NextW@kernel32.dll stdcall';

function OpenSCManagerW(lpMachineName, lpDatabaseName: DWORD_PTR; dwDesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';

function OpenServiceW(hSCManager: THandle; lpServiceName: string; dwDesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';

function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): BOOL;
  external 'QueryServiceStatus@advapi32.dll stdcall';

function CloseServiceHandle(hSCObject: THandle): BOOL;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function IsPostInstallVerified: Boolean;
begin
  Result := PostInstallVerified;
end;

function SafeQuotedArg(const Value: string): string;
var
  Clean: string;
begin
  Clean := RemoveBackslashUnlessRoot(Value);
  if (Length(Clean) > 0) and (Clean[Length(Clean)] = '\') then
    Clean := Clean + '\';
  Result := '"' + Clean + '"';
end;

function WideCharArrayToLowerStr(const Arr: array of WideChar): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(Arr) - 1 do
  begin
    if Arr[I] = #0 then
      Break;
    Result := Result + Arr[I];
  end;
  Result := Lowercase(Result);
end;

function IsBlockedGameOrAntiCheatName(const LowerName: string): Boolean;
begin
  { Distinguish active game/anti-cheat sessions (`vgc.exe`, `valorant`, `league of legends.exe`)
    from always-on idle tray helper (`vgtray.exe`) so Vanguard users can install/update when not gaming. }
  Result :=
    (Pos('rob run', LowerName) > 0) or (Pos('robrun', LowerName) = 1) or
    (Pos('rob_run', LowerName) = 1) or (Pos('rob-run', LowerName) = 1) or
    (Pos('easyanticheat', LowerName) > 0) or
    (Pos('vgc.exe', LowerName) > 0) or
    (Pos('faceit', LowerName) > 0) or
    (Pos('beservice', LowerName) > 0) or
    (Pos('bedaisy', LowerName) > 0) or
    (Pos('battleye', LowerName) > 0) or
    (Pos('ricochet', LowerName) > 0) or
    (Pos('eaanticheat', LowerName) > 0) or
    (Pos('esportal', LowerName) > 0) or
    (Pos('eseaclient', LowerName) > 0) or
    (Pos('hoyokprotect', LowerName) > 0) or
    (Pos('xhunter1', LowerName) > 0) or
    (LowerName = 'cs2.exe') or
    (Pos('valorant', LowerName) > 0) or
    (LowerName = 'league of legends.exe') or
    (LowerName = 'overwatch.exe') or
    (LowerName = 'cod.exe') or
    (LowerName = 'r5apex.exe') or
    (Pos('fortnite', LowerName) > 0) or
    (Pos('tslgame', LowerName) > 0) or
    (Pos('pubg', LowerName) > 0) or
    (LowerName = 'eldenring.exe') or
    (LowerName = 'cyberpunk2077.exe');
end;

function IsKernelDriverRunning(hScm: THandle; const ServiceName: string): Boolean;
var
  hSvc: THandle;
  St: TServiceStatus;
  LastErr: Longint;
begin
  Result := False;
  hSvc := OpenServiceW(hScm, ServiceName, PCDX_SERVICE_QUERY_STATUS);
  if hSvc = 0 then
  begin
    LastErr := DLLGetLastError;
    { Fail CLOSED on ERROR_ACCESS_DENIED (5) or any error other than ERROR_SERVICE_DOES_NOT_EXIST (1060):
      protected PPL anti-cheat services frequently return ACCESS_DENIED when present/running. }
    if LastErr <> PCDX_ERROR_SERVICE_DOES_NOT_EXIST then
      Result := True;
    Exit;
  end;
  try
    if not QueryServiceStatus(hSvc, St) then
      Result := True
    else if (St.dwCurrentState = PCDX_SERVICE_RUNNING) or (St.dwCurrentState = PCDX_SERVICE_START_PENDING) then
      Result := True;
  finally
    CloseServiceHandle(hSvc);
  end;
end;

function IsAnyAntiCheatDriverRunning: Boolean;
var
  hScm: THandle;
begin
  Result := False;
  { Pass NULL (0, 0) for local machine and SERVICES_ACTIVE_DATABASE; fail CLOSED if SCM cannot be opened. }
  hScm := OpenSCManagerW(0, 0, PCDX_SC_MANAGER_CONNECT);
  if hScm = 0 then
  begin
    Result := True;
    Exit;
  end;
  try
    { Check active session-bound anti-cheat kernel drivers (boot-start `vgk` stays loaded even
      when no Riot game is running; active Riot gameplay is gated above via `vgc.exe`/`valorant`/`league of legends.exe`). }
    Result :=
      IsKernelDriverRunning(hScm, 'EasyAntiCheat_EOSSys') or
      IsKernelDriverRunning(hScm, 'EasyAntiCheat') or
      IsKernelDriverRunning(hScm, 'BEDaisy') or
      IsKernelDriverRunning(hScm, 'FACEIT') or
      IsKernelDriverRunning(hScm, 'Randgrid') or
      IsKernelDriverRunning(hScm, 'EAAntiCheat');
  finally
    CloseServiceHandle(hScm);
  end;
end;

function IsAnyGameOrAntiCheatRunning: Boolean;
var
  Snap: THandle;
  PE: TProcessEntry32W;
  ExeLower: string;
  GateCode: Integer;
begin
  Result := True;
  { Run the same read-only process and driver classifier embedded by the Rust worker,
    including at uninstall. No disk-sourced PowerShell code or inherited module paths. }
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -EncodedCommand {#BundledGameGate}',
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, GateCode) then Exit;
  if GateCode <> 0 then Exit;
  Result := False;
  if IsAnyAntiCheatDriverRunning then
  begin
    Result := True;
    Exit;
  end;
  Snap := CreateToolhelp32Snapshot(PCDX_TH32CS_SNAPPROCESS, 0);
  if Snap = THandle(PCDX_INVALID_HANDLE) then
  begin
    { Fail CLOSED when process enumeration cannot be verified. }
    Result := True;
    Exit;
  end;
  try
    PE.dwSize := SizeOf(PE);
    if not Process32FirstW(Snap, PE) then
    begin
      Result := True;
      Exit;
    end;
    repeat
      ExeLower := WideCharArrayToLowerStr(PE.szExeFile);
      if IsBlockedGameOrAntiCheatName(ExeLower) then
      begin
        Result := True;
        Break;
      end;
    until not Process32NextW(Snap, PE);
    if (not Result) and (DLLGetLastError <> 18) then Result := True;
  finally
    CloseHandle(Snap);
  end;
end;

function IsFileInUseByRunningApp(const FilePath: string): Boolean;
var
  H: THandle;
begin
  Result := False;
  if not FileExists(FilePath) then
    Exit;
  H := CreateFileW(FilePath, PCDX_GENERIC_WRITE, 0, 0, PCDX_OPEN_EXISTING, PCDX_FILE_ATTR_NORMAL, 0);
  if H = THandle(PCDX_INVALID_HANDLE) then
    Result := True
  else
    CloseHandle(H);
end;

function IsAnyPcdxBinaryRunning(const TargetDir: string): Boolean;
begin
  Result :=
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyAppExeName}') or
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyOptimizerExeName}') or
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyWorkerExeName}') or
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyEmergencyExeName}') or
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyLegacyHelperExeName}');
end;

function IsPathReparsePoint(const PathStr: string): Boolean;
var
  Attrs: DWORD;
begin
  Result := False;
  if (not DirExists(PathStr)) and (not FileExists(PathStr)) then
    Exit;
  Attrs := GetFileAttributesW(PathStr);
  if (Attrs <> PCDX_INVALID_FILE_ATTRIBUTES) and ((Attrs and PCDX_FILE_ATTR_REPARSE_POINT) <> 0) then
    Result := True;
end;

function HasReparsePointInInstallChain(const TargetDir: string): Boolean;
var
  Cur, ParentDir: string;
begin
  Result := False;
  Cur := RemoveBackslashUnlessRoot(TargetDir);
  while Length(Cur) > 0 do
  begin
    if IsPathReparsePoint(Cur) then
    begin
      Result := True;
      Exit;
    end;
    ParentDir := ExtractFileDir(Cur);
    if (ParentDir = '') or (ParentDir = Cur) then
      Break;
    Cur := ParentDir;
  end;
end;

function HasAuthenticatedRecoveryStore(): Boolean;
var
  RecDir, CanaryDir: string;
begin
  RecDir := ExpandConstant('{commonappdata}\PCDetectiveX\Recovery');
  CanaryDir := ExpandConstant('{commonappdata}\PCDetectiveX\HostCanary_VisualAnimation');
  Result :=
    FileExists(AddBackslash(RecDir) + 'recovery-journal.v2') or
    FileExists(AddBackslash(RecDir) + 'recovery-key.v1.dpapi') or
    FileExists(AddBackslash(RecDir) + 'recovery-head.v2.seal') or
    FileExists(AddBackslash(RecDir) + 'recovery-store.v2.meta') or
    FileExists(AddBackslash(CanaryDir) + 'recovery-journal.v2') or
    FileExists(AddBackslash(CanaryDir) + 'recovery-key.v1.dpapi') or
    FileExists(AddBackslash(CanaryDir) + 'recovery-head.v2.seal');
end;

function InitializeSetup(): Boolean;
var
  TargetDir: string;
begin
  PostInstallVerified := False;
  PostInstallFailed := False;
  UpgradeBackupCreated := False;
  if IsAnyGameOrAntiCheatRunning then
  begin
    Log('PCDX:gaming-gate');
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:GameActiveBlock}'), mbInformation, MB_OK);
    Result := False;
    Exit;
  end;

  TargetDir := ExpandConstant('{commonpf64}\{#MyAppName}');
  IsUpgradeOrRepair := FileExists(AddBackslash(TargetDir) + '{#MyAppExeName}');

  Result := True;
end;

procedure InitializeWizard;
var
  Code: Integer;
  Probe: string;
begin
  { Only a fixed result code crosses from the original profile into elevated Setup. }
  Probe := '-NoLogo -NoProfile -NonInteractive -Command "' +
    'try { if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 12 }; ' +
    '$p=[IO.Path]::Combine([Environment]::GetFolderPath(''LocalApplicationData''),''Programs\PC DETECTIVE X\{#MyAppExeName}''); ' +
    'if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::Directory) -ne 0) { exit 12 }; exit 10 } ' +
    'catch [IO.FileNotFoundException] { exit 11 } catch [IO.DirectoryNotFoundException] { exit 11 } catch { exit 12 }"';
  LegacyV6Detected := False;
  if ExecAsOriginalUser(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Probe,
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    LegacyV6Detected := Code = 10;
    if LegacyV6Detected then Log('PCDX:legacy-original-user=present')
    else if Code = 11 then Log('PCDX:legacy-original-user=absent')
    else Log('PCDX:legacy-original-user=unknown');
  end
  else Log('PCDX:legacy-original-user=unknown');
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpReady) and (not WizardSilent) then
  begin
    if IsUpgradeOrRepair then
      MsgBox(ExpandConstant('{cm:UpgradeNotice}'), mbInformation, MB_OK);
    if LegacyV6Detected then
    begin
      MsgBox(ExpandConstant('{cm:LegacyV6Notice}'), mbInformation, MB_OK);
      Log('PCDX:legacy-notice=acknowledged');
    end;
  end;
end;

function HasCompleteExistingV7Install(const TargetDir: string): Boolean;
begin
  Result :=
    FileExists(AddBackslash(TargetDir) + '{#MyAppExeName}') and
    FileExists(AddBackslash(TargetDir) + '{#MyOptimizerExeName}') and
    FileExists(AddBackslash(TargetDir) + '{#MyWorkerExeName}') and
    FileExists(AddBackslash(TargetDir) + '{#MyEmergencyExeName}') and
    FileExists(AddBackslash(TargetDir) + 'scripts\v7_harden_install_acl.ps1');
end;

function VerifiedSetupHelper(): string;
var
  GameSafetyTmp: string;
begin
  Result := ExpandConstant('{tmp}\pcdx_setup_helper.ps1');
  if not FileExists(Result) then
    ExtractTemporaryFile('pcdx_setup_helper.ps1');
  if Uppercase(GetSHA256OfFile(Result)) <> '{#ExpectedHardenScriptSha256}' then
  begin
    Log('PCDX:helper-verify-failure=pcdx_setup_helper.ps1');
    RaiseException('Embedded setup helper integrity failure');
  end;

  GameSafetyTmp := ExpandConstant('{tmp}\game_safety.ps1');
  if not FileExists(GameSafetyTmp) then
    ExtractTemporaryFile('game_safety.ps1');
  if Uppercase(GetSHA256OfFile(GameSafetyTmp)) <> '{#ExpectedGameSafetySha256}' then
  begin
    Log('PCDX:helper-verify-failure=game_safety.ps1');
    RaiseException('Embedded game safety helper integrity failure');
  end;
end;

procedure LogHelperDiagnostics(const StageName, DiagLogPath: string; const ExecOk: Boolean; const ResultCode: Integer);
var
  ExecStr: string;
  Lines: TArrayOfString;
  I, MaxLines: Integer;
begin
  if ExecOk then
    ExecStr := 'True'
  else
    ExecStr := 'False';
  Log('PCDX:helper-exec stage=' + StageName + ' exec-ok=' + ExecStr + ' exit-code=' + IntToStr(ResultCode));
  if FileExists(DiagLogPath) then
  begin
    if IsPathReparsePoint(DiagLogPath) then
    begin
      Log('PCDX:helper-diag[' + StageName + ']: refused diagnostic log reparse point');
    end
    else
    begin
      if LoadStringsFromFile(DiagLogPath, Lines) then
      begin
        MaxLines := GetArrayLength(Lines);
        if MaxLines > 40 then
          MaxLines := 40;
        for I := 0 to MaxLines - 1 do
          Log('PCDX:helper-diag[' + StageName + ']: ' + Lines[I]);
      end;
      DeleteFile(DiagLogPath);
    end;
  end
  else if (not ExecOk) or (ResultCode <> 0) then
  begin
    Log('PCDX:helper-diag[' + StageName + ']: no diagnostic log produced (check PowerShell startup or parameter binding)');
  end;
end;

function BackupExistingInstallBeforeUpgrade(const TargetDir: string): Boolean;
var
  ScriptToRun, PsExe, BackupDir, RecoveryRoot, DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  Result := False;
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_backup.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);
  try
    ScriptToRun := VerifiedSetupHelper();
  except
    Log('PCDX:helper-extract-exception[BackupBeforeUpgrade]=' + GetExceptionMessage);
    Exit;
  end;
  BackupDir := ExpandConstant('{commonappdata}\PCDetectiveX_UpgradeBackup');
  RecoveryRoot := ExpandConstant('{commonappdata}\PCDetectiveX');
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(ScriptToRun) +
    ' -Mode BackupBeforeUpgrade' +
    ' -InstallDir ' + SafeQuotedArg(TargetDir) +
    ' -RecoveryRoot ' + SafeQuotedArg(RecoveryRoot) +
    ' -UpgradeBackupDir ' + SafeQuotedArg(BackupDir) +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);
  ExecOk := Exec(PsExe, PsParams, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('BackupBeforeUpgrade', DiagLog, ExecOk, ResultCode);
  Result := ExecOk and (ResultCode = 0);
end;

function RestorePreviousInstallAfterFailure(const AppDir: string): Boolean;
var
  BackupHardenPs1, PsExe, BackupDir, DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  Result := False;
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_restore.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);
  BackupDir := ExpandConstant('{commonappdata}\PCDetectiveX_UpgradeBackup');
  try
    BackupHardenPs1 := VerifiedSetupHelper();
  except
    Log('PCDX:helper-extract-exception[RestoreUpgradeBackup]=' + GetExceptionMessage);
    Exit;
  end;
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if (not FileExists(PsExe)) or (not FileExists(BackupHardenPs1)) then
    Exit;
  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(BackupHardenPs1) +
    ' -Mode RestoreUpgradeBackup' +
    ' -InstallDir ' + SafeQuotedArg(AppDir) +
    ' -UpgradeBackupDir ' + SafeQuotedArg(BackupDir) +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);
  ExecOk := Exec(PsExe, PsParams, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('RestoreUpgradeBackup', DiagLog, ExecOk, ResultCode);
  Result := ExecOk and (ResultCode = 0);
  if Result then Log('PCDX:automatic-upgrade-restore-complete');
end;

procedure CleanupUpgradeBackup(const AppDir: string);
var
  HardenPs1, PsExe, BackupDir, DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_cleanup.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);
  try
    HardenPs1 := VerifiedSetupHelper();
  except
    Log('PCDX:helper-extract-exception[CleanupUpgradeBackup]=' + GetExceptionMessage);
    Exit;
  end;
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  BackupDir := ExpandConstant('{commonappdata}\PCDetectiveX_UpgradeBackup');
  if (not FileExists(PsExe)) or (not FileExists(HardenPs1)) then
    Exit;
  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(HardenPs1) +
    ' -Mode CleanupUpgradeBackup' +
    ' -InstallDir ' + SafeQuotedArg(AppDir) +
    ' -UpgradeBackupDir ' + SafeQuotedArg(BackupDir) +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);
  ExecOk := Exec(PsExe, PsParams, AppDir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('CleanupUpgradeBackup', DiagLog, ExecOk, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetDir: string;
begin
  Result := '';
  TargetDir := WizardDirValue;

  if IsAnyGameOrAntiCheatRunning then
  begin
    Log('PCDX:gaming-gate');
    Result := ExpandConstant('{cm:GameActiveBlock}');
    Exit;
  end;

  if HasReparsePointInInstallChain(TargetDir) then
  begin
    Log('PCDX:reparse-path');
    Result := ExpandConstant('{cm:ReparsePointAbort}');
    Exit;
  end;

  while IsAnyPcdxBinaryRunning(TargetDir) do
  begin
    if WizardSilent then
    begin
      Result := ExpandConstant('{cm:AppRunningAbortMsg}');
      Exit;
    end;
    if MsgBox(ExpandConstant('{cm:AppRunningRetryPrompt}'), mbError, MB_RETRYCANCEL) <> IDRETRY then
    begin
      Result := ExpandConstant('{cm:AppRunningAbortMsg}');
      Exit;
    end;
  end;

  if IsUpgradeOrRepair then
  begin
    UpgradeBackupCreated := BackupExistingInstallBeforeUpgrade(TargetDir);
    { Never overwrite a previously complete working V7 installation without a verified pre-upgrade backup. }
    if (not UpgradeBackupCreated) and HasCompleteExistingV7Install(TargetDir) then
    begin
      Result := ExpandConstant('{cm:UpgradeBackupFailedAbort}');
      Exit;
    end;
  end;
end;

procedure QuarantineUnverifiedWorker(const AppDir: string; const CleanFreshInstall: Boolean);
var
  WorkerPath: string;
  Removed: Boolean;
begin
  { Never leave an unverified or unhardened privileged worker executable inside Program Files. }
  { Strictly NEVER touch C:\ProgramData\PCDetectiveX or %LOCALAPPDATA%\PCDetectiveX. }
  WorkerPath := AddBackslash(AppDir) + '{#MyWorkerExeName}';
  if FileExists(WorkerPath) then
    DeleteFile(WorkerPath);
  Removed := not FileExists(WorkerPath);
  if Removed then
    Log('PCDX:worker-removed-fail-closed=True')
  else
    Log('PCDX:worker-removed-fail-closed=False');
  if CleanFreshInstall then
  begin
    DeleteFile(AddBackslash(AppDir) + '{#MyAppExeName}');
    DeleteFile(AddBackslash(AppDir) + '{#MyOptimizerExeName}');
    if not HasAuthenticatedRecoveryStore() then
      DeleteFile(AddBackslash(AppDir) + '{#MyEmergencyExeName}');
  end;
end;

procedure GrantOptionalPerfLogUsersPermission(const AppDir, HelperScript, PsExe: string);
var
  DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  { Strictly optional and non-fatal: resolves the installing desktop user SID and adds them to
    the localized group for SID S-1-5-32-559 with ZERO permanent service or kernel driver. }
  if not WizardIsTaskSelected('perflogusers') then
  begin
    Log('PCDX:perflogusers-task=skipped');
    Exit;
  end;
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_perflogusers.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);
  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(HelperScript) +
    ' -Mode GrantPerfLogUsers' +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);
  ExecOk := Exec(PsExe, PsParams, AppDir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('GrantPerfLogUsers', DiagLog, ExecOk, ResultCode);
  if ExecOk and (ResultCode = 0) then
    Log('PCDX:perflogusers-task=ok')
  else
    Log('PCDX:perflogusers-task=nonfatal-warning exit-code=' + IntToStr(ResultCode));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, MainExe, OptExe, WorkerExe, EmergExe, HardenPs1, GameSafetyPs1, HelperScript, PsExe, AuditDir, DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  if CurStep <> ssPostInstall then
    Exit;

  AppDir := ExpandConstant('{app}');
  MainExe := AddBackslash(AppDir) + '{#MyAppExeName}';
  OptExe := AddBackslash(AppDir) + '{#MyOptimizerExeName}';
  WorkerExe := AddBackslash(AppDir) + '{#MyWorkerExeName}';
  EmergExe := AddBackslash(AppDir) + '{#MyEmergencyExeName}';
  HardenPs1 := AddBackslash(AppDir) + 'scripts\v7_harden_install_acl.ps1';
  GameSafetyPs1 := AddBackslash(AppDir) + 'scripts\game_safety.ps1';
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  AuditDir := ExpandConstant('{commonappdata}\PCDetectiveX_Audit');
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_harden.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);

  if FileExists(AddBackslash(AppDir) + 'RELEASE_MANIFEST.json') then
    Log('PCDX:installed-manifest-sha256=' + Uppercase(GetSHA256OfFile(AddBackslash(AppDir) + 'RELEASE_MANIFEST.json')));
  if (not FileExists(PsExe)) or (not FileExists(MainExe)) or (not FileExists(OptExe)) or
     (not FileExists(WorkerExe)) or (not FileExists(EmergExe)) or (not FileExists(HardenPs1)) or (not FileExists(GameSafetyPs1)) or
     (Uppercase(GetSHA256OfFile(MainExe)) <> '{#ExpectedMainExeSha256}') or
     (Uppercase(GetSHA256OfFile(OptExe)) <> '{#ExpectedOptimizerExeSha256}') or
     (Uppercase(GetSHA256OfFile(WorkerExe)) <> '{#ExpectedWorkerExeSha256}') or
     (Uppercase(GetSHA256OfFile(EmergExe)) <> '{#ExpectedEmergencyExeSha256}') or
     (Uppercase(GetSHA256OfFile(HardenPs1)) <> '{#ExpectedHardenScriptSha256}') or
     (Uppercase(GetSHA256OfFile(GameSafetyPs1)) <> '{#ExpectedGameSafetySha256}') then
  begin
    PostInstallVerified := False;
    PostInstallFailed := True;
    Log('PCDX:postinstall-hash-failure');
    if UpgradeBackupCreated and RestorePreviousInstallAfterFailure(AppDir) then
    begin
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:UpgradeRestoredNotice}'), mbInformation, MB_OK);
    end
    else
    begin
      QuarantineUnverifiedWorker(AppDir, not IsUpgradeOrRepair);
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:PostInstallHashMismatch}'), mbCriticalError, MB_OK);
    end;
    Exit;
  end;

  HelperScript := '';
  try
    HelperScript := VerifiedSetupHelper();
  except
    PostInstallVerified := False;
    PostInstallFailed := True;
    Log('PCDX:helper-extract-exception[HardenAndVerify]=' + GetExceptionMessage);
    Log('PCDX:postinstall-hardening-failure');
    if UpgradeBackupCreated and RestorePreviousInstallAfterFailure(AppDir) then
    begin
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:UpgradeRestoredNotice}'), mbInformation, MB_OK);
    end
    else
    begin
      QuarantineUnverifiedWorker(AppDir, False);
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:PostInstallAclFailed}'), mbError, MB_OK);
    end;
    Exit;
  end;

  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(HelperScript) +
    ' -Mode HardenAndVerify' +
    ' -InstallDir ' + SafeQuotedArg(AppDir) +
    ' -ExpectedMainSha256 {#ExpectedMainExeSha256}' +
    ' -ExpectedOptimizerSha256 {#ExpectedOptimizerExeSha256}' +
    ' -ExpectedWorkerSha256 {#ExpectedWorkerExeSha256}' +
    ' -ExpectedEmergencySha256 {#ExpectedEmergencyExeSha256}' +
    ' -AuditDir ' + SafeQuotedArg(AuditDir) +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);
  if not WizardIsTaskSelected('initrecovery') then
  begin
    PsParams := PsParams + ' -SkipRecoveryInit';
    Log('PCDX:initrecovery-task=skipped');
  end
  else
    Log('PCDX:initrecovery-task=selected');

  ExecOk := Exec(PsExe, PsParams, AppDir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('HardenAndVerify', DiagLog, ExecOk, ResultCode);
  if ExecOk and (ResultCode = 0) then
  begin
    PostInstallVerified := True;
    PostInstallFailed := False;
    if UpgradeBackupCreated then
      CleanupUpgradeBackup(AppDir);
    GrantOptionalPerfLogUsersPermission(AppDir, HelperScript, PsExe);
  end
  else
  begin
    PostInstallVerified := False;
    PostInstallFailed := True;
    Log('PCDX:postinstall-hardening-failure');
    if UpgradeBackupCreated and RestorePreviousInstallAfterFailure(AppDir) then
    begin
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:UpgradeRestoredNotice}'), mbInformation, MB_OK);
    end
    else
    begin
      QuarantineUnverifiedWorker(AppDir, False);
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:PostInstallAclFailed}'), mbError, MB_OK);
    end;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if PostInstallFailed then
    Result := 1
  else
    Result := 0;
end;

function PreserveEmergencyRecoveryBeforeUninstall(const AppDir: string): Boolean;
var
  HardenPs1, EmergExe, PsExe, DiagLog, PsParams: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  Result := False;
  HardenPs1 := AddBackslash(AppDir) + 'scripts\v7_harden_install_acl.ps1';
  EmergExe := AddBackslash(AppDir) + '{#MyEmergencyExeName}';
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  DiagLog := ExpandConstant('{tmp}\pcdx_diag_preserve.log');
  if FileExists(DiagLog) then
    DeleteFile(DiagLog);

  if (not FileExists(PsExe)) or (not FileExists(HardenPs1)) or (not FileExists(EmergExe)) then
    Exit;
  if Uppercase(GetSHA256OfFile(HardenPs1)) <> '{#ExpectedHardenScriptSha256}' then
    Exit;
  if Uppercase(GetSHA256OfFile(EmergExe)) <> '{#ExpectedEmergencyExeSha256}' then
    Exit;

  PsParams :=
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + SafeQuotedArg(HardenPs1) +
    ' -Mode PreserveEmergencyForUninstall' +
    ' -InstallDir ' + SafeQuotedArg(AppDir) +
    ' -ExpectedEmergencySha256 {#ExpectedEmergencyExeSha256}' +
    ' -DiagnosticLogPath ' + SafeQuotedArg(DiagLog);

  ExecOk := Exec(PsExe, PsParams, AppDir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
  LogHelperDiagnostics('PreserveEmergencyForUninstall', DiagLog, ExecOk, ResultCode);
  Result := ExecOk and (ResultCode = 0);
end;

function InitializeUninstall(): Boolean;
var
  AppDir: string;
begin
  Result := True;

  if IsAnyGameOrAntiCheatRunning then
  begin
    Log('PCDX:gaming-gate');
    if not UninstallSilent then
      MsgBox(ExpandConstant('{cm:UninstallGameActiveBlock}'), mbInformation, MB_OK);
    Result := False;
    Exit;
  end;

  AppDir := ExpandConstant('{app}');
  while IsAnyPcdxBinaryRunning(AppDir) do
  begin
    if UninstallSilent then
    begin
      Result := False;
      Exit;
    end;
    if MsgBox(ExpandConstant('{cm:AppRunningRetryPrompt}'), mbError, MB_RETRYCANCEL) <> IDRETRY then
    begin
      Result := False;
      Exit;
    end;
  end;

  if HasAuthenticatedRecoveryStore() then
  begin
    if not UninstallSilent then
    begin
      if MsgBox(ExpandConstant('{cm:UninstallRecoveryWarning}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
      begin
        Result := False;
        Exit;
      end;
    end;

    { Fail closed if standalone pcdx-emergency-recovery.exe cannot be verified & preserved first. }
    if not PreserveEmergencyRecoveryBeforeUninstall(AppDir) then
    begin
      if not UninstallSilent then
        MsgBox(ExpandConstant('{cm:UninstallPreserveFailed}'), mbCriticalError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;
