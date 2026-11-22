; PC DETECTIVE X v6.16.0 RC1 — Unified Single-File Windows Installer (Inno Setup 6)
; Security, Least-Privilege & Transparency Guarantees:
;   1. PrivilegesRequired=lowest (installs per-user to %LOCALAPPDATA%\Programs\PC DETECTIVE X; NEVER requires Admin).
;   2. Unified Arabic (RTL) & English (LTR) support with explicit bilingual PawnIO & anti-cheat disclosure.
;   3. Optional signed PawnIO v2.2.0 driver task is UNCHECKED by default, requires a second explicit consent prompt,
;      verifies SHA-256 (1F519A22...) before execution, blocks driver install while games/anti-cheat are running,
;      and launches unmodified official PawnIO_setup.exe (-install -silent) via normal Windows UAC only when opted in.
;   4. CloseApplications=no: NEVER forcibly closes PC DETECTIVE X while a recording or unsaved session may be active;
;      prompts the user cleanly to save and exit first (Retry / Cancel).
;   5. Uninstallation removes only installed app files/shortcuts/HKCU registry and preserves %LOCALAPPDATA%\PCDetectiveX.
;   6. Never modifies Windows security (VBS, HVCI, Secure Boot, Defender, Vulnerable Driver Blocklist) or creates services.

#define MyAppName "PC DETECTIVE X"
#define MyAppVersion "6.16.0-rc1"
#define MyAppPublisher "PC Detective X Systems Engineering"
#define MyAppExeName "pc-detective-x.exe"
#define MyHelperExeName "pcdx-sensor-helper.exe"
#define StageDir "..\dist\PCDetectiveX_NativeSensor_RC_STAGE"
#define ExpectedPawnIoSetupSha256 "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"

[Setup]
AppId={{7B2B1C4E-8F34-4D4B-A191-5E1E5C0A9D21}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
DisableWelcomePage=no
ShowLanguageDialog=yes
UsePreviousAppDir=yes
UsePreviousTasks=no
CloseApplications=no
RestartApplications=no
OutputDir=..\dist\installer_output
OutputBaseFilename=PCDetectiveX-{#MyAppVersion}-Setup
Compression=lzma2/normal
LZMANumBlockThreads=1
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion=6.16.0.1
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=PC DETECTIVE X v6.16.0 RC1 Standard-User Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion=6.16.0.1
VersionInfoProductTextVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"; InfoBeforeFile: "INFO_BEFORE_EN.txt"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"; InfoBeforeFile: "INFO_BEFORE_AR.txt"

[CustomMessages]
; --- English ---
english.ShortcutsGroup=Shortcuts:
english.DesktopShortcutTask=Create a Desktop shortcut for PC DETECTIVE X (Standard User)
english.PawnIoGroup=Optional Native Intel CPU Temperature Driver (OFF by default — NOT driver-free when enabled):
english.PawnIoTask=OPTIONAL: Install signed PawnIO v2.2.0 driver for native Intel CPU temp without HWiNFO (Requires separate UAC; anti-cheat compatibility NOT guaranteed)
english.PawnIoStatus=Installing optional signed PawnIO v2.2.0 driver (restricted WHQL edition)...
english.LaunchAppDesc=Launch PC DETECTIVE X (Standard User)
english.AppRunningRetryPrompt=PC DETECTIVE X is currently running from this folder and may have an active recording or unsaved analysis session.%n%nThis installer will NOT forcibly close the application. Please save your work and close PC DETECTIVE X normally (including from the system tray), then click Retry — or click Cancel to abort safely.
english.AppRunningAbortMsg=Setup cancelled safely because PC DETECTIVE X is still running. Save your work and exit the application before upgrading or uninstalling.
english.PawnIoConfirmBody=EXPLICIT DRIVER & ANTI-CHEAT CONFIRMATION:%n%nYou selected the OPTIONAL third-party Microsoft-WHQL-signed PawnIO v2.2.0 kernel driver.%n%n• Native CPU temperature without HWiNFO is NOT driver-free.%n• Compatibility is NOT guaranteed with every kernel anti-cheat (e.g. Riot Vanguard, FACEIT AC, or future EAC/BattlEye/Ricochet policies).%n• Close all games and anti-cheat software before proceeding.%n• Windows will show a normal UAC prompt for PawnIO_setup.exe.%n%nProceed with optional PawnIO v2.2.0 installation? (Click No to install PC DETECTIVE X with ZERO kernel drivers.)
english.PawnIoHashMismatch=SECURITY ABORT: PawnIO_setup.exe SHA-256 verification failed. Optional driver installation was skipped safely; PC DETECTIVE X main app remains installed.
english.PawnIoGameActiveAbort=SAFE PAUSE: An active game or anti-cheat process was detected. Optional PawnIO installation was skipped safely to avoid interfering with your game. Close all games/anti-cheat and run PawnIO_setup.exe later if desired.
english.PawnIoUninstallPrompt=Optional signed PawnIO driver is installed on this PC.%n%nDo you ALSO want to completely remove PawnIO (service + DriverStore package) via normal Windows UAC?%n(Your telemetry data in %%LOCALAPPDATA%%\PCDetectiveX will still be preserved.)

; --- Arabic ---
arabic.ShortcutsGroup=الاختصارات:
arabic.DesktopShortcutTask=إنشاء اختصار على سطح المكتب لتطبيق PC DETECTIVE X (مستخدم قياسي)
arabic.PawnIoGroup=تعريف حرارة معالج Intel الاختياري (معطّل افتراضياً — ليس خالياً من تعريفات النواة عند التفعيل):
arabic.PawnIoTask=اختياري: تثبيت تعريف PawnIO v2.2.0 الموقّع لقراءة حرارة Intel بدون HWiNFO (يتطلب UAC منفصلاً؛ التوافق مع مضادات الغش غير مضمون)
arabic.PawnIoStatus=جارٍ تثبيت تعريف PawnIO v2.2.0 الموقّع الاختياري...
arabic.LaunchAppDesc=تشغيل PC DETECTIVE X (مستخدم قياسي)
arabic.AppRunningRetryPrompt=تطبيق PC DETECTIVE X يعمل حالياً من هذا المجلد وقد يحتوي على جلسة تسجيل نشطة أو عمل غير محفوظ.%n%nلن يقوم هذا المثبّت بإغلاق التطبيق قسراً. يرجى حفظ عملك وإغلاق PC DETECTIVE X بشكل طبيعي (بما في ذلك من أيقونة شريط المهام)، ثم الضغط على «إعادة المحاولة» — أو «إلغاء» للتوقف بأمان.
arabic.AppRunningAbortMsg=تم إلغاء العملية بأمان لأن PC DETECTIVE X لا يزال يعمل. يرجى حفظ عملك وإغلاق التطبيق قبل الترقية أو الإزالة.
arabic.PawnIoConfirmBody=تأكيد صريح لتثبيت التعريف وإفصاح مضادات الغش:%n%nلقد اخترت تثبيت تعريف النواة الاختياري الموقّع من Microsoft WHQL وهو PawnIO v2.2.0.%n%n• قراءة حرارة المعالج الأصلية بدون HWiNFO ليست خالية من تعريفات النواة.%n• لا نضمن التوافق مع جميع أنظمة مضادات الغش على مستوى النواة (مثل Riot Vanguard أو FACEIT AC أو تحديثات EAC/BattlEye/Ricochet).%n• تأكد من إغلاق جميع الألعاب ومضادات الغش قبل المتابعة.%n• سيعرض ويندوز نافذة UAC طبيعية لملف PawnIO_setup.exe.%n%nهل تريد المتابعة بتثبيت PawnIO v2.2.0 الاختياري؟ (اختر «لا» لتثبيت PC DETECTIVE X بدون أي تعريف نواة.)
arabic.PawnIoHashMismatch=إيقاف أمني: فشل التحقق من تجزئة SHA-256 لملف PawnIO_setup.exe. تم تخطي تثبيت التعريف بأمان مع بقاء التطبيق الرئيسي مثبّتاً.
arabic.PawnIoGameActiveAbort=توقف آمن: تم اكتشاف لعبة أو مضاد غش نشط حالياً. تم تخطي تثبيت PawnIO بأمان لعدم التدخل في لعبتك. أغلق جميع الألعاب ومضادات الغش إن رغبت بتثبيته لاحقاً.
arabic.PawnIoUninstallPrompt=تعريف PawnIO الاختياري مثبّت حالياً على هذا الجهاز.%n%nهل تريد أيضاً إزالة PawnIO بالكامل (الخدمة وحزمة DriverStore) عبر نافذة UAC طبيعية؟%n(ستبقى بيانات القياس الخاصة بك في %%LOCALAPPDATA%%\PCDetectiveX محفوظة بأمان.)

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcutTask}"; GroupDescription: "{cm:ShortcutsGroup}"
Name: "installpawnio"; Description: "{cm:PawnIoTask}"; GroupDescription: "{cm:PawnIoGroup}"; Flags: unchecked

[Files]
Source: "{#StageDir}\pc-detective-x.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-sensor-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\RELEASE_MANIFEST.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\CLEAN_WINDOWS_COMPATIBILITY_TEST_PLAN.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\scripts\uninstall_pawnio_rollback.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\*"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion recursesubdirs
Source: "{#StageDir}\tools\PawnIO\*"; DestDir: "{app}\tools\PawnIO"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autoprograms}\{#MyAppName}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; Strictly optional & explicit opt-in ONLY: verified SHA-256 + zero active game/AC check before UAC elevation of PawnIO_setup.exe.
Filename: "{app}\tools\PawnIO\PawnIO_setup.exe"; Parameters: "-install -silent"; Verb: "runas"; StatusMsg: "{cm:PawnIoStatus}"; Flags: shellexec waituntilterminated; Tasks: installpawnio; Check: VerifyPawnIoBeforeRun
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchAppDesc}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[Code]
const
  PCDX_GENERIC_WRITE = $40000000;
  PCDX_OPEN_EXISTING = 3;
  PCDX_FILE_ATTR_NORMAL = $00000080;
  PCDX_INVALID_HANDLE = -1;
  PCDX_TH32CS_SNAPPROCESS = $00000002;
  PCDX_MAX_PATH = 260;

type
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

function CreateToolhelp32Snapshot(dwFlags, th32ProcessID: DWORD): THandle;
  external 'CreateToolhelp32Snapshot@kernel32.dll stdcall';

function Process32FirstW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32FirstW@kernel32.dll stdcall';

function Process32NextW(hSnapshot: THandle; var lppe: TProcessEntry32W): BOOL;
  external 'Process32NextW@kernel32.dll stdcall';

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

function IsTargetAppOrHelperRunning(const TargetDir: string): Boolean;
begin
  Result :=
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyAppExeName}') or
    IsFileInUseByRunningApp(AddBackslash(TargetDir) + '{#MyHelperExeName}');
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
  Result :=
    (Pos('rob run', LowerName) > 0) or
    (Pos('easyanticheat', LowerName) > 0) or
    (Pos('vgc.exe', LowerName) > 0) or
    (Pos('vgtray.exe', LowerName) > 0) or
    (Pos('vanguard', LowerName) > 0) or
    (Pos('faceit', LowerName) > 0) or
    (Pos('beservice', LowerName) > 0) or
    (Pos('bedaisy', LowerName) > 0) or
    (Pos('battleye', LowerName) > 0) or
    (Pos('ricochet', LowerName) > 0) or
    (Pos('eaanticheat', LowerName) > 0) or
    (Pos('esportal', LowerName) > 0) or
    (Pos('eseaclient', LowerName) > 0) or
    (LowerName = 'cs2.exe') or
    (Pos('valorant', LowerName) > 0) or
    (LowerName = 'overwatch.exe') or
    (LowerName = 'cod.exe') or
    (LowerName = 'r5apex.exe') or
    (Pos('fortniteclient', LowerName) > 0) or
    (Pos('tslgame', LowerName) > 0);
end;

function IsAnyGameOrAntiCheatRunning: Boolean;
var
  Snap: THandle;
  PE: TProcessEntry32W;
  ExeLower: string;
begin
  Result := False;
  Snap := CreateToolhelp32Snapshot(PCDX_TH32CS_SNAPPROCESS, 0);
  if Snap = THandle(PCDX_INVALID_HANDLE) then
    Exit;
  try
    PE.dwSize := SizeOf(PE);
    if Process32FirstW(Snap, PE) then
    begin
      repeat
        ExeLower := WideCharArrayToLowerStr(PE.szExeFile);
        if IsBlockedGameOrAntiCheatName(ExeLower) then
        begin
          Result := True;
          Break;
        end;
      until not Process32NextW(Snap, PE);
    end;
  finally
    CloseHandle(Snap);
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  I: Integer;
begin
  Result := True;
  if (CurPageID = wpSelectTasks) and WizardIsTaskSelected('installpawnio') then
  begin
    if MsgBox(ExpandConstant('{cm:PawnIoConfirmBody}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
    begin
      for I := 0 to WizardForm.TasksList.Items.Count - 1 do
      begin
        if Pos('PawnIO', WizardForm.TasksList.ItemCaption[I]) > 0 then
          WizardForm.TasksList.Checked[I] := False;
      end;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetDir: string;
begin
  Result := '';
  TargetDir := WizardDirValue;
  while IsTargetAppOrHelperRunning(TargetDir) do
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
end;

function VerifyPawnIoBeforeRun: Boolean;
var
  SetupPath: string;
  ActualHash: string;
begin
  Result := False;
  SetupPath := ExpandConstant('{app}\tools\PawnIO\PawnIO_setup.exe');
  if not FileExists(SetupPath) then
    Exit;
  ActualHash := Uppercase(GetSHA256OfFile(SetupPath));
  if ActualHash <> '{#ExpectedPawnIoSetupSha256}' then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:PawnIoHashMismatch}'), mbCriticalError, MB_OK);
    Exit;
  end;
  if IsAnyGameOrAntiCheatRunning then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:PawnIoGameActiveAbort}'), mbInformation, MB_OK);
    Exit;
  end;
  Result := True;
end;

function InitializeUninstall(): Boolean;
var
  AppDir: string;
begin
  Result := True;
  AppDir := ExpandConstant('{app}');
  while IsTargetAppOrHelperRunning(AppDir) do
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
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  PawnDll: string;
  RollbackScript: string;
  ErrCode: Integer;
begin
  if (CurUninstallStep = usUninstall) and (not UninstallSilent) then
  begin
    PawnDll := ExpandConstant('{commonpf64}\PawnIO\PawnIOLib.dll');
    RollbackScript := ExpandConstant('{app}\scripts\uninstall_pawnio_rollback.ps1');
    if FileExists(PawnDll) and FileExists(RollbackScript) then
    begin
      if MsgBox(ExpandConstant('{cm:PawnIoUninstallPrompt}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        ShellExec(
          'runas',
          'powershell.exe',
          '-NoProfile -ExecutionPolicy Bypass -File "' + RollbackScript + '" -PurgeResidualDriverStore',
          '',
          SW_SHOWNORMAL,
          ewWaitUntilTerminated,
          ErrCode
        );
      end;
    end;
  end;
end;
