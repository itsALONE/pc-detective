; PC DETECTIVE X v6.17.0 Experimental Thermal Broker — One-Click Setup (Inno Setup 6)
; Security, Least-Privilege, Consent & Selective-Uninstall Guarantees:
;   1. PrivilegesRequired=lowest (standard-user install into %LOCALAPPDATA%\Programs\PC DETECTIVE X).
;   2. Single clearly explained OPTIONAL task "enablebroker" is UNCHECKED (OFF) by default.
;   3. Requires second explicit confirmation + honest anti-cheat disclosure BEFORE UAC.
;   4. When opted in: verifies SHA-256 of pinned tx scripts, PawnIO_setup.exe, and pcdx-thermal-broker.exe,
;      blocks while games/anti-cheat are active, then elevates ONLY controlled_broker_install_tx.ps1
;      (zero-TOCTOU admin staging vault + official PawnIO v2.2.0 + DemandStart PcdxThermalBroker).
;   5. ONLY if ExitCode=0 and BrokerInstalled=true (in Admin-locked tx_status JSON), invokes
;      "pc-detective-x.exe --enable-authorized-thermal-broker" to auto-configure first launch
;      while strictly preserving all unrelated user settings across launches and upgrades.
;   6. Never claims stopping the broker guarantees anti-cheat compatibility while PawnIO remains installed.
;   7. Clean selective uninstall protects any pre-existing PawnIO via ownership receipt.

#ifndef ExpectedInstallTxSha256
  #error ExpectedInstallTxSha256 must be supplied by package_exp_broker_installer.ps1
#endif
#ifndef ExpectedUninstallTxSha256
  #error ExpectedUninstallTxSha256 must be supplied by package_exp_broker_installer.ps1
#endif
#ifndef ExpectedBrokerExeSha256
  #error ExpectedBrokerExeSha256 must be supplied by package_exp_broker_installer.ps1
#endif
#ifndef ExpectedManageScriptSha256
  #error ExpectedManageScriptSha256 must be supplied by package_exp_broker_installer.ps1
#endif
#ifndef ExpectedRollbackScriptSha256
  #error ExpectedRollbackScriptSha256 must be supplied by package_exp_broker_installer.ps1
#endif
#ifndef ExpectedIntelMsrSha256
  #error ExpectedIntelMsrSha256 must be supplied by package_exp_broker_installer.ps1
#endif

#define MyAppName "PC DETECTIVE X"
#ifndef MyAppVersion
  #define MyAppVersion "6.17.0-exp-rc3"
#endif
#define MyAppPublisher "PC Detective X Systems Engineering"
#define MyAppExeName "pc-detective-x.exe"
#define MyHelperExeName "pcdx-sensor-helper.exe"
#ifndef StageDir
  #define StageDir "..\dist\PCDetectiveX_617_EXP_RC3_STAGE"
#endif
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
MinVersion=10.0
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
VersionInfoVersion=6.17.0.3
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=PC DETECTIVE X v6.17 Experimental Thermal Broker One-Click Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion=6.17.0.3
VersionInfoProductTextVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"; InfoBeforeFile: "INFO_BEFORE_BROKER_EN.txt"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"; InfoBeforeFile: "INFO_BEFORE_BROKER_AR.txt"

[CustomMessages]
; --- English ---
english.ShortcutsGroup=Shortcuts:
english.DesktopShortcutTask=Create a Desktop shortcut for PC DETECTIVE X (Standard User)
english.EnableBrokerGroup=Optional Native CPU Temperature Monitoring (OFF by default — NOT driver-free when enabled):
english.EnableBrokerTask=Enable automatic native CPU temperature monitoring (Optional: installs signed PawnIO v2.2.0 + Demand-Start PcdxThermalBroker via one-time UAC)
english.LaunchAppDesc=Launch PC DETECTIVE X (Standard User)
english.AppRunningRetryPrompt=PC DETECTIVE X is currently running from this folder and may have an active recording or unsaved analysis session.%n%nThis installer will NOT forcibly close the application. Please save your work and close PC DETECTIVE X normally (including from the system tray), then click Retry — or click Cancel to abort safely.
english.AppRunningAbortMsg=Setup cancelled safely because PC DETECTIVE X is still running. Save your work and exit the application before upgrading or uninstalling.
english.BrokerConfirmBody=EXPLICIT CONSENT & ANTI-CHEAT DISCLOSURE:%n%nYou checked "Enable automatic native CPU temperature monitoring".%n%n• This is NOT driver-free: Windows will prompt once (UAC) to install the third-party Microsoft-WHQL-signed PawnIO v2.2.0 kernel driver and register PcdxThermalBroker (DemandStart, SeChangeNotifyPrivilege only, read-only MSR access).%n• First launch will be configured automatically (no Settings visit or repeated UAC needed), and the broker stops automatically when the app exits or a game starts.%n• HONEST DISCLOSURE: Stopping or disabling PcdxThermalBroker pauses MSR reads, but does NOT unload PawnIO itself and does NOT guarantee anti-cheat compatibility while PawnIO remains installed (strict kernel anti-cheats such as Riot Vanguard, FACEIT AC, or future EAC/BattlEye policies may still inspect or object to PawnIO).%n• Make sure all games and anti-cheat software are closed.%n%nProceed with one-time UAC installation? (Click No to install PC DETECTIVE X without any kernel driver.)
english.BrokerHashMismatch=SECURITY ABORT: SHA-256 verification failed on one of the bundled broker/PawnIO files. Broker & driver setup was skipped safely; PC DETECTIVE X main app remains installed with zero drivers.
english.BrokerGameActiveAbort=SAFE PAUSE: An active game or anti-cheat process was detected. Optional thermal broker & PawnIO installation was skipped safely. Close all games and anti-cheat software first if you choose to enable it later.
english.BrokerUacCancelled=Optional thermal broker setup was cancelled at the UAC prompt. PC DETECTIVE X remains installed in standard-user mode with zero drivers installed and auto-broker disabled.
english.BrokerRebootRequired=REBOOT REQUIRED (3010): PawnIO_setup.exe requested a Windows restart before PcdxThermalBroker can be registered safely.%n%nPC DETECTIVE X main app is installed in standard-user mode. Restart Windows and re-run setup with the option checked to complete broker registration.
english.BrokerInstallFailedRollback=Thermal broker setup did not complete cleanly; transactional rollback restored system state cleanly (and preserved any pre-existing PawnIO). See C:\ProgramData\PCDetectiveX_Audit for the audit log. PC DETECTIVE X remains installed with zero broker changes.
english.BrokerAutoConfigWarn=Thermal broker and PawnIO installed cleanly, but automatic settings update returned a warning. Check your Settings page inside PC DETECTIVE X if needed.
english.UninstallBrokerOnlyPrompt=PcdxThermalBroker Demand-Start service is installed by PC DETECTIVE X.%n%nDo you want to cleanly stop and remove PcdxThermalBroker (requires one-time UAC)?%n(A pre-existing or external PawnIO installation was detected and will be PROTECTED and preserved untouched. Your telemetry data in %%LOCALAPPDATA%%\PCDetectiveX is also preserved.)
english.UninstallBrokerQuestion=PcdxThermalBroker Demand-Start service is installed on this PC.%n%nDo you want to remove PcdxThermalBroker cleanly via one-time UAC?%n(Your telemetry data in %%LOCALAPPDATA%%\PCDetectiveX will still be preserved.)
english.UninstallPawnIoTooQuestion=PawnIO v2.2.0 was installed by PC DETECTIVE X.%n%nDo you ALSO want to completely remove PawnIO (service + DriverStore package) along with PcdxThermalBroker?%nClick YES to remove BOTH PcdxThermalBroker and PawnIO, or NO to remove PcdxThermalBroker only and keep PawnIO.
english.UninstallOwnedPawnIoOnlyPrompt=PawnIO v2.2.0 was previously installed by PC DETECTIVE X (PcdxThermalBroker service was already removed).%n%nDo you want to completely remove that PC DETECTIVE X-installed PawnIO driver (service + DriverStore package) via one-time UAC?%n(Your telemetry data in %%LOCALAPPDATA%%\PCDetectiveX will still be preserved.)
english.UninstallPreExistingProtected=Notice: A pre-existing PawnIO installation not created by PC DETECTIVE X is present and will remain PROTECTED untouched. Only PcdxThermalBroker will be removed.
english.UninstallHashMismatch=SECURITY ABORT: SHA-256 verification failed on the bundled uninstall script or PawnIO fallback binary. Elevated driver/service removal was skipped safely; only PC DETECTIVE X application files will be removed.
english.UninstallGameActiveAbort=SAFE PAUSE: An active game or anti-cheat process is currently running. Broker/PawnIO removal was skipped safely; PC DETECTIVE X application files will still be uninstalled.
english.UninstallRebootRequired=REBOOT REQUIRED (3010): PcdxThermalBroker was removed cleanly, and Windows requires a restart to finalize PawnIO driver removal.
english.UninstallBrokerFailed=Selective broker/PawnIO removal did not complete cleanly. Check C:\ProgramData\PCDetectiveX_Audit for details.
english.UninstallUacCancelled=Elevated broker/PawnIO removal was cancelled at the UAC prompt. Only PC DETECTIVE X application files will be removed; PcdxThermalBroker and/or PawnIO remain installed until removed separately.

; --- Arabic ---
arabic.ShortcutsGroup=الاختصارات:
arabic.DesktopShortcutTask=إنشاء اختصار على سطح المكتب لتطبيق PC DETECTIVE X (مستخدم قياسي)
arabic.EnableBrokerGroup=مراقبة حرارة المعالج الأصلية التلقائية (معطّل افتراضياً — ليس خالياً من تعريفات النواة عند التفعيل):
arabic.EnableBrokerTask=تفعيل المراقبة التلقائية لحرارة المعالج الأصلية (اختياري: يثبّت PawnIO v2.2.0 الموقّع وخدمة PcdxThermalBroker عند الطلب عبر UAC لمرة واحدة)
arabic.LaunchAppDesc=تشغيل PC DETECTIVE X (مستخدم قياسي)
arabic.AppRunningRetryPrompt=تطبيق PC DETECTIVE X يعمل حالياً من هذا المجلد وقد يحتوي على جلسة تسجيل نشطة أو عمل غير محفوظ.%n%nلن يقوم هذا المثبّت بإغلاق التطبيق قسراً. يرجى حفظ عملك وإغلاق PC DETECTIVE X بشكل طبيعي (بما في ذلك من أيقونة شريط المهام)، ثم الضغط على «إعادة المحاولة» — أو «إلغاء» للتوقف بأمان.
arabic.AppRunningAbortMsg=تم إلغاء العملية بأمان لأن PC DETECTIVE X لا يزال يعمل. يرجى حفظ عملك وإغلاق التطبيق قبل الترقية أو الإزالة.
arabic.BrokerConfirmBody=موافقة صريحة وإفصاح حول مضادات الغش:%n%nلقد اخترت «تفعيل المراقبة التلقائية لحرارة المعالج الأصلية».%n%n• هذه الميزة ليست خالية من تعريفات النواة: سيطلب ويندوز موافقة UAC لمرة واحدة لتثبيت تعريف الطرف الثالث الموقّع PawnIO v2.2.0 وتسجيل خدمة PcdxThermalBroker (عند الطلب فقط، صلاحية SeChangeNotifyPrivilege فقط، قراءة MSR للقراءة فقط).%n• ستتم تهيئة التطبيق تلقائياً منذ التشغيل الأول (بدون زيارة الإعدادات وبدون UAC متكرر)، ويتوقف الوسيط تلقائياً عند إغلاق التطبيق أو بدء أي لعبة.%n• إفصاح صريح: إيقاف أو تعطيل PcdxThermalBroker يوقف قراءة MSR فقط، ولا يُلغي تحميل PawnIO نفسه، ولا يضمن التوافق مع جميع أنظمة مضادات الغش طالما بقي PawnIO مثبّتاً في النظام (مثل Riot Vanguard أو FACEIT AC أو تحديثات EAC/BattlEye).%n• تأكد من إغلاق جميع الألعاب ومضادات الغش أولاً.%n%nهل تريد المتابعة بالتثبيت عبر UAC لمرة واحدة؟ (اختر «لا» لتثبيت التطبيق بدون أي تعريف نواة.)
arabic.BrokerHashMismatch=إيقاف أمني: فشل التحقق من تجزئة SHA-256 لأحد ملفات الوسيط أو PawnIO. تم تخطي التثبيت المميّز بأمان وبقي التطبيق الرئيسي مثبّتاً بدون تعريفات نواة.
arabic.BrokerGameActiveAbort=توقف آمن: تم اكتشاف لعبة أو مضاد غش نشط حالياً. تم تخطي تثبيت الوسيط وتعريف PawnIO بأمان لعدم التدخل في لعبتك.
arabic.BrokerUacCancelled=تم إلغاء تثبيت الوسيط الحراري عند نافذة UAC. يبقى تطبيق PC DETECTIVE X مثبّتاً بوضع المستخدم القياسي بدون تعريفات نواة ومع تعطيل الوسيط التلقائي.
arabic.BrokerRebootRequired=مطلوب إعادة التشغيل (3010): طلب مثبّت PawnIO إعادة تشغيل ويندوز قبل إمكانية تسجيل خدمة PcdxThermalBroker بأمان.%n%nتم تثبيت التطبيق الرئيسي، أعد تشغيل الجهاز ثم أعد تشغيل المثبّت مع تحديد الخيار لإكمال التسجيل.
arabic.BrokerInstallFailedRollback=لم يكتمل تثبيت الوسيط الحراري؛ نفّذ التراجع المعاملاتي استعادة نظيفة لحالة النظام (مع حماية أي PawnIO مثبّت مسبقاً). راجع C:\ProgramData\PCDetectiveX_Audit للتفاصيل.
arabic.BrokerAutoConfigWarn=تم تثبيت الوسيط وPawnIO بنجاح، لكن تحديث الإعدادات التلقائي أبلغ عن تنبيه. يمكنك مراجعة صفحة الإعدادات داخل التطبيق.
arabic.UninstallBrokerOnlyPrompt=خدمة PcdxThermalBroker مثبّتة بواسطة PC DETECTIVE X.%n%nهل تريد إيقاف وإزالة PcdxThermalBroker بشكل نظيف عبر UAC لمرة واحدة؟%n(تم رصد تثبيت PawnIO سابق أو خارجي وستتم حمايته وإبقاؤه دون مساس، كما تبقى بياناتك في %%LOCALAPPDATA%%\PCDetectiveX محفوظة.)
arabic.UninstallBrokerQuestion=خدمة PcdxThermalBroker عند الطلب مثبّتة على هذا الجهاز.%n%nهل تريد إزالة PcdxThermalBroker بشكل نظيف عبر نافذة UAC لمرة واحدة؟%n(ستبقى بيانات القياس في %%LOCALAPPDATA%%\PCDetectiveX محفوظة بأمان.)
arabic.UninstallPawnIoTooQuestion=تم تثبيت PawnIO v2.2.0 بواسطة PC DETECTIVE X.%n%nهل تريد أيضاً إزالة PawnIO بالكامل (الخدمة وحزمة DriverStore) مع PcdxThermalBroker؟%nاختر «نعم» لإزالة الاثنين معاً، أو «لا» لإزالة PcdxThermalBroker فقط والإبقاء على PawnIO.
arabic.UninstallOwnedPawnIoOnlyPrompt=تعريف PawnIO v2.2.0 مثبّت مسبقاً بواسطة PC DETECTIVE X (وخدمة PcdxThermalBroker غير مثبّتة حالياً).%n%nهل تريد إزالة تعريف PawnIO المثبّت بواسطة PC DETECTIVE X بالكامل (الخدمة وحزمة DriverStore) عبر UAC لمرة واحدة؟%n(ستبقى بيانات القياس في %%LOCALAPPDATA%%\PCDetectiveX محفوظة بأمان.)
arabic.UninstallPreExistingProtected=تنبيه: يوجد تثبيت PawnIO سابق لم ينشئه PC DETECTIVE X، ولن يتم حذفه؛ ستُزال خدمة PcdxThermalBroker فقط.
arabic.UninstallHashMismatch=إيقاف أمني: فشل التحقق من تجزئة SHA-256 لأحد ملفات الإزالة المرفقة. تم تخطي الإزالة المميّزة بأمان وستُزال ملفات التطبيق الرئيسية فقط.
arabic.UninstallGameActiveAbort=توقف آمن: توجد لعبة أو مضاد غش نشط حالياً. تم تخطي إزالة الوسيط/PawnIO بأمان مع الاستمرار في إزالة ملفات التطبيق.
arabic.UninstallRebootRequired=مطلوب إعادة التشغيل (3010): أُزيل الوسيط PcdxThermalBroker بنجاح، ويطلب ويندوز إعادة التشغيل لإكمال إزالة تعريف PawnIO.
arabic.UninstallBrokerFailed=لم تكتمل الإزالة الانتقائية للوسيط/PawnIO بنجاح. راجع C:\ProgramData\PCDetectiveX_Audit للتفاصيل.
arabic.UninstallUacCancelled=تم إلغاء الإزالة المميّزة للوسيط/PawnIO عند نافذة UAC. ستُزال ملفات تطبيق PC DETECTIVE X فقط، بينما يبقى PcdxThermalBroker أو PawnIO مثبّتاً حتى إزالته بشكل منفصل.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcutTask}"; GroupDescription: "{cm:ShortcutsGroup}"
Name: "enablebroker"; Description: "{cm:EnableBrokerTask}"; GroupDescription: "{cm:EnableBrokerGroup}"; Flags: unchecked

[Files]
Source: "{#StageDir}\pc-detective-x.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-thermal-broker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pcdx-sensor-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\RELEASE_MANIFEST.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\WINDOWS_10_11_CLEAN_ENVIRONMENT_CHECKLIST_V617.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "{#StageDir}\scripts\controlled_broker_install_tx.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\scripts\controlled_broker_uninstall_tx.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\scripts\manage_thermal_broker_service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\scripts\uninstall_pawnio_rollback.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "{#StageDir}\tools\PresentMon\*"; DestDir: "{app}\tools\PresentMon"; Flags: ignoreversion recursesubdirs
Source: "{#StageDir}\tools\PawnIO\*"; DestDir: "{app}\tools\PawnIO"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autoprograms}\{#MyAppName}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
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

var
  BrokerConsentConfirmed: Boolean;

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

function GetTickCount(): DWORD;
  external 'GetTickCount@kernel32.dll stdcall';

function GetCurrentProcessId(): DWORD;
  external 'GetCurrentProcessId@kernel32.dll stdcall';

function InitializeSetup(): Boolean;
begin
  BrokerConsentConfirmed := False;
  Result := True;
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
    (Pos('hoyokprotect', LowerName) > 0) or
    (Pos('xhunter1', LowerName) > 0) or
    (LowerName = 'cs2.exe') or
    (Pos('valorant', LowerName) > 0) or
    (LowerName = 'overwatch.exe') or
    (LowerName = 'cod.exe') or
    (LowerName = 'r5apex.exe') or
    (Pos('fortniteclient', LowerName) > 0) or
    (Pos('tslgame', LowerName) > 0) or
    (Pos('pubg', LowerName) > 0) or
    (LowerName = 'eldenring.exe') or
    (LowerName = 'cyberpunk2077.exe');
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

function JsonValueStartsWith(const Json, Key, ExpectedToken: string): Boolean;
var
  KeyPos, ColonPos, I, Len, TokLen: Integer;
  Needle, Tail: string;
  NextCh: Char;
begin
  Result := False;
  Needle := '"' + Key + '"';
  KeyPos := Pos(Needle, Json);
  if KeyPos <= 0 then
    Exit;
  Tail := Copy(Json, KeyPos + Length(Needle), Length(Json));
  ColonPos := Pos(':', Tail);
  if ColonPos <= 0 then
    Exit;
  Tail := Copy(Tail, ColonPos + 1, Length(Tail));
  Len := Length(Tail);
  I := 1;
  while (I <= Len) and ((Tail[I] = ' ') or (Tail[I] = #9) or (Tail[I] = #13) or (Tail[I] = #10)) do
    I := I + 1;
  TokLen := Length(ExpectedToken);
  if (I + TokLen - 1) > Len then
    Exit;
  if Lowercase(Copy(Tail, I, TokLen)) <> Lowercase(ExpectedToken) then
    Exit;
  if (I + TokLen) <= Len then
  begin
    NextCh := Tail[I + TokLen];
    if not ((NextCh = ',') or (NextCh = '}') or (NextCh = ' ') or (NextCh = #9) or (NextCh = #13) or (NextCh = #10)) then
      Exit;
  end;
  Result := True;
end;

function GenerateTxNonce(const Prefix: string): string;
begin
  Result := Prefix + '_' + GetDateTimeString('yyyymmddhhnnss', #0, #0) + '_' + IntToStr(GetCurrentProcessId()) + '_' + IntToStr(GetTickCount());
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  I: Integer;
  TaskText: string;
  AllowBrokerConsent: Boolean;
begin
  Result := True;
  if CurPageID = wpSelectTasks then
  begin
    if WizardIsTaskSelected('enablebroker') then
    begin
      AllowBrokerConsent := False;
      if not WizardSilent then
      begin
        if MsgBox(ExpandConstant('{cm:BrokerConfirmBody}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
          AllowBrokerConsent := True;
      end;
      if AllowBrokerConsent then
        BrokerConsentConfirmed := True
      else
      begin
        BrokerConsentConfirmed := False;
        TaskText := ExpandConstant('{cm:EnableBrokerTask}');
        for I := 0 to WizardForm.TasksList.Items.Count - 1 do
        begin
          if (WizardForm.TasksList.ItemCaption[I] = TaskText) or
             (Pos('PcdxThermalBroker', WizardForm.TasksList.ItemCaption[I]) > 0) or
             (Pos('PawnIO', WizardForm.TasksList.ItemCaption[I]) > 0) then
            WizardForm.TasksList.Checked[I] := False;
        end;
      end;
    end
    else
      BrokerConsentConfirmed := False;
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

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, ScriptsDir, TxScript, ManagePs1, RollPs1, PawnSetup, BrokerExe, IntelMsr, PsExe: string;
  TxNonce, StatusPath, PsParams: string;
  StatusAnsi: AnsiString;
  StatusOk: Boolean;
  ErrCode, CfgExit: Integer;
begin
  if (CurStep <> ssPostInstall) or WizardSilent or (not WizardIsTaskSelected('enablebroker')) or (not BrokerConsentConfirmed) then
    Exit;

  AppDir := ExpandConstant('{app}');
  ScriptsDir := AddBackslash(AppDir) + 'scripts';
  TxScript := AddBackslash(ScriptsDir) + 'controlled_broker_install_tx.ps1';
  ManagePs1 := AddBackslash(ScriptsDir) + 'manage_thermal_broker_service.ps1';
  RollPs1 := AddBackslash(ScriptsDir) + 'uninstall_pawnio_rollback.ps1';
  PawnSetup := AddBackslash(AppDir) + 'tools\PawnIO\PawnIO_setup.exe';
  IntelMsr := AddBackslash(AppDir) + 'tools\PawnIO\modules\IntelMSR.bin';
  BrokerExe := AddBackslash(AppDir) + 'pcdx-thermal-broker.exe';
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');

  if (not FileExists(PsExe)) or (not FileExists(TxScript)) or (not FileExists(ManagePs1)) or (not FileExists(RollPs1)) or
     (not FileExists(PawnSetup)) or (not FileExists(BrokerExe)) or (not FileExists(IntelMsr)) or
     (Uppercase(GetSHA256OfFile(TxScript)) <> '{#ExpectedInstallTxSha256}') or
     (Uppercase(GetSHA256OfFile(ManagePs1)) <> '{#ExpectedManageScriptSha256}') or
     (Uppercase(GetSHA256OfFile(RollPs1)) <> '{#ExpectedRollbackScriptSha256}') or
     (Uppercase(GetSHA256OfFile(PawnSetup)) <> '{#ExpectedPawnIoSetupSha256}') or
     (Uppercase(GetSHA256OfFile(BrokerExe)) <> '{#ExpectedBrokerExeSha256}') or
     (Uppercase(GetSHA256OfFile(IntelMsr)) <> '{#ExpectedIntelMsrSha256}') then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:BrokerHashMismatch}'), mbCriticalError, MB_OK);
    Exit;
  end;

  if IsAnyGameOrAntiCheatRunning then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:BrokerGameActiveAbort}'), mbInformation, MB_OK);
    Exit;
  end;

  TxNonce := GenerateTxNonce('inst');
  StatusPath := ExpandConstant('{commonappdata}\PCDetectiveX_Audit\tx_status_') + TxNonce + '.json';
  PsParams := '-NoProfile -ExecutionPolicy Bypass -File ' + SafeQuotedArg(TxScript) + ' -StageDir ' + SafeQuotedArg(AppDir) + ' -ScriptsDir ' + SafeQuotedArg(ScriptsDir) + ' -TxNonce ' + TxNonce;

  if not ShellExec('runas', PsExe, PsParams, '', SW_SHOWNORMAL, ewWaitUntilTerminated, ErrCode) then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:BrokerUacCancelled}'), mbInformation, MB_OK);
    Exit;
  end;

  StatusOk := FileExists(StatusPath) and LoadStringFromFile(StatusPath, StatusAnsi);
  if StatusOk and
     JsonValueStartsWith(string(StatusAnsi), 'TxNonce', '"' + TxNonce + '"') and
     JsonValueStartsWith(string(StatusAnsi), 'ExitCode', '0') and
     JsonValueStartsWith(string(StatusAnsi), 'BrokerInstalled', 'true') then
  begin
    if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--enable-authorized-thermal-broker', AppDir, SW_HIDE, ewWaitUntilTerminated, CfgExit) or (CfgExit <> 0) then
    begin
      if not WizardSilent then
        MsgBox(ExpandConstant('{cm:BrokerAutoConfigWarn}'), mbInformation, MB_OK);
    end;
  end
  else if StatusOk and JsonValueStartsWith(string(StatusAnsi), 'TxNonce', '"' + TxNonce + '"') and (JsonValueStartsWith(string(StatusAnsi), 'ExitCode', '3010') or JsonValueStartsWith(string(StatusAnsi), 'RebootRequired', 'true')) then
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:BrokerRebootRequired}'), mbInformation, MB_OK);
  end
  else
  begin
    if not WizardSilent then
      MsgBox(ExpandConstant('{cm:BrokerInstallFailedRollback}'), mbError, MB_OK);
  end;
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
  BrokerInstalled, PawnIoInstalled, PawnIoOwnedByPcdx, RemoveBoth, StatusOk: Boolean;
  AppDir, ScriptsDir, UninstTx, ManagePs1, RollPs1, PawnSetup, ReceiptPath, PsExe: string;
  TxNonce, StatusPath, PsParams, PromptMsg: string;
  ReceiptAnsi, StatusAnsi: AnsiString;
  ErrCode, CfgExit: Integer;
begin
  if (CurUninstallStep <> usUninstall) or UninstallSilent then
    Exit;

  BrokerInstalled :=
    FileExists(ExpandConstant('{commonpf64}\PC Detective X Thermal Broker\pcdx-thermal-broker.exe')) or
    RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\PcdxThermalBroker');
  PawnIoInstalled :=
    FileExists(ExpandConstant('{commonpf64}\PawnIO\PawnIOLib.dll')) or
    RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\PawnIO');

  ReceiptPath := ExpandConstant('{commonappdata}\PCDetectiveX_Audit\broker_install_receipt.json');
  PawnIoOwnedByPcdx := False;
  if FileExists(ReceiptPath) and LoadStringFromFile(ReceiptPath, ReceiptAnsi) then
  begin
    if JsonValueStartsWith(string(ReceiptAnsi), 'PawnIoInstalledByPcdx', 'true') and
       JsonValueStartsWith(string(ReceiptAnsi), 'PawnIoPreExisting', 'false') then
      PawnIoOwnedByPcdx := True;
  end;

  if (not BrokerInstalled) and (not (PawnIoInstalled and PawnIoOwnedByPcdx)) then
    Exit;

  AppDir := ExpandConstant('{app}');
  ScriptsDir := AddBackslash(AppDir) + 'scripts';
  UninstTx := AddBackslash(ScriptsDir) + 'controlled_broker_uninstall_tx.ps1';
  ManagePs1 := AddBackslash(ScriptsDir) + 'manage_thermal_broker_service.ps1';
  RollPs1 := AddBackslash(ScriptsDir) + 'uninstall_pawnio_rollback.ps1';
  PawnSetup := AddBackslash(AppDir) + 'tools\PawnIO\PawnIO_setup.exe';
  PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if (not FileExists(PsExe)) or (not FileExists(UninstTx)) or (not FileExists(ManagePs1)) or
     (not FileExists(RollPs1)) or (not FileExists(PawnSetup)) or
     (Uppercase(GetSHA256OfFile(UninstTx)) <> '{#ExpectedUninstallTxSha256}') or
     (Uppercase(GetSHA256OfFile(ManagePs1)) <> '{#ExpectedManageScriptSha256}') or
     (Uppercase(GetSHA256OfFile(RollPs1)) <> '{#ExpectedRollbackScriptSha256}') or
     (Uppercase(GetSHA256OfFile(PawnSetup)) <> '{#ExpectedPawnIoSetupSha256}') then
  begin
    MsgBox(ExpandConstant('{cm:UninstallHashMismatch}'), mbCriticalError, MB_OK);
    Exit;
  end;

  RemoveBoth := False;
  if BrokerInstalled then
  begin
    if PawnIoInstalled and (not PawnIoOwnedByPcdx) then
      PromptMsg := ExpandConstant('{cm:UninstallBrokerOnlyPrompt}')
    else
      PromptMsg := ExpandConstant('{cm:UninstallBrokerQuestion}');

    if MsgBox(PromptMsg, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
      Exit;

    if IsAnyGameOrAntiCheatRunning then
    begin
      MsgBox(ExpandConstant('{cm:UninstallGameActiveAbort}'), mbInformation, MB_OK);
      Exit;
    end;

    if PawnIoInstalled then
    begin
      if PawnIoOwnedByPcdx then
        RemoveBoth := (MsgBox(ExpandConstant('{cm:UninstallPawnIoTooQuestion}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES)
      else
        MsgBox(ExpandConstant('{cm:UninstallPreExistingProtected}'), mbInformation, MB_OK);
    end;
  end
  else
  begin
    if MsgBox(ExpandConstant('{cm:UninstallOwnedPawnIoOnlyPrompt}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
      Exit;

    if IsAnyGameOrAntiCheatRunning then
    begin
      MsgBox(ExpandConstant('{cm:UninstallGameActiveAbort}'), mbInformation, MB_OK);
      Exit;
    end;

    RemoveBoth := True;
  end;

  TxNonce := GenerateTxNonce('uninst');
  StatusPath := ExpandConstant('{commonappdata}\PCDetectiveX_Audit\tx_uninst_status_') + TxNonce + '.json';
  PsParams := '-NoProfile -ExecutionPolicy Bypass -File ' + SafeQuotedArg(UninstTx) + ' -StageDir ' + SafeQuotedArg(AppDir) + ' -ScriptsDir ' + SafeQuotedArg(ScriptsDir) + ' -TxNonce ' + TxNonce;
  if RemoveBoth then
    PsParams := PsParams + ' -RespectOwnershipReceipt'
  else
    PsParams := PsParams + ' -BrokerOnly';

  if not ShellExec('runas', PsExe, PsParams, '', SW_SHOWNORMAL, ewWaitUntilTerminated, ErrCode) then
  begin
    MsgBox(ExpandConstant('{cm:UninstallUacCancelled}'), mbInformation, MB_OK);
    Exit;
  end;

  StatusOk := FileExists(StatusPath) and LoadStringFromFile(StatusPath, StatusAnsi);
  if StatusOk and JsonValueStartsWith(string(StatusAnsi), 'TxNonce', '"' + TxNonce + '"') then
  begin
    if JsonValueStartsWith(string(StatusAnsi), 'ExitCode', '0') then
    begin
      Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--disable-thermal-broker-config', AppDir, SW_HIDE, ewWaitUntilTerminated, CfgExit);
    end
    else if JsonValueStartsWith(string(StatusAnsi), 'ExitCode', '3010') then
    begin
      Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--disable-thermal-broker-config', AppDir, SW_HIDE, ewWaitUntilTerminated, CfgExit);
      MsgBox(ExpandConstant('{cm:UninstallRebootRequired}'), mbInformation, MB_OK);
    end
    else
    begin
      MsgBox(ExpandConstant('{cm:UninstallBrokerFailed}'), mbError, MB_OK);
    end;
  end
  else
  begin
    MsgBox(ExpandConstant('{cm:UninstallBrokerFailed}'), mbError, MB_OK);
  end;
end;
