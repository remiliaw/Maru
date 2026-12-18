; Maru Windows Per-User Installer (Inno Setup 6)
; Strictly separates program installation (%LOCALAPPDATA%\Programs\Maru)
; from user data (%LOCALAPPDATA%\Maru or MARU_DATA_DIR), prevents downgrades,
; gracefully closes running instances via Restart Manager, and preserves all
; user accounts, encrypted mail, drafts, credentials, and settings on uninstall.

#ifndef AppVersion
  #define AppVersion "0.1.0-beta.1"
#endif
#ifndef NumericVersion
  #define NumericVersion "0.1.0.2001"
#endif
#ifndef StagingDir
  #define StagingDir "..\..\dist\staging\v" + AppVersion + "\app"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist\v" + AppVersion
#endif
#ifndef OutputBaseName
  #define OutputBaseName "Maru-" + AppVersion + "-Windows-x64-Setup"
#endif
#ifndef AppIdValue
  #define AppIdValue "{{B7D5A3F1-6C2E-4E8B-9A41-2F7E8D1C4B90}"
#endif
#ifndef RegSubkey
  #define RegSubkey "Maru"
#endif
#ifndef MailtoProgId
  #define MailtoProgId "Maru.Mailto"
#endif
#ifndef RegisteredAppName
  #define RegisteredAppName "Maru"
#endif
#ifndef AppUserModelId
  #define AppUserModelId "Maru.Mail.Desktop"
#endif
#ifndef ProgramGroupName
  #define ProgramGroupName "Maru 邮箱"
#endif
#ifndef DefaultInstallSubdir
  #define DefaultInstallSubdir "Programs\Maru"
#endif
#ifndef DisplayAppName
  #define DisplayAppName "Maru 邮箱"
#endif

[Setup]
AppId={#AppIdValue}
AppName={#DisplayAppName}
AppVersion={#AppVersion}
AppVerName={#DisplayAppName} {#AppVersion}
VersionInfoVersion={#NumericVersion}
VersionInfoTextVersion={#AppVersion}
AppPublisher=Maru Project
AppPublisherURL=https://github.com/remiliaw/Maru
AppSupportURL=https://github.com/remiliaw/Maru/issues
AppUpdatesURL=https://github.com/remiliaw/Maru/releases
DefaultDirName={localappdata}\{#DefaultInstallSubdir}
DefaultGroupName={#ProgramGroupName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SolidCompression=yes
Compression=lzma2/max
WizardStyle=modern dynamic
DisableWelcomePage=yes
DisableProgramGroupPage=yes
DisableDirPage=no
UsePreviousAppDir=yes
UsePreviousTasks=yes
SetupIconFile=..\..\design\logo\maru.ico
UninstallDisplayIcon={app}\mail-app.exe,0
UninstallDisplayName={#DisplayAppName}
CloseApplications=yes
CloseApplicationsFilter=*.exe,*.dll
RestartApplications=no
InfoBeforeFile=eula-notice.txt
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
ShowLanguageDialog=auto
AllowNoIcons=yes
DirExistsWarning=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
chinesesimplified.ConfirmUninstall=卸载 Maru 将移除应用程序。邮箱账号、本地邮件、草稿和设置将保留，重新安装后可继续使用。%n%n是否继续卸载 %1？
english.ConfirmUninstall=Uninstalling Maru will remove the application files. Your email accounts, local mail, drafts, credentials, and settings will be preserved and can be reused after reinstalling.%n%nContinue uninstalling %1?

[CustomMessages]
chinesesimplified.DowngradeBlocked=检测到本机已安装更新版本的 {#DisplayAppName}（%1），当前安装包版本为 %2。%n%n为保护本地配置与数据库兼容性，默认不允许降级覆盖安装。如需回退，请先卸载当前版本后再安装（您的邮箱数据与凭据将被保留）。
english.DowngradeBlocked=A newer version of {#DisplayAppName} (%1) is already installed. This installer is version %2.%n%nDowngrading over a newer version is blocked by default. Please uninstall the existing version first if needed (your mail data and credentials will be preserved).
chinesesimplified.DataDirOverlap=所选安装路径不能与系统关键目录或 Maru 用户数据目录重叠：%n%1%n%n请选择独立的程序目录（例如 %LOCALAPPDATA%\{#DefaultInstallSubdir}）。
english.DataDirOverlap=The selected installation directory cannot overlap with protected system folders or the Maru user data directory:%n%1%n%nPlease choose a separate application folder (for example %LOCALAPPDATA%\{#DefaultInstallSubdir}).
chinesesimplified.AppStillRunningRetry=检测到 {#DisplayAppName} 仍在运行（可能位于系统托盘或正在发送邮件）。%n%n请先通过界面或系统托盘右键菜单退出 {#DisplayAppName}，然后点击“重试”继续；点击“取消”将保持现有程序与数据完整。
english.AppStillRunningRetry={#DisplayAppName} is still running (it may be minimized to the system tray or finishing a mail delivery).%n%nPlease exit {#DisplayAppName} via the window or system tray menu and click Retry to continue, or Cancel to abort safely.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StagingDir}\mail-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\maru.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\maru-render.exe"; DestDir: "{app}\ultralight"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\AppCore.dll"; DestDir: "{app}\ultralight"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\Ultralight.dll"; DestDir: "{app}\ultralight"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\UltralightCore.dll"; DestDir: "{app}\ultralight"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\WebCore.dll"; DestDir: "{app}\ultralight"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\assets\resources\icudt67l.dat"; DestDir: "{app}\ultralight\assets\resources"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\assets\resources\cacert.pem"; DestDir: "{app}\ultralight\assets\resources"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\license\EULA.txt"; DestDir: "{app}\ultralight\license"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\license\LICENSE.txt"; DestDir: "{app}\ultralight\license"; Flags: ignoreversion
Source: "{#StagingDir}\ultralight\license\NOTICES.md"; DestDir: "{app}\ultralight\license"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\{#ProgramGroupName}\{#DisplayAppName}"; Filename: "{app}\mail-app.exe"; IconFilename: "{app}\mail-app.exe"; AppUserModelID: "{#AppUserModelId}"
Name: "{userdesktop}\{#DisplayAppName}"; Filename: "{app}\mail-app.exe"; IconFilename: "{app}\mail-app.exe"; Tasks: desktopicon; AppUserModelID: "{#AppUserModelId}"

[Registry]
; Per-user installation metadata (ownership-verified cleanup on uninstall)
Root: HKCU; Subkey: "Software\{#RegSubkey}\Install"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\{#RegSubkey}\Install"; ValueType: string; ValueName: "Version"; ValueData: "{#AppVersion}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\{#RegSubkey}\Install"; ValueType: string; ValueName: "VersionNumeric"; ValueData: "{#NumericVersion}"; Flags: uninsdeletevalue

; mailto protocol candidate registration (never modifies UserChoice)
Root: HKCU; Subkey: "Software\Classes\{#MailtoProgId}"; ValueType: string; ValueName: ""; ValueData: "Maru 邮件链接"
Root: HKCU; Subkey: "Software\Classes\{#MailtoProgId}"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\{#MailtoProgId}"; ValueType: string; ValueName: "MaruExecutable"; ValueData: "{app}\mail-app.exe"
Root: HKCU; Subkey: "Software\Classes\{#MailtoProgId}\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\mail-app.exe"",0"
Root: HKCU; Subkey: "Software\Classes\{#MailtoProgId}\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\mail-app.exe"" ""%1"""

; Windows Default Apps candidate capability registration
Root: HKCU; Subkey: "Software\{#RegSubkey}\Capabilities"; ValueType: string; ValueName: "ApplicationName"; ValueData: "{#DisplayAppName}"
Root: HKCU; Subkey: "Software\{#RegSubkey}\Capabilities"; ValueType: string; ValueName: "ApplicationDescription"; ValueData: "Maru 轻量桌面邮箱"
Root: HKCU; Subkey: "Software\{#RegSubkey}\Capabilities"; ValueType: string; ValueName: "MaruExecutable"; ValueData: "{app}\mail-app.exe"
Root: HKCU; Subkey: "Software\{#RegSubkey}\Capabilities\URLAssociations"; ValueType: string; ValueName: "mailto"; ValueData: "{#MailtoProgId}"
Root: HKCU; Subkey: "Software\RegisteredApplications"; ValueType: string; ValueName: "{#RegisteredAppName}"; ValueData: "Software\{#RegSubkey}\Capabilities"

; Windows Toast Notification AppUserModelID
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\{#AppUserModelId}"; ValueType: string; ValueName: "DisplayName"; ValueData: "{#DisplayAppName}"
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\{#AppUserModelId}"; ValueType: string; ValueName: "IconUri"; ValueData: "{app}\maru.ico"
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\{#AppUserModelId}"; ValueType: string; ValueName: "MaruExecutable"; ValueData: "{app}\mail-app.exe"

[Run]
Filename: "{app}\mail-app.exe"; Description: "{cm:LaunchProgram,{#DisplayAppName}}"; Flags: nowait postinstall skipifsilent

[Code]
const
  ERROR_SUCCESS_RM = 0;
  ERROR_MORE_DATA_RM = 234;
  RM_SHUTDOWN_GRACEFUL = 0;

function RmStartSession(var pSessionHandle: DWORD; dwSessionFlags: DWORD; strSessionKey: string): DWORD;
  external 'RmStartSession@rstrtmgr.dll stdcall';
function RmRegisterResources(dwSessionHandle: DWORD; nFiles: UINT; var rgsFileNames: string;
  nApplications: UINT; rgApplications: LongWord; nServices: UINT; rgsServiceNames: LongWord): DWORD;
  external 'RmRegisterResources@rstrtmgr.dll stdcall';
function RmGetList(dwSessionHandle: DWORD; var pnProcInfoNeeded: UINT; var pnProcInfo: UINT;
  rgAffectedApps: LongWord; var lpdwRebootReasons: DWORD): DWORD;
  external 'RmGetList@rstrtmgr.dll stdcall';
function RmShutdown(dwSessionHandle: DWORD; lActionFlags: DWORD; fnStatus: LongWord): DWORD;
  external 'RmShutdown@rstrtmgr.dll stdcall';
function RmEndSession(dwSessionHandle: DWORD): DWORD;
  external 'RmEndSession@rstrtmgr.dll stdcall';

function NormalizePath(const P: string): string;
var
  S: string;
begin
  S := Trim(P);
  StringChangeEx(S, '/', '\', True);
  while (Length(S) > 3) and (S[Length(S)] = '\') do
    Delete(S, Length(S), 1);
  Result := Uppercase(S);
end;

function PathsOverlap(const PathA, PathB: string): Boolean;
var
  A, B: string;
begin
  Result := False;
  A := NormalizePath(PathA);
  B := NormalizePath(PathB);
  if (A = '') or (B = '') then
    Exit;
  if A = B then
  begin
    Result := True;
    Exit;
  end;
  if (Length(A) > Length(B)) and (Copy(A, 1, Length(B)) = B) and ((B[Length(B)] = '\') or (A[Length(B) + 1] = '\')) then
  begin
    Result := True;
    Exit;
  end;
  if (Length(B) > Length(A)) and (Copy(B, 1, Length(A)) = A) and ((A[Length(A)] = '\') or (B[Length(A) + 1] = '\')) then
    Result := True;
end;

function IsSubpathOrSame(const Candidate, BaseDir: string): Boolean;
var
  A, B: string;
begin
  Result := False;
  A := NormalizePath(Candidate);
  B := NormalizePath(BaseDir);
  if (A = '') or (B = '') then
    Exit;
  if A = B then
    Result := True
  else if (Length(A) > Length(B)) and (Copy(A, 1, Length(B)) = B) and ((B[Length(B)] = '\') or (A[Length(B) + 1] = '\')) then
    Result := True;
end;

function ValidateInstallDir(const TargetDir: string; var Reason: string): Boolean;
var
  Norm, DefaultDataDir, CustomDataDir, Probe: string;
begin
  Result := False;
  Norm := NormalizePath(TargetDir);
  if (Norm = '') or ((Length(Norm) = 3) and (Copy(Norm, 2, 2) = ':\')) then
  begin
    Reason := FmtMessage(CustomMessage('DataDirOverlap'), [TargetDir]);
    Exit;
  end;

  if (Norm = NormalizePath(ExpandConstant('{localappdata}'))) or
     (Norm = NormalizePath(ExpandConstant('{userappdata}'))) or
     (Norm = NormalizePath(GetEnv('USERPROFILE'))) or
     (Norm = NormalizePath(ExpandConstant('{userdesktop}'))) or
     (Norm = NormalizePath(ExpandConstant('{userdocs}'))) or
     IsSubpathOrSame(Norm, ExpandConstant('{win}')) or
     IsSubpathOrSame(Norm, ExpandConstant('{sys}')) then
  begin
    Reason := FmtMessage(CustomMessage('DataDirOverlap'), [TargetDir]);
    Exit;
  end;

  DefaultDataDir := ExpandConstant('{localappdata}\Maru');
  if PathsOverlap(Norm, DefaultDataDir) then
  begin
    Reason := FmtMessage(CustomMessage('DataDirOverlap'), [TargetDir]);
    Exit;
  end;

  CustomDataDir := Trim(GetEnv('MARU_DATA_DIR'));
  if (CustomDataDir <> '') and PathsOverlap(Norm, CustomDataDir) then
  begin
    Reason := FmtMessage(CustomMessage('DataDirOverlap'), [TargetDir]);
    Exit;
  end;

  Probe := AddBackslash(TargetDir);
  if FileExists(Probe + 'mail.sqlite') or FileExists(Probe + 'mail.sqlite-wal') or FileExists(Probe + 'instance.lock') then
  begin
    Reason := FmtMessage(CustomMessage('DataDirOverlap'), [TargetDir]);
    Exit;
  end;

  Result := True;
end;

procedure ParseSemVer(const Raw: string; var Major, Minor, Patch, StageWeight, PreNum: Integer);
var
  Core, Pre, Part: string;
  P: Integer;
begin
  Major := 0;
  Minor := 0;
  Patch := 0;
  StageWeight := 50;
  PreNum := 0;

  P := Pos('-', Raw);
  if P > 0 then
  begin
    Core := Copy(Raw, 1, P - 1);
    Pre := Lowercase(Copy(Raw, P + 1, Length(Raw) - P));
  end
  else
  begin
    Core := Raw;
    Pre := '';
  end;

  P := Pos('.', Core);
  if P > 0 then
  begin
    Major := StrToIntDef(Copy(Core, 1, P - 1), 0);
    Delete(Core, 1, P);
    P := Pos('.', Core);
    if P > 0 then
    begin
      Minor := StrToIntDef(Copy(Core, 1, P - 1), 0);
      Delete(Core, 1, P);
      Patch := StrToIntDef(Core, 0);
    end
    else
      Minor := StrToIntDef(Core, 0);
  end
  else
    Major := StrToIntDef(Core, 0);

  if Pre <> '' then
  begin
    if Pos('alpha', Pre) = 1 then
    begin
      StageWeight := 10;
      Part := Copy(Pre, 6, Length(Pre) - 5);
    end
    else if Pos('beta', Pre) = 1 then
    begin
      StageWeight := 20;
      Part := Copy(Pre, 5, Length(Pre) - 4);
    end
    else if Pos('rc', Pre) = 1 then
    begin
      StageWeight := 30;
      Part := Copy(Pre, 3, Length(Pre) - 2);
    end
    else
    begin
      StageWeight := 5;
      Part := '';
    end;
    if (Length(Part) > 0) and (Part[1] = '.') then
      Delete(Part, 1, 1);
    if Part <> '' then
      PreNum := StrToIntDef(Part, 0);
  end;
end;

function CompareSemVer(const LeftVer, RightVer: string): Integer;
var
  LMaj, LMin, LPat, LStage, LPre: Integer;
  RMaj, RMin, RPat, RStage, RPre: Integer;
begin
  ParseSemVer(LeftVer, LMaj, LMin, LPat, LStage, LPre);
  ParseSemVer(RightVer, RMaj, RMin, RPat, RStage, RPre);
  if LMaj <> RMaj then begin if LMaj < RMaj then Result := -1 else Result := 1; Exit; end;
  if LMin <> RMin then begin if LMin < RMin then Result := -1 else Result := 1; Exit; end;
  if LPat <> RPat then begin if LPat < RPat then Result := -1 else Result := 1; Exit; end;
  if LStage <> RStage then begin if LStage < RStage then Result := -1 else Result := 1; Exit; end;
  if LPre <> RPre then begin if LPre < RPre then Result := -1 else Result := 1; Exit; end;
  Result := 0;
end;

function IsMaruRunningInDir(const AppDir: string): Boolean;
var
  SessionHandle: DWORD;
  SessionKey, ExePath, HelperPath: string;
  Res: DWORD;
  Needed, Count: UINT;
  DummyReasons: DWORD;
begin
  Result := False;
  ExePath := AddBackslash(AppDir) + 'mail-app.exe';
  HelperPath := AddBackslash(AppDir) + 'ultralight\maru-render.exe';
  if (not FileExists(ExePath)) and (not FileExists(HelperPath)) then
    Exit;

  SessionKey := StringOfChar(#0, 64);
  if RmStartSession(SessionHandle, 0, SessionKey) <> ERROR_SUCCESS_RM then
    Exit;
  try
    if FileExists(ExePath) then
      RmRegisterResources(SessionHandle, 1, ExePath, 0, 0, 0, 0);
    if FileExists(HelperPath) then
      RmRegisterResources(SessionHandle, 1, HelperPath, 0, 0, 0, 0);
    Needed := 0;
    Count := 0;
    DummyReasons := 0;
    Res := RmGetList(SessionHandle, Needed, Count, 0, DummyReasons);
    Result := (Res = ERROR_MORE_DATA_RM) or ((Res = ERROR_SUCCESS_RM) and (Needed > 0));
  finally
    RmEndSession(SessionHandle);
  end;
end;

function GracefulShutdownRunningInstances(const AppDir: string; const IsSilent: Boolean): Boolean;
var
  SessionHandle: DWORD;
  SessionKey, ExePath, HelperPath: string;
  Res: DWORD;
  Attempts: Integer;
begin
  Result := True;
  ExePath := AddBackslash(AppDir) + 'mail-app.exe';
  HelperPath := AddBackslash(AppDir) + 'ultralight\maru-render.exe';
  Log('GracefulShutdown check AppDir=' + AppDir);
  if not IsMaruRunningInDir(AppDir) then
    Exit;

  while True do
  begin
    SessionKey := StringOfChar(#0, 64);
    Res := RmStartSession(SessionHandle, 0, SessionKey);
    if Res <> ERROR_SUCCESS_RM then
      Exit;
    try
      if FileExists(ExePath) then
        RmRegisterResources(SessionHandle, 1, ExePath, 0, 0, 0, 0);
      if FileExists(HelperPath) then
        RmRegisterResources(SessionHandle, 1, HelperPath, 0, 0, 0, 0);
      { Flag 0 requests graceful WM_QUERYENDSESSION / WM_ENDSESSION shutdown without force killing. }
      RmShutdown(SessionHandle, RM_SHUTDOWN_GRACEFUL, 0);
    finally
      RmEndSession(SessionHandle);
    end;

    for Attempts := 1 to 24 do
    begin
      if not IsMaruRunningInDir(AppDir) then
      begin
        Log('Running Maru instances exited gracefully at check ' + IntToStr(Attempts));
        Result := True;
        Exit;
      end;
      Sleep(250);
    end;

    if IsSilent then
    begin
      Log('Running Maru instances did not exit within timeout (silent mode)');
      Result := False;
      Exit;
    end;

    if MsgBox(CustomMessage('AppStillRunningRetry'), mbError, MB_RETRYCANCEL) <> IDRETRY then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

function InitializeSetup(): Boolean;
var
  InstalledVersion, UninstallKey, ParamDir, Reason: string;
begin
  Result := True;
  ParamDir := Trim(ExpandConstant('{param:DIR|}'));
  if (ParamDir <> '') and (not ValidateInstallDir(ParamDir, Reason)) then
  begin
    if not WizardSilent() then
      MsgBox(Reason, mbError, MB_OK);
    Result := False;
    Exit;
  end;

  InstalledVersion := '';
  if not RegQueryStringValue(HKCU, 'Software\{#RegSubkey}\Install', 'Version', InstalledVersion) then
  begin
    UninstallKey := ExpandConstant('Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppIdValue}_is1');
    RegQueryStringValue(HKCU, UninstallKey, 'DisplayVersion', InstalledVersion);
  end;
  InstalledVersion := Trim(InstalledVersion);
  if (InstalledVersion <> '') and (CompareSemVer('{#AppVersion}', InstalledVersion) < 0) then
  begin
    if not WizardSilent() then
      MsgBox(FmtMessage(CustomMessage('DowngradeBlocked'), [InstalledVersion, '{#AppVersion}']), mbError, MB_OK);
    Result := False;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Reason: string;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    if not ValidateInstallDir(WizardDirValue(), Reason) then
    begin
      MsgBox(Reason, mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  Reason: string;
begin
  Result := '';
  if not ValidateInstallDir(WizardDirValue(), Reason) then
  begin
    if WizardSilent() then
      Abort;
    Result := Reason;
    Exit;
  end;
  if not GracefulShutdownRunningInstances(WizardDirValue(), WizardSilent()) then
  begin
    if WizardSilent() then
      Abort;
    Result := CustomMessage('AppStillRunningRetry');
  end;
end;

function InitializeUninstall(): Boolean;
var
  InstallDir: string;
begin
  InstallDir := ExpandConstant('{app}');
  Result := GracefulShutdownRunningInstances(InstallDir, UninstallSilent());
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, ExpectedExe, ExpectedCmd, ActualValue: string;
  RegKey: string;
begin
  if CurUninstallStep <> usUninstall then
    Exit;

  AppDir := ExpandConstant('{app}');
  ExpectedExe := NormalizePath(AddBackslash(AppDir) + 'mail-app.exe');
  ExpectedCmd := NormalizePath('"' + AddBackslash(AppDir) + 'mail-app.exe" "%1"');

  { Only remove mailto ProgID if it still points to this exact installation. }
  RegKey := 'Software\Classes\{#MailtoProgId}';
  if RegQueryStringValue(HKCU, RegKey + '\shell\open\command', '', ActualValue) and
     (NormalizePath(ActualValue) = ExpectedCmd) then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU, RegKey);
  end;

  { Only remove Capabilities & RegisteredApplications entry owned by this install. }
  RegKey := 'Software\{#RegSubkey}\Capabilities';
  if RegQueryStringValue(HKCU, RegKey, 'MaruExecutable', ActualValue) and
     (NormalizePath(ActualValue) = ExpectedExe) then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU, RegKey);
    if RegQueryStringValue(HKCU, 'Software\RegisteredApplications', '{#RegisteredAppName}', ActualValue) and
       (Uppercase(Trim(ActualValue)) = Uppercase('Software\{#RegSubkey}\Capabilities')) then
    begin
      RegDeleteValue(HKCU, 'Software\RegisteredApplications', '{#RegisteredAppName}');
    end;
  end;

  { Only remove AppUserModelId owned by this install. }
  RegKey := 'Software\Classes\AppUserModelId\{#AppUserModelId}';
  if RegQueryStringValue(HKCU, RegKey, 'MaruExecutable', ActualValue) and
     (NormalizePath(ActualValue) = ExpectedExe) then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU, RegKey);
  end;

  RegDeleteKeyIfEmpty(HKCU, 'Software\{#RegSubkey}\Install');
  RegDeleteKeyIfEmpty(HKCU, 'Software\{#RegSubkey}');
end;
