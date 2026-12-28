#ifndef Payload
  #error Payload must specify the staged application directory
#endif
#ifndef AppVersion
  #error AppVersion must specify the application version
#endif

[Setup]
AppId=app.dotbridge.desktop
AppName=Dot Way
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\Dot Way
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
DisableDirPage=yes
ArchitecturesAllowed=x64compatible
Compression=lzma2/fast
SolidCompression=yes
OutputBaseFilename=DotWay-{#AppVersion}-Setup
Uninstallable=yes
SetupIconFile=dotway.ico
UninstallDisplayIcon={app}\dotway.ico
CloseApplications=yes
RestartApplications=no

[Files]
Source: "dotway.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\Dot Way.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\dotway-stdio.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\Dot Way"; Filename: "{app}\Dot Way.exe"; WorkingDir: "{app}"; IconFilename: "{app}\dotway.ico"
Name: "{userdesktop}\Dot Way"; Filename: "{app}\Dot Way.exe"; WorkingDir: "{app}"; IconFilename: "{app}\dotway.ico"

[Code]
// In-app updates only. Normal interactive installs never wait or relaunch.
var
  Relaunch: Boolean;
  OldBridge: String;

function OpenProcess(Access: LongWord; Inherit: Boolean; PID: LongWord): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Milliseconds: LongWord): LongWord;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  PID, I: Integer;
  Parent: THandle;
  Bridge, Approval: String;
begin
  Result := '';
  if ExpandConstant('{param:DOTWAYPID|}') = '' then exit;
  Result := 'Unable to prepare the Dot Way update.';
  PID := StrToIntDef(ExpandConstant('{param:DOTWAYPID|}'), 0);
  if (PID <= 0) or not WizardSilent or
     (CompareText(ExpandConstant('{app}'), ExpandConstant('{localappdata}\Programs\Dot Way')) <> 0) or
     not FileExists(ExpandConstant('{app}\Dot Way.exe')) then exit;
  Parent := OpenProcess($100000, False, PID); // SYNCHRONIZE only
  if Parent = 0 then exit;
  try
    Approval := ExpandConstant('{src}\approved');
    if FileExists(Approval) or not SaveStringToFile(ExpandConstant('{src}\ready'), '1', False) then exit;
    for I := 1 to 300 do begin
      if FileExists(Approval) then break;
      Sleep(50);
    end;
    if not FileExists(Approval) then exit;
    if WaitForSingleObject(Parent, 30000) <> 0 then exit;
  finally
    CloseHandle(Parent);
  end;
  Relaunch := True;
  // An external MCP client may still have the old image mapped. Move it
  // aside without closing the client. Restore it on rollback.
  Bridge := ExpandConstant('{app}\dotway-stdio.exe');
  if FileExists(Bridge) then begin
    OldBridge := Bridge + '.' + IntToStr(PID) + '.old';
    if not RenameFile(Bridge, OldBridge) then begin
      OldBridge := '';
      exit;
    end;
  end;
  Result := '';
end;

procedure DeinitializeSetup();
var
  Bridge: String;
  Code: Integer;
begin
  if not Relaunch then exit;
  Bridge := ExpandConstant('{app}\dotway-stdio.exe');
  if OldBridge <> '' then begin
    if not FileExists(Bridge) then RenameFile(OldBridge, Bridge)
    else DeleteFile(OldBridge);
  end;
  Exec(ExpandConstant('{app}\Dot Way.exe'), '', ExpandConstant('{app}'),
       SW_SHOWNORMAL, ewNoWait, Code);
end;
