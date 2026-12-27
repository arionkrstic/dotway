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
