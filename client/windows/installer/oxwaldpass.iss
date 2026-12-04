#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef BuildDir
  #define BuildDir "..\..\build\windows\x64\runner\Release"
#endif

[Setup]
AppId={{BD09E052-8FFD-4AD4-8BD7-4064FB8A59A8}
AppName=OxwaldPass
AppVersion={#AppVersion}
AppPublisher=Oxwald
DefaultDirName={localappdata}\Programs\OxwaldPass
DefaultGroupName=OxwaldPass
SetupIconFile=..\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\OxwaldPass.exe
OutputBaseFilename=OxwaldPass-Setup
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=lowest
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BuildDir}\OxwaldPass.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\*.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\native_assets.json"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BuildDir}\data\*"; DestDir: "{app}\data"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\OxwaldPass"; Filename: "{app}\OxwaldPass.exe"
Name: "{autodesktop}\OxwaldPass"; Filename: "{app}\OxwaldPass.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\oxwald-pass"; ValueType: string; ValueData: "URL:OxwaldPass"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\oxwald-pass"; ValueType: string; ValueName: "URL Protocol"
Root: HKCU; Subkey: "Software\Classes\oxwald-pass\shell\open\command"; ValueType: string; ValueData: """{app}\OxwaldPass.exe"" ""%1"""

[Run]
Filename: "{app}\OxwaldPass.exe"; Description: "{cm:LaunchProgram,OxwaldPass}"; Flags: nowait postinstall skipifsilent
