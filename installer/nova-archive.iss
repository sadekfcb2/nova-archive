; NOVA Archive — Inno Setup 6 Installer Script (Windows 10/11 64-bit)
; No telemetry, no background services, optional desktop shortcut, optional HKCU shell integration.

#define MyAppName "NOVA Archive"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "SaBou"
#define MyAppExeName "nova-archive.exe"

[Setup]
AppId={{7D8E2D1A-849C-4E12-B10A-9A0C445101F0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoCopyright=All Rights Reserved © SaBou | جميع الحقوق محفوظة © SaBou
DefaultDirName={autopf}\NOVA Archive
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist\installer
OutputBaseFilename=NOVA-Archive-Setup-{#MyAppVersion}-x64
SetupIconFile=..\assets\icons\nova-archive.ico
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "contextmenu"; Description: "Add NOVA Archive to Windows Explorer right-click menu (HKCU, reversible)"; GroupDescription: "Windows Integration:"; Flags: unchecked

[Files]
Source: "..\target\release\nova-archive.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\nova_shell_ext.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "win11-shell\*"; DestDir: "{app}\win11-shell"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icons\nova-archive.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\nova-archive.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\nova-archive.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-shell"; Flags: runhidden; Tasks: contextmenu
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall-shell"; Flags: runhidden; RunOnceId: "RemoveNovaShellMenu"
