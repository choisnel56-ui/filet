; Programme d'installation de Filet pour Windows 10/11 (Inno Setup 6)
#define AppVersion GetEnv("FILET_VERSION")
#if AppVersion == ""
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{B7E3C1A2-5F4D-4C8E-9A61-3D2F0E8B7C14}
AppName=Filet
AppVersion={#AppVersion}
AppVerName=Filet {#AppVersion}
AppPublisher=choisnel56-ui
AppComments=Analyseur de trafic réseau
DefaultDirName={autopf}\Filet
DefaultGroupName=Filet
DisableProgramGroupPage=yes
; installation sans droits administrateur par défaut (choix possible)
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=Output
OutputBaseFilename=Filet-Installation-{#AppVersion}
SetupIconFile=..\..\icones\filet.ico
UninstallDisplayIcon={app}\Filet.exe
UninstallDisplayName=Filet — analyseur réseau
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\..\dist\Filet\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Filet"; Filename: "{app}\Filet.exe"; Comment: "Analyseur de trafic réseau"
Name: "{autodesktop}\Filet"; Filename: "{app}\Filet.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Filet.exe"; Description: "{cm:LaunchProgram,Filet}"; Flags: nowait postinstall skipifsilent

[Code]
function NpcapInstalle(): Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\Npcap') or
            FileExists(ExpandConstant('{win}\System32\Npcap\wpcap.dll'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if (CurStep = ssPostInstall) and (not WizardSilent()) and (not NpcapInstalle()) then
  begin
    if MsgBox('Pour capturer le trafic réseau, Filet a besoin du pilote gratuit Npcap, '
      + 'qui n''est pas encore installé sur cet ordinateur.' + #13#10#13#10
      + 'Ouvrir la page de téléchargement de Npcap maintenant ?' + #13#10
      + '(Choisissez « Npcap installer », puis gardez les options proposées.)' + #13#10#13#10
      + 'Sans Npcap, Filet peut quand même ouvrir des fichiers de capture.',
      mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOWNORMAL, ewNoWait, Code);
  end;
end;
