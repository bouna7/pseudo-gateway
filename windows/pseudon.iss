; Installateur Windows de Pseudon (Inno Setup 6.3 ou plus récent).
;
; Pour qui n'ouvre pas de terminal : un double-clic, et Pseudon est installé,
; ses clés sont créées, le modèle qui reconnaît les noms est posé, il démarre
; sans fenêtre et redémarre avec Windows. Rien à télécharger pendant
; l'installation : le modèle (270 Mo) est dans ce fichier.
;
; Ne se compile pas seul : `windows\construire.ps1` prépare les fichiers et
; passe Version, Source et Sortie au compilateur.
;
; Ce fichier est en UTF-8 AVEC marque d'ordre des octets : sans elle, Inno
; Setup le lit en ANSI et abîme les accents. `construire.ps1` le vérifie.
;
; Installation par utilisateur, sans droits d'administrateur :
;   programme  %LOCALAPPDATA%\Programs\Pseudon   (remplacé à chaque mise à jour)
;   données    %LOCALAPPDATA%\Pseudon            (.env, journaux : jamais écrasés)
; Le travail après la copie (clés, vérification, démarrage) est fait par
; `pseudon.exe`, le lanceur de `windows\lanceur` : il est testé à part.

#ifndef Version
  #error Version manquante : lancer windows\construire.ps1, qui la passe au compilateur
#endif
#ifndef Source
  #error Source manquante : lancer windows\construire.ps1, qui la passe au compilateur
#endif
#ifndef Sortie
  #define Sortie "sortie"
#endif

[Setup]
; Identité de l'installation : ne jamais la changer, sans quoi une mise à jour
; s'installerait à côté de l'ancienne au lieu de la remplacer.
AppId={{6F0D1C3E-9B7A-4E55-A1C2-5D8E3F7B2A90}
AppName=Pseudon
AppVersion={#Version}
AppVerName=Pseudon {#Version}
AppPublisher=Pseudon
AppPublisherURL=https://pseudon.fr
AppSupportURL=https://pseudon.fr
VersionInfoVersion={#Version}
VersionInfoProductName=Pseudon
DefaultDirName={autopf}\Pseudon
DefaultGroupName=Pseudon
PrivilegesRequired=lowest
; Le moins de questions possible : ni dossier ni groupe du menu à choisir.
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableWelcomePage=no
ShowLanguageDialog=no
WizardStyle=modern
OutputDir={#Sortie}
; Nom fixe : le lien « dernière version » du site ne change pas d'une version à l'autre.
OutputBaseFilename=Pseudon-Installation
SetupIconFile=pseudon.ico
UninstallDisplayIcon={app}\pseudon.ico
UninstallDisplayName=Pseudon
Compression=lzma2/max
SolidCompression=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Pseudon tourne sans fenêtre : c'est le lanceur qui l'arrête (PrepareToInstall).
CloseApplications=no

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Messages]
fr.WelcomeLabel2=Pseudon va être installé sur cet ordinateur.%n%nIl remplace les données personnelles (noms, e-mails, téléphones…) par des jetons avant qu'un texte ne parte vers une intelligence artificielle, puis remet les vraies valeurs dans la réponse.%n%nTout se passe sur cet ordinateur. L'installation ne demande pas les droits d'administrateur.
fr.FinishedLabel=Pseudon est installé et tourne sur cet ordinateur.%n%nSa page de bienvenue donne votre adresse et votre clé.
fr.FinishedLabelNoIcons=Pseudon est installé et tourne sur cet ordinateur.%n%nSa page de bienvenue donne votre adresse et votre clé.

[Tasks]
Name: "demarrage"; Description: "Démarrer Pseudon à l'ouverture de Windows"; GroupDescription: "Options :"
Name: "bureau"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Options :"

[Files]
Source: "{#Source}\pseudo-gateway.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Source}\pseudon.exe"; DestDir: "{app}"; Flags: ignoreversion
; Des poids de réseau de neurones : la compression n'y gagne presque rien et
; ralentirait la construction comme l'installation.
Source: "{#Source}\modele-ner\model.onnx"; DestDir: "{app}\modele-ner"; Flags: ignoreversion nocompression
; Origine et licence (MIT) du modèle : à livrer avec lui.
Source: "..\modele-ner\LISEZMOI.md"; DestDir: "{app}\modele-ner"; Flags: ignoreversion
Source: "pseudon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Pseudon"; Filename: "{app}\pseudon.exe"; Parameters: "ouvrir"; IconFilename: "{app}\pseudon.ico"; Comment: "Démarre Pseudon et ouvre sa page de bienvenue"
Name: "{group}\Arrêter Pseudon"; Filename: "{app}\pseudon.exe"; Parameters: "arreter"; IconFilename: "{app}\pseudon.ico"; Comment: "Arrête Pseudon jusqu'à son prochain démarrage"
Name: "{autodesktop}\Pseudon"; Filename: "{app}\pseudon.exe"; Parameters: "ouvrir"; IconFilename: "{app}\pseudon.ico"; Comment: "Démarre Pseudon et ouvre sa page de bienvenue"; Tasks: bureau

[Registry]
; Démarrage avec Windows, pour cet utilisateur seulement. Une réinstallation
; où la case est décochée retire l'inscription laissée par la précédente.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Pseudon"; ValueData: """{app}\pseudon.exe"" demarrer"; Flags: uninsdeletevalue; Tasks: demarrage
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Pseudon"; Flags: deletevalue dontcreatekey; Tasks: not demarrage

[Run]
Filename: "{app}\pseudon.exe"; Parameters: "ouvrir"; Description: "Ouvrir la page de bienvenue de Pseudon"; Flags: postinstall nowait skipifsilent; Check: EstPret

[UninstallRun]
Filename: "{app}\pseudon.exe"; Parameters: "arreter --silencieux"; RunOnceId: "ArreterPseudon"

[UninstallDelete]
; La page de bienvenue porte les clés et pointe vers un service qui n'existe
; plus : elle part toujours. Le `.env`, lui, ne part que sur demande (voir
; CurUninstallStepChanged).
Type: files; Name: "{localappdata}\Pseudon\Bienvenue.html"
Type: files; Name: "{localappdata}\Pseudon\journal.txt"
Type: files; Name: "{localappdata}\Pseudon\installation.txt"
Type: files; Name: "{localappdata}\Pseudon\dernier-message.txt"
Type: dirifempty; Name: "{localappdata}\Pseudon"

[Code]
var
  Pret: Boolean;

function EstPret: Boolean;
begin
  Result := Pret;
end;

{ Lance une commande du lanceur et attend sa fin. En cas d'échec, c'est le
  lanceur qui affiche l'erreur, dans sa propre boîte : pas de texte à relire
  ici. La fenêtre n'est pas demandée cachée, sans quoi cette boîte le serait
  aussi et l'installation attendrait sans fin un clic impossible. }
function Lancer(Commande: String): Boolean;
var
  Code: Integer;
begin
  if WizardSilent then
    Commande := Commande + ' --silencieux';
  Result := Exec(ExpandConstant('{app}\pseudon.exe'), Commande, '', SW_SHOWNORMAL,
    ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ Mise à jour : Pseudon tourne, et Windows refuse de remplacer un programme en
  cours d'exécution. On l'arrête avant la copie ; il est relancé après. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\pseudon.exe')) then
    Exec(ExpandConstant('{app}\pseudon.exe'), 'arreter --silencieux', '', SW_SHOWNORMAL,
      ewWaitUntilTerminated, Code);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Création des clés et vérification du modèle des noms…';
    Pret := Lancer('preparer');
    if Pret then
    begin
      WizardForm.StatusLabel.Caption := 'Démarrage de Pseudon…';
      Pret := Lancer('demarrer');
    end;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and not Pret then
    WizardForm.FinishedLabel.Caption :=
      'Pseudon est installé, mais il n''a pas pu démarrer.' + #13#10 + #13#10 +
      'Le message affiché juste avant en donne la raison. Une fois le problème réglé, ' +
      'relancez Pseudon depuis le menu Démarrer.';
end;

{ Les clés ne partent que si la personne le demande : qui réinstalle garde sa
  clé, et ses applications continuent de fonctionner. Une désinstallation
  silencieuse ne pose pas la question et les garde. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Dossier: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    Dossier := ExpandConstant('{localappdata}\Pseudon');
    if FileExists(Dossier + '\.env') and not UninstallSilent then
      if MsgBox('Supprimer aussi vos clés et vos réglages ?' + #13#10 + #13#10 +
        'Gardez-les si vous comptez réinstaller Pseudon : vos applications ' +
        'continueront de fonctionner avec la même clé.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(Dossier, True, True, True);
  end;
end;
