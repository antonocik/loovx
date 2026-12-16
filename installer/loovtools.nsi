; NSIS installer for the loovtools suite: loovx (reader) and loovguard (scanner).
; Built on Linux with makensis; see installer/build.sh.

Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "StrFunc.nsh"

${UnStrRep}
${StrStr}

!define APPNAME "loovtools"
!define VERSION "0.2.0"
!define PUBLISHER "Antono"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"
!define ENVIRONMENT "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

Name "${APPNAME} ${VERSION}"
OutFile "..\dist\${APPNAME}-setup-${VERSION}.exe"
InstallDir "$PROGRAMFILES64\${APPNAME}"
InstallDirRegKey HKLM "${REGKEY}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\README.md"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Open the README"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "This build needs 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "loovx, loovguard and documentation" SEC_CORE
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "..\tools\loovx\target\x86_64-pc-windows-gnu\release\loovx.exe"
  File "..\tools\loovguard\target\x86_64-pc-windows-gnu\release\loovguard.exe"
  File "..\LICENSE"
  File "..\README.md"
  File "/oname=loovx-README.md" "..\tools\loovx\README.md"
  File "/oname=loovguard-README.md" "..\tools\loovguard\README.md"
  File "..\spec\loov.md"
  File "..\spec\loov.ksy"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${REGKEY}" "DisplayName" "${APPNAME} ${VERSION}"
  WriteRegStr HKLM "${REGKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${REGKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "${REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REGKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${REGKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${REGKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${REGKEY}" "NoRepair" 1
SectionEnd

Section "Starter rules for loovguard" SEC_RULES
  ; Creates %PROGRAMDATA%\loovguard\rules.lg with one inert test pattern.
  ExecWait '"$INSTDIR\loovguard.exe" rules init' $0
  ${If} $0 == 0
    DetailPrint "Starter rules written to %PROGRAMDATA%\loovguard\rules.lg"
  ${Else}
    DetailPrint "Starter rules already present, left untouched"
  ${EndIf}
SectionEnd

Section "Add to the system PATH" SEC_PATH
  ReadRegStr $0 HKLM "${ENVIRONMENT}" "Path"
  ${StrStr} $1 "$0" "$INSTDIR"
  ${If} $1 == ""
    WriteRegExpandStr HKLM "${ENVIRONMENT}" "Path" "$0;$INSTDIR"
    SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${EndIf}
SectionEnd

Section "Start menu entries" SEC_MENU
  CreateDirectory "$SMPROGRAMS\${APPNAME}"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\loovx.lnk" "$INSTDIR\loovx.exe" "--help"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\loovguard.lnk" "$INSTDIR\loovguard.exe" "--help"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\Uninstall ${APPNAME}.lnk" "$INSTDIR\uninstall.exe"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CORE} "Both command line tools, the licence and the format notes."
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_RULES} "Write a starter rule file so the scanner has something to match."
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_PATH} "Make loovx and loovguard callable from any command prompt."
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_MENU} "Shortcuts that print the usage summary."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetRegView 64
  ReadRegStr $0 HKLM "${ENVIRONMENT}" "Path"
  ; Drop both the plain entry and the semicolon that accompanied it.
  ${UnStrRep} $1 "$0" ";$INSTDIR" ""
  ${UnStrRep} $2 "$1" "$INSTDIR;" ""
  ${UnStrRep} $3 "$2" "$INSTDIR" ""
  ${If} $3 != $0
    WriteRegExpandStr HKLM "${ENVIRONMENT}" "Path" "$3"
    SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000
  ${EndIf}

  Delete "$SMPROGRAMS\${APPNAME}\loovx.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\loovguard.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\Uninstall ${APPNAME}.lnk"
  RMDir "$SMPROGRAMS\${APPNAME}"

  Delete "$INSTDIR\loovx.exe"
  Delete "$INSTDIR\loovguard.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\loovx-README.md"
  Delete "$INSTDIR\loovguard-README.md"
  Delete "$INSTDIR\loov.md"
  Delete "$INSTDIR\loov.ksy"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${REGKEY}"
SectionEnd
