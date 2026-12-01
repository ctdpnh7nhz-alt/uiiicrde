; UIIICRDE v4.1 — NSIS installer
; Build: makensis /DVERSION=4.1.0 /DSOURCE=build\windows-release scripts\package_installer.nsi

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "4.1.0"
!endif
!ifndef SOURCE
  !define SOURCE "build\windows-release"
!endif

!define APPNAME "UIIICRDE"
!define COMPANY "Obsidian Labs"
!define APPEXE "UIIICRDE_v4.exe"
!define REGKEY "Software\UIIICRDE"

Name "${APPNAME} v${VERSION}"
OutFile "..\dist\UIIICRDE-v${VERSION}-windows-x64-setup.exe"
InstallDir "$PROGRAMFILES64\UIIICRDE"
InstallDirRegKey HKLM "${REGKEY}" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
BrandingText "UIIICRDE v${VERSION} · AR-0427 · local-first forensic workstation"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "CompanyName" "${COMPANY}"
VIAddVersionKey "FileDescription" "UIIICRDE v${VERSION} forensic workstation"
VIAddVersionKey "FileVersion" "${VERSION}.0"
VIAddVersionKey "LegalCopyright" "Ethical Source License — see LICENSE"

!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Spanish"

Section "Core engine" SEC_CORE
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${SOURCE}\${APPEXE}"
  File "${SOURCE}\uiiicrde_cli.exe"
  SetOutPath "$INSTDIR\ui"
  File /r "${SOURCE}\..\..\ui\*.*"
  WriteRegStr HKLM "${REGKEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${REGKEY}" "Version" "${VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Start menu shortcut" SEC_SHORTCUT
  CreateDirectory "$SMPROGRAMS\UIIICRDE"
  CreateShortcut "$SMPROGRAMS\UIIICRDE\UIIICRDE v${VERSION}.lnk" "$INSTDIR\${APPEXE}"
  CreateShortcut "$SMPROGRAMS\UIIICRDE\UIIICRDE CLI.lnk" "$INSTDIR\uiiicrde_cli.exe"
  CreateShortcut "$SMPROGRAMS\UIIICRDE\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Desktop shortcut" SEC_DESKTOP
  CreateShortcut "$DESKTOP\UIIICRDE v${VERSION}.lnk" "$INSTDIR\${APPEXE}"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\${APPEXE}"
  Delete "$INSTDIR\uiiicrde_cli.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\ui"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\UIIICRDE\*.lnk"
  RMDir "$SMPROGRAMS\UIIICRDE"
  Delete "$DESKTOP\UIIICRDE v${VERSION}.lnk"
  DeleteRegKey HKLM "${REGKEY}"
  ; Case data in %LOCALAPPDATA%\UIIICRDE is retained deliberately: evidence is never
  ; deleted silently by an uninstaller.
SectionEnd
