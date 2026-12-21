;===========================================================
; Modern NSIS Installer for a Single EXE (64-bit)
;===========================================================

!define APPNAME "PlumeImpactor" ; install folder and registry key, unchanged so upgrades replace the old version
!define DISPLAYNAME "Madeira Impactor"
!define APPEXE  "plumeimpactor.exe"
!define COMPANY "Samara"

!ifndef APPVERSION
    !error "APPVERSION must be defined when building the installer"
!endif

Name "${DISPLAYNAME}"
BrandingText "${DISPLAYNAME} Setup"

OutFile "installer.exe"

RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\${APPNAME}"
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "InstallLocation"

;-----------------------------------------------------------
; Modern UI 2
;-----------------------------------------------------------
!include "MUI2.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"

;-----------------------------------------------------------
; Installer Pages
;-----------------------------------------------------------
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

;-----------------------------------------------------------
; Uninstaller Pages
;-----------------------------------------------------------
!insertmacro MUI_UNPAGE_WELCOME
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"

;===========================================================
; Installer Section
;===========================================================
Section "Install"

    SetOutPath "$INSTDIR"
    File "${APPEXE}"

    ; Shortcuts from before the rename
    Delete "$DESKTOP\${APPNAME}.lnk"
    Delete "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk"

    ; Start Menu entries
    CreateDirectory "$SMPROGRAMS\${APPNAME}"
    CreateShortcut "$SMPROGRAMS\${APPNAME}\${DISPLAYNAME}.lnk" "$INSTDIR\${APPEXE}"

    CreateShortcut "$DESKTOP\${DISPLAYNAME}.lnk" "$INSTDIR\${APPEXE}"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; 64-bit registry uninstall entry
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayName" "${DISPLAYNAME}"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayVersion" "${APPVERSION}"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "Publisher" "${COMPANY}"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "UninstallString" "$INSTDIR\Uninstall.exe"
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoModify" 1
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoRepair" 1

SectionEnd

;===========================================================
; Uninstaller Section
;===========================================================
Section "Uninstall"

    Delete "$DESKTOP\${DISPLAYNAME}.lnk"
    Delete "$SMPROGRAMS\${APPNAME}\${DISPLAYNAME}.lnk"
    RMDir  "$SMPROGRAMS\${APPNAME}"

    Delete "$INSTDIR\${APPEXE}"
    Delete "$INSTDIR\Uninstall.exe"

    RMDir "$INSTDIR"

    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"

SectionEnd
