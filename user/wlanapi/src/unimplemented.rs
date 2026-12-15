//! wlanapi.h's functions gala does not implement yet (`gala_stubs`):
//! calling one reports `wlanapi.dll!function` to the ledger and ends the
//! process, so a program that imports them still loads and the ledger
//! names the next one to write (ROADMAP WF layer 2: connecting, profiles'
//! XML, settings).

gala_stubs::unimplemented_exports!("wlanapi.dll":
    WlanConnect
    WlanDeleteProfile
    WlanDisconnect
    WlanGetFilterList
    WlanGetInterfaceCapability
    WlanGetProfile
    WlanGetProfileCustomUserData
    WlanGetSecuritySettings
    WlanQueryAutoConfigParameter
    WlanReasonCodeToString
    WlanRenameProfile
    WlanSaveTemporaryProfile
    WlanSetAutoConfigParameter
    WlanSetFilterList
    WlanSetInterface
    WlanSetProfile
    WlanSetProfileCustomUserData
    WlanSetProfileEapUserData
    WlanSetProfileEapXmlUserData
    WlanSetProfileList
    WlanSetProfilePosition
    WlanSetPsdIEDataList
    WlanSetSecuritySettings
);
