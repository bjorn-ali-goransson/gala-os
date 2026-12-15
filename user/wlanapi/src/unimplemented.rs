//! wlanapi.h's functions gala does not implement yet (`gala_stubs`):
//! calling one reports `wlanapi.dll!function` to the ledger and ends the
//! process, so a program that imports them still loads and the ledger
//! names the next one to write (ROADMAP WF layer 2: settings, filters, user data).

gala_stubs::unimplemented_exports!("wlanapi.dll":
    WlanGetFilterList
    WlanGetInterfaceCapability
    WlanGetProfileCustomUserData
    WlanGetSecuritySettings
    WlanQueryAutoConfigParameter
    WlanReasonCodeToString
    WlanRenameProfile
    WlanSaveTemporaryProfile
    WlanSetAutoConfigParameter
    WlanSetFilterList
    WlanSetInterface
    WlanSetProfileCustomUserData
    WlanSetProfileEapUserData
    WlanSetProfileEapXmlUserData
    WlanSetProfilePosition
    WlanSetPsdIEDataList
    WlanSetSecuritySettings
);
