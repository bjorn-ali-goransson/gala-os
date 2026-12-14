//! Exports SQL Server LocalDB imports that gala does not implement yet
//! (`gala_stubs`): calling one reports `dll!function` to the ledger and
//! ends the process.

gala_stubs::unimplemented_exports!("user32.dll":
    ChangeDisplaySettingsExW
    ChildWindowFromPoint
    ChildWindowFromPointEx
    DdeCreateDataHandle
    DdeFreeDataHandle
    DdeGetData
    DdeNameService
    DdePostAdvise
    DdeQueryStringW
    DrawStateW
    ExitWindowsEx
    GetProcessDefaultLayout
    LoadCursorFromFileW
    SetCaretBlinkTime
    ValidateRgn
    keybd_event
    mouse_event
    DialogBoxParamW
    MessageBoxIndirectW
    // Inno Setup's Setup (Delphi's VCL) imports these.
    ActivateKeyboardLayout
    CopyImage
    CreateIcon
    DefFrameProcW
    DefMDIChildProcW
    GetDCEx
    GetKeyNameTextW
    GetScrollBarInfo
    TranslateMDISysAccel
);
