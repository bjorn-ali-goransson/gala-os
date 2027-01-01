/* user32 as real Windows behaves (documented behaviour only), for what
 * wxWidgets (FileZilla) uses, added as FileZilla's missing-features
 * ledger names it:
 *
 * - LoadBitmapW: a DDB of the screen's depth from an RT_BITMAP resource
 *   (resources.rc, square.bmp); an unknown name gives NULL.
 * - CreateWindowExW of an unregistered class: NULL,
 *   ERROR_CANNOT_FIND_WND_CLASS.
 * - GetUpdateRgn/GetUpdateRect: the client area while invalid, nothing
 *   once valid.
 * - RedrawWindow: RDW_INVALIDATE defers the WM_PAINT, RDW_UPDATENOW sends
 *   it before returning, RDW_VALIDATE takes the invalidation back.
 * - RegisterClipboardFormatW: 0xC000..0xFFFF, one per name, case-
 *   insensitive; GetClipboardFormatNameW (truncated to the buffer; none
 *   for predefined formats).
 * - SetWindowPos's messages: WM_WINDOWPOSCHANGING, WM_WINDOWPOSCHANGED,
 *   WM_SIZE in that order; a WINDOWPOS changed in WM_WINDOWPOSCHANGING is
 *   what the window gets (not asked with SWP_NOSENDCHANGING);
 *   GetWindowRect/GetClientRect are the new ones
 *   in WM_WINDOWPOSCHANGED and WM_SIZE; WM_SIZE's wParam is
 *   SIZE_MAXIMIZED after SC_MAXIMIZE and SIZE_RESTORED otherwise. The
 *   first SetWindowPos (without SWP_NOACTIVATE) of a never-shown window
 *   also activates it when the process may set the foreground: a second
 *   WM_WINDOWPOSCHANGING, then WM_ACTIVATE, before WM_WINDOWPOSCHANGED;
 *   the next one of the active window does not.
 * - A window smaller than its own frame: CreateWindowEx has no minimum
 *   size. The outer size AdjustWindowRect gives for a one-pixel client
 *   area makes a window with a one-pixel client area, GetWindowRect is
 *   the rectangle asked for, and a window of one pixel in all is made
 *   too, its client area what is left of it (never negative, never
 *   larger than the window: how much frame a window has is the
 *   system's). SetWindowPos and MoveWindow may take an ordinary window
 *   down to that size and back. Office's shared runtime makes such a
 *   window before Word's first real one.
 * - WM_NCCALCSIZE (a custom frame, as Chromium's browser window draws
 *   its own): CreateWindowEx sends it (wParam FALSE, the window's
 *   rectangle); returning it unchanged makes the whole window the client
 *   area (GetClientRect the window's size, ClientToScreen(0, 0) its
 *   corner). SetWindowPos(SWP_FRAMECHANGED) sends it again (wParam TRUE,
 *   NCCALCSIZE_PARAMS): 8-pixel left, right and bottom borders and no top
 *   one give a client area that much smaller, at (8, 0); GetWindowRect
 *   stays. A window that leaves it to DefWindowProc has a caption.
 * - Activation: ShowWindow(SW_SHOW) of a top-level window activates it:
 *   WM_NCACTIVATE (TRUE), WM_ACTIVATE (WA_ACTIVE, lParam the window
 *   deactivated), then WM_SETFOCUS from DefWindowProc's WM_ACTIVATE;
 *   GetActiveWindow and GetFocus are it. Showing a second one deactivates
 *   the first (WM_NCACTIVATE FALSE, WM_ACTIVATE WA_INACTIVE with lParam
 *   the new one, WM_KILLFOCUS); SW_SHOWNOACTIVATE leaves the active one;
 *   SetActiveWindow activates again.
 * - Alt+F4: WM_SYSKEYDOWN with VK_F4 and the Alt bit (lParam bit 29)
 *   given to DefWindowProc while the Alt key is not held leaves the
 *   window, once the queue is drained too (measured on 26200, issue #59);
 *   F4 alone does not close it either.
 * - BeginDeferWindowPos/DeferWindowPos/EndDeferWindowPos: nothing moves
 *   until EndDeferWindowPos, which applies every position and size;
 *   SetWindowPos to the same size sends no WM_SIZE; WindowFromPoint finds
 *   the deepest visible window at a screen point.
 * - shell32's SHGetFileInfoW (SHGFI_USEFILEATTRIBUTES): the system image
 *   lists (small and large icon sizes) and type indexes, type names
 *   ("File folder", "<EXT> File"), display names, icons.
 * - Item ID lists: SHGetSpecialFolderLocation (the desktop's is empty),
 *   SHGetPathFromIDListW (none for CSIDL_DRIVES), SHGetMalloc.
 * - mpr's WNetGetConnectionW: ERROR_NOT_CONNECTED for C:, ERROR_BAD_DEVICE
 *   for a name that is no device.
 * - The posted-message queue is first in, first out: three posted, one
 *   taken, one more posted; the rest come out in posting order (a freed
 *   place in the queue does not put the newest first).
 * - Hooks: SetWindowsHookExW for the calling thread returns a handle;
 *   the newest hook is called first and CallNextHookEx passes on to the
 *   older one (0 after the last). WH_CBT: HCBT_CREATEWND before the
 *   window gets any message (wParam the new window, lParam a
 *   CBT_CREATEWND whose CREATESTRUCT has the title); a nonzero return
 *   makes CreateWindowEx fail; HCBT_DESTROYWND before WM_DESTROY.
 *   WH_GETMESSAGE: called by GetMessage/PeekMessage with HC_ACTION,
 *   wParam PM_REMOVE or PM_NOREMOVE and the MSG, which the hook may
 *   change. UnhookWindowsHookEx returns TRUE, after which the hook is no
 *   longer called; unhooking again fails.
 * - GetClassNameW: the class name as registered (its case kept),
 *   truncated to the buffer (count without the NUL); 0 for a non-window.
 * - Menus: CreateMenu/CreatePopupMenu give empty menus (IsMenu);
 *   AppendMenuW adds strings, separators (id 0) and popups (GetSubMenu;
 *   GetMenuItemID -1); MF_BYCOMMAND reaches into submenus;
 *   EnableMenuItem and CheckMenuItem return the previous state (-1 for
 *   no such item); InsertMenuItemW/GetMenuItemInfoW/SetMenuItemInfoW with
 *   MENUITEMINFOW (cch: the length without the NUL when asked with no
 *   buffer); ModifyMenuW; RemoveMenu keeps a submenu, DeleteMenu and
 *   DestroyMenu destroy it; SetMenu/GetMenu/DrawMenuBar; GetSystemMenu
 *   (the same menu each time, with SC_CLOSE); SetMenuInfo/GetMenuInfo
 *   keep the style and menu data (MIM_APPLYTOSUBMENUS reaches submenus).
 * - What Inno Setup's IDE imports (Wine's menu.c test_getmenubarinfo and
 *   dialog.c record Windows' answers): GetMenuBarInfo(OBJID_MENU) of a
 *   window without a menu, an item past the last (-1, 200) or an unknown
 *   object id fails with the last error untouched; a NULL window is
 *   ERROR_INVALID_WINDOW_HANDLE, OBJID_CLIENT of a window that is no menu
 *   ERROR_INVALID_MENU_HANDLE, a wrong cbSize ERROR_INVALID_PARAMETER;
 *   item 0 of an empty bar is an empty rectangle with the menu; item n is
 *   GetMenuItemRect's rectangle of item n - 1, and the whole bar holds
 *   the items' rows. SendDlgItemMessageW sends to GetDlgItem's control
 *   (0 when there is none).
 * - What Scintilla (Inno Setup's IDE) imports: RegisterClassExA registers
 *   a class CreateWindowExW finds by its name (again:
 *   ERROR_CLASS_ALREADY_EXISTS); ImmNotifyIME of no input context fails,
 *   leaving ERROR_SUCCESS for NULL and ERROR_INVALID_HANDLE for a handle
 *   that is no context (Wine's imm32.c records Windows' answers).
 * - What Word's MSO delay-loads from imm32 besides: ImmAssociateContext
 *   answers with the input context the window had, NULL for none, and
 *   sets ERROR_SUCCESS when the association changed, leaving the last
 *   error as it was when it did not (the same context again, or none
 *   where there was none). The window is looked at before the context: a
 *   NULL window is that same silent nothing, a handle that is no window
 *   (a destroyed one among them) is ERROR_INVALID_WINDOW_HANDLE whatever
 *   the context, and a handle that is no context is
 *   ERROR_INVALID_HANDLE. ImmGetContext is NULL with the last error
 *   untouched for a NULL window and ERROR_INVALID_WINDOW_HANDLE for a
 *   handle that is no window; ImmReleaseContext takes anything.
 * - What Mesa's llvmpipe imports: RegisterClassA (as RegisterClassExA),
 *   CreateWindowExA of that class; WindowFromDC of GetDC's DC is the
 *   window, of a memory DC NULL; EnumDisplaySettingsA's current mode is
 *   the screen's size, at least 24 bits per pixel, in DEVMODEA's layout.
 * - RegisterWindowMessageW: a message in 0xC000-0xFFFF, the same for the
 *   same name in any case, another for another name.
 * - Child windows (WS_CHILD): GetParent, GetDlgCtrlID/GetDlgItem (the id
 *   given as hMenu), IsChild, GetAncestor(GA_ROOT), GetWindow(GW_CHILD,
 *   GW_HWNDNEXT: creation order), EnumChildWindows (every descendant);
 *   the client area is the whole window; ClientToScreen adds the
 *   parent's offset; SetWindowTextW/GetWindowTextW/GetWindowTextLengthW
 *   (through WM_SETTEXT/WM_GETTEXT); GetWindowLongW(GWL_STYLE, GWL_ID);
 *   EnableWindow returns whether it was disabled; MoveWindow and
 *   SetWindowPos send WM_SIZE and WM_MOVE (DefWindowProc, from
 *   WM_WINDOWPOSCHANGED), also resizing a top-level window; what a child
 *   draws shows through its parent's DC; ScrollWindow with no rectangle
 *   moves the children; DestroyWindow destroys the
 *   children too, WM_DESTROY reaching the parent first.
 * - SystemParametersInfoW: SPI_GETNONCLIENTMETRICS (cbSize as given; the
 *   caption height as SM_CYCAPTION; a message font with a negative height
 *   and a face), SPI_GETWORKAREA (within the screen), SPI_GETICONTITLELOGFONT,
 *   SPI_GETHIGHCONTRAST (off), SPI_GETWHEELSCROLLLINES (3); a wrong cbSize
 *   fails.
 * - Icons: CreateIconIndirect (a 32-bit colour bitmap and a mask) gives an
 *   icon; GetIconInfo hands out copies of its bitmaps (other handles, the
 *   same size); DrawIconEx draws its colours; a monochrome icon (no colour
 *   bitmap, the mask twice as tall: AND then XOR) draws white where the
 *   AND half is 0 and the XOR half 1; DestroyIcon succeeds once;
 *   LoadIconW/LoadCursorW(NULL, IDI_APPLICATION/IDC_ARROW) give the
 *   standard ones (GetIconInfo: fIcon TRUE/FALSE).
 * - uxtheme with themes off (classic): IsAppThemed/IsThemeActive FALSE,
 *   OpenThemeData NULL, GetThemeSysColor(NULL) the system colour,
 *   SetWindowTheme S_OK.
 * - The keyboard layout (US): VkKeyScanW gives the virtual key and the
 *   shift state ('a' -> 'A', 'A' -> Shift+'A', '!' -> Shift+'1', none:
 *   -1); MapVirtualKeyW between virtual keys, scan codes and characters;
 *   LoadKeyboardLayoutW("00000409") is the thread's layout; ToUnicode
 *   and ToUnicodeEx translate keys with a key state (Shift: capitals and
 *   the shifted row, Ctrl+letter: its control character, Enter '\r',
 *   arrows nothing).
 * - Accelerators: CreateAcceleratorTableW; CopyAcceleratorTableW (the
 *   count with no buffer, the entries back); TranslateAcceleratorW turns a
 *   matching WM_KEYDOWN into WM_COMMAND (high word 1) and returns TRUE, a
 *   key that needs Ctrl (not held) does not match; DestroyAcceleratorTable.
 * - The RECT helpers: SetRect/SetRectEmpty/IsRectEmpty, IntersectRect
 *   (empty: zeroed, FALSE), UnionRect, InflateRect, OffsetRect, PtInRect
 *   (right and bottom edges outside), EqualRect, SubtractRect (only when
 *   a whole side is covered).
 * - WM_SYSCOMMAND through DefWindowProc: SC_MAXIMIZE fills the work area
 *   (IsZoomed, WS_MAXIMIZE), SC_RESTORE brings the old rectangle back,
 *   SC_MINIMIZE minimizes (IsIconic, WS_MINIMIZE, WM_SIZE SIZE_MINIMIZED,
 *   still visible) and SC_RESTORE restores it, SC_CLOSE closes (WM_CLOSE:
 *   the window is destroyed). ShowWindow SW_SHOWMAXIMIZED maximizes,
 *   SW_MINIMIZE minimizes, SW_RESTORE gives a minimized window back as
 *   it was (maximized) and a maximized one its rectangle.
 * - Timers: SetTimer for a window returns its id; WM_TIMER (wParam the
 *   id) comes no sooner than the interval, after posted messages;
 *   KillTimer returns TRUE once. A window-less timer with a TIMERPROC
 *   gets a new id; its WM_TIMER carries the procedure in lParam and
 *   DispatchMessage calls it. SetCoalescableTimer (the Click-to-Run
 *   client's) acts as SetTimer for a window: its id, then WM_TIMER.
 * - The display: EnumDisplayMonitors calls back once (one monitor) with
 *   the screen's rectangle and the data; MonitorFromPoint finds it for a
 *   point on the screen, and for one off it only by the default flags;
 *   GetMonitorInfoW gives rcMonitor (the size GetSystemMetrics reports),
 *   a work area within it, MONITORINFOF_PRIMARY and (EX) a \\.\DISPLAY
 *   device name; MonitorFromWindow finds it for a window on it.
 * - shell32's SetCurrentProcessExplicitAppUserModelID: S_OK.
 * - kernel32's SetThreadLocale: GetThreadLocale then returns it (per
 *   thread); an LCID without a language fails with
 *   ERROR_INVALID_PARAMETER.
 * - advapi32's SetSecurityDescriptorControl: the inheritance bits
 *   (SE_DACL_PROTECTED here) change, others are ERROR_INVALID_PARAMETER;
 *   SetSecurityDescriptorSacl sets SE_SACL_PRESENT; SetSecurityDescriptorGroup
 *   sets the group GetSecurityDescriptorGroup returns (SE_GROUP_DEFAULTED).
 * - ole32's CoLockObjectExternal (a reference while locked) and
 *   RegisterDragDrop/RevokeDragDrop (a reference while registered;
 *   DRAGDROP_E_ALREADYREGISTERED, _NOTREGISTERED, _INVALIDHWND).
 * - ole32's OleInitialize (wx initializes OLE first): S_OK, then S_FALSE
 *   on the same thread; OleUninitialize once per call.
 * - Classes (Delphi's VCL registers one per control type and looks it
 *   up first): GetClassInfoW of a registered class gives its style,
 *   window procedure and extra bytes where WNDCLASSW has them (the
 *   procedure at offset 8, after the style's padding); GetClassInfoW of a
 *   system class (LISTBOX) gives a procedure a superclass can call;
 *   UnregisterClassW of a class with a window fails with
 *   ERROR_CLASS_HAS_WINDOWS, after which RegisterClassW of the same name
 *   fails with ERROR_CLASS_ALREADY_EXISTS; once the window is gone both
 *   succeed. A window's extra bytes (cbWndExtra 8) start zeroed and hold
 *   a LONG_PTR at 0 or LONGs at 0 and 4 (little-endian, overlapping);
 *   an offset past them fails with ERROR_INVALID_INDEX.
 * - Layered windows: GetLayeredWindowAttributes fails before
 *   SetLayeredWindowAttributes, then gives its colour key, alpha and
 *   flags; SetLayeredWindowAttributes fails on a window without
 *   WS_EX_LAYERED.
 * - AnimateWindow: shows a hidden window (visible after; activated with
 *   AW_ACTIVATE) and hides a shown one (AW_HIDE); it fails for a window
 *   already in that state and for a slide with no direction.
 * - DisableProcessWindowsGhosting (no result);
 *   ShutdownBlockReasonCreate/Query/Destroy: the reason given, its length
 *   with the NUL when asked without a buffer; none after Destroy.
 * - GetLastActivePopup: the window itself while none of its popups (a
 *   captioned one, as a dialog) was
 *   activated, then the popup activated last (a popup's own is itself);
 *   the owner again once the popup is gone. ShowOwnedPopups(FALSE) hides
 *   the owner's shown popups, TRUE shows them again.
 * - msctf.dll (loaded as Delphi's VCL loads it): SetInputScope and
 *   SetInputScopes on a window return S_OK.
 * - Window stations and desktops: GetProcessWindowStation (the same
 *   handle each time) and GetThreadDesktop; GetUserObjectInformationW's
 *   UOI_NAME ("WinSta0", "Default"), UOI_TYPE ("WindowStation",
 *   "Desktop"), UOI_FLAGS (the station visible, the handle not
 *   inherited) and UOI_IO (a desktop's: the window station fails it
 *   with ERROR_INVALID_FUNCTION), a short buffer giving
 *   ERROR_INSUFFICIENT_BUFFER with the size needed.
 * - SetUserObjectInformationW's two routes, told apart by the handle: a
 *   window station or desktop handle takes UOI_FLAGS only (at least a
 *   USEROBJECTFLAGS, a shorter buffer ERROR_INVALID_DATA, any other
 *   index ERROR_INVALID_PARAMETER), while GetCurrentProcess()'s pseudo
 *   handle takes UOI_TIMERPROC_EXCEPTION_SUPPRESSION only (a BOOL of
 *   exactly four bytes; UOI_FLAGS on it ERROR_INVALID_FUNCTION, and a
 *   real process handle of the same process ERROR_INVALID_PARAMETER).
 *   The suppression cannot be read back. Office's shared runtime
 *   delay-loads this one, so an absent export ends the process.
 * - PrintWindow: the window is asked to paint (WM_PAINT, whose
 *   BeginPaint sends the WM_ERASEBKGND; never WM_PRINT or
 *   WM_PRINTCLIENT) and the picture goes to the destination DC: the
 *   whole window by default, the client area alone at the DC's origin
 *   with PW_CLIENTONLY, and the compositor's own copy of the window
 *   with PW_RENDERFULLCONTENT, which does not tell the window it is
 *   being printed. Any other flag is ERROR_INVALID_PARAMETER with
 *   nothing painted; a destination that is no DC still asks the window
 *   to paint and still returns TRUE, leaving ERROR_INVALID_HANDLE; a
 *   handle that is no window is FALSE with
 *   ERROR_INVALID_WINDOW_HANDLE, which is looked at before the flags.
 *   A child prints its own pixels, and a window that was never
 *   shown is asked to paint but not to erase. user32's undocumented
 *   IsWindowRedirectedForPrint (GetProcAddress only) answers TRUE for
 *   the window being printed, inside that paint, and for no other
 *   window, leaving the last error alone; a handle that is no window is
 *   FALSE with ERROR_INVALID_WINDOW_HANDLE. Word's start-up dialog asks
 *   it 26 times while it paints.
 * - Set/GetThreadDpiHostingBehavior and GetWindowDpiHostingBehavior: a
 *   thread starts at DPI_HOSTING_BEHAVIOR_DEFAULT; Set answers the
 *   behaviour that was in force, and a value that is neither DEFAULT
 *   nor MIXED is refused with DPI_HOSTING_BEHAVIOR_INVALID and
 *   ERROR_INVALID_PARAMETER, the thread keeping what it had. A window
 *   keeps the behaviour its thread had when it was created; a handle
 *   that is no window is INVALID with ERROR_INVALID_PARAMETER, while
 *   the desktop answers DEFAULT with the last error left alone.
 *
 * Prints "user32_test: ok" or exits with the number of the failing
 * check. */
#include <windows.h>
#include <imm.h>
#include <shellapi.h>
#include <winnetwk.h>
#include <shlobj.h>
#include <commctrl.h>
#include <ole2.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int check;
#define CHECK(cond) do { check++; if (!(cond)) { printf("user32_test: check %d (line %d) failed\n", check, __LINE__); fflush(stdout); ExitProcess(check); } } while (0)

static HHOOK cbt_hook;
static int cbt_creates, cbt_destroys, cbt_refuse, wndproc_messages;
static HWND cbt_created, cbt_destroyed;
static int title_seen;

static LRESULT CALLBACK cbt(int code, WPARAM wparam, LPARAM lparam) {
    WCHAR cls[8];
    /* A thread's first window brings its default IME window (class "IME",
       "Default IME") on Windows, which the hook sees too; gala makes none.
       Only the test's own windows are counted (created and destroyed). */
    if ((code == HCBT_CREATEWND || code == HCBT_DESTROYWND) && GetClassNameW((HWND)wparam, cls, 8) == 3 && wcscmp(cls, L"IME") == 0)
        return CallNextHookEx(cbt_hook, code, wparam, lparam);
    if (code == HCBT_CREATEWND) {
        cbt_creates++;
        cbt_created = (HWND)wparam;
        CBT_CREATEWNDW *c = (CBT_CREATEWNDW *)lparam;
        if (c && c->lpcs && c->lpcs->lpszName && wcscmp(c->lpcs->lpszName, L"hooked") == 0)
            title_seen = 1;
        /* No message reached the window yet. */
        if (wndproc_messages != 0)
            title_seen = -1;
        if (cbt_refuse)
            return 1;
    } else if (code == HCBT_DESTROYWND) {
        cbt_destroys++;
        cbt_destroyed = (HWND)wparam;
    }
    return CallNextHookEx(cbt_hook, code, wparam, lparam);
}

static HWND watched;
static LPARAM last_size, last_move;
static WPARAM last_command;
static int destroy_order[4], destroys, paints;
static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    wndproc_messages++;
    if (msg == WM_PAINT)
        paints++;
    if (hwnd == watched && msg == WM_SIZE)
        last_size = lparam;
    if (hwnd == watched && msg == WM_MOVE)
        last_move = lparam;
    if (msg == WM_COMMAND)
        last_command = wparam;
    if (msg == WM_DESTROY && destroys < 4)
        destroy_order[destroys++] = (int)(INT_PTR)GetWindowLongPtrW(hwnd, GWLP_ID);
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static HHOOK first_hook, second_hook;
static int first_calls, second_calls, last_flag;
static UINT last_message;

static LRESULT CALLBACK getmsg_first(int code, WPARAM wparam, LPARAM lparam) {
    first_calls++;
    MSG *m = (MSG *)lparam;
    if (code == HC_ACTION && m->message == WM_USER + 1)
        m->wParam = 9; /* the hook may change the message */
    return CallNextHookEx(first_hook, code, wparam, lparam);
}

static LRESULT CALLBACK getmsg_second(int code, WPARAM wparam, LPARAM lparam) {
    second_calls++;
    last_flag = (int)wparam;
    last_message = ((MSG *)lparam)->message;
    /* Called before the older hook. */
    if (first_calls >= second_calls)
        second_calls = -1000;
    return CallNextHookEx(second_hook, code, wparam, lparam);
}

static void hooks(void) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestHooks";
    CHECK(RegisterClassW(&wc) != 0);

    cbt_hook = SetWindowsHookExW(WH_CBT, cbt, NULL, GetCurrentThreadId());
    CHECK(cbt_hook != NULL);
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"hooked", WS_OVERLAPPEDWINDOW, 10, 10,
                             200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL && cbt_creates == 1 && cbt_created == w && title_seen == 1);
    WCHAR cls[64];
    CHECK(GetClassNameW(w, cls, 64) == 15 && wcscmp(cls, L"User32TestHooks") == 0);
    CHECK(GetClassNameW(w, cls, 5) == 4 && wcscmp(cls, L"User") == 0);
    CHECK(GetClassNameW((HWND)0x1234, cls, 64) == 0);
    cbt_refuse = 1;
    HWND refused = CreateWindowExW(0, L"User32TestHooks", L"no", WS_OVERLAPPEDWINDOW, 10, 10,
                                   200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(refused == NULL && cbt_creates == 2);
    cbt_refuse = 0;

    first_hook = SetWindowsHookExW(WH_GETMESSAGE, getmsg_first, NULL, GetCurrentThreadId());
    second_hook = SetWindowsHookExW(WH_GETMESSAGE, getmsg_second, NULL, GetCurrentThreadId());
    CHECK(first_hook != NULL && second_hook != NULL && first_hook != second_hook);
    CHECK(PostMessageW(w, WM_USER + 1, 5, 6));
    MSG m;
    CHECK(PeekMessageW(&m, w, WM_USER + 1, WM_USER + 1, PM_NOREMOVE));
    CHECK(second_calls == 1 && first_calls == 1 && last_flag == PM_NOREMOVE);
    CHECK(GetMessageW(&m, w, WM_USER + 1, WM_USER + 1) == 1);
    CHECK(m.message == WM_USER + 1 && m.wParam == 9 && m.lParam == 6);
    CHECK(second_calls == 2 && first_calls == 2 && last_flag == PM_REMOVE);
    CHECK(last_message == WM_USER + 1);
    CHECK(UnhookWindowsHookEx(second_hook));
    CHECK(!UnhookWindowsHookEx(second_hook));
    CHECK(PostMessageW(w, WM_USER + 1, 5, 6));
    CHECK(GetMessageW(&m, w, WM_USER + 1, WM_USER + 1) == 1 && m.wParam == 9);
    CHECK(second_calls == 2 && first_calls == 3);
    CHECK(UnhookWindowsHookEx(first_hook));

    CHECK(DestroyWindow(w));
    CHECK(cbt_destroys == 1 && cbt_destroyed == w);
    CHECK(UnhookWindowsHookEx(cbt_hook));
    /* With no hooks, CallNextHookEx returns 0. */
    CHECK(CallNextHookEx(NULL, HC_ACTION, 0, 0) == 0);
}

/* A drop target that only counts its references. */
static LONG target_refs = 1;
static HRESULT STDMETHODCALLTYPE dt_query(IDropTarget *t, REFIID iid, void **out) {
    *out = t;
    target_refs++;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE dt_addref(IDropTarget *t) { return ++target_refs; }
static ULONG STDMETHODCALLTYPE dt_release(IDropTarget *t) { return --target_refs; }
static HRESULT STDMETHODCALLTYPE dt_enter(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_over(IDropTarget *t, DWORD k, POINTL p, DWORD *e) { return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(IDropTarget *t) { return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(IDropTarget *t, IDataObject *d, DWORD k, POINTL p, DWORD *e) { return S_OK; }
static IDropTargetVtbl dt_vtbl = {dt_query, dt_addref, dt_release, dt_enter, dt_over, dt_leave, dt_drop};
static IDropTarget drop_target = {&dt_vtbl};

static void ole(void) {
    CHECK(OleInitialize(NULL) == S_OK);
    CHECK(OleInitialize(NULL) == S_FALSE);
    /* CoLockObjectExternal holds a reference while locked. */
    CHECK(CoLockObjectExternal((IUnknown *)&drop_target, TRUE, TRUE) == S_OK && target_refs >= 2);
    CHECK(CoLockObjectExternal((IUnknown *)&drop_target, FALSE, TRUE) == S_OK && target_refs == 1);
    /* RegisterDragDrop keeps a reference until RevokeDragDrop. */
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"drop", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    CHECK(RegisterDragDrop(w, &drop_target) == S_OK && target_refs >= 2);
    CHECK(RegisterDragDrop(w, &drop_target) == DRAGDROP_E_ALREADYREGISTERED);
    CHECK(RevokeDragDrop(w) == S_OK && target_refs == 1);
    CHECK(RevokeDragDrop(w) == DRAGDROP_E_NOTREGISTERED);
    CHECK(RegisterDragDrop((HWND)(UINT_PTR)0x7ff0, &drop_target) == DRAGDROP_E_INVALIDHWND);
    DestroyWindow(w);
    OleUninitialize();
    OleUninitialize();
}

static DWORD WINAPI send_to(void *window) {
    return (DWORD)SendMessageW((HWND)window, WM_USER + 5, 0, 0);
}

static int timer_proc_calls;
static UINT_PTR timer_proc_id;
static void CALLBACK timer_proc(HWND hwnd, UINT msg, UINT_PTR id, DWORD time) {
    if (hwnd == NULL && msg == WM_TIMER && id == timer_proc_id && time != 0)
        timer_proc_calls++;
}

static int enum_seen;
static HWND enum_want;
static BOOL CALLBACK enum_proc(HWND h, LPARAM data) {
    if (data == 42 && h == enum_want)
        enum_seen++;
    return TRUE;
}
static BOOL CALLBACK enum_stop(HWND h, LPARAM data) {
    (void)h;
    (void)data;
    return FALSE;
}

static void timers(void) {
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"timers", WS_OVERLAPPEDWINDOW, 10, 10,
                             200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL);
    DWORD start = GetTickCount();
    CHECK(SetTimer(w, 7, 50, NULL) == 7);
    CHECK(PostMessageW(w, WM_USER + 2, 0, 0));
    MSG m;
    CHECK(GetMessageW(&m, w, 0, 0) == 1 && m.message == WM_USER + 2);
    CHECK(GetMessageW(&m, w, 0, 0) == 1 && m.message == WM_TIMER && m.wParam == 7 && m.hwnd == w);
    CHECK(GetTickCount() - start >= 40);
    CHECK(KillTimer(w, 7) && !KillTimer(w, 7));

    timer_proc_id = SetTimer(NULL, 0, 20, timer_proc);
    CHECK(timer_proc_id != 0);
    CHECK(GetMessageW(&m, NULL, WM_TIMER, WM_TIMER) == 1 && m.hwnd == NULL);
    CHECK(m.wParam == timer_proc_id && m.lParam == (LPARAM)timer_proc);
    DispatchMessageW(&m);
    CHECK(timer_proc_calls == 1);
    CHECK(KillTimer(NULL, timer_proc_id));
    // SetCoalescableTimer: SetTimer with a tolerance (here
    // TIMERV_NO_COALESCING); a window's timer is its id and WM_TIMER.
    CHECK(SetCoalescableTimer(w, 9, 20, NULL, TIMERV_NO_COALESCING) == 9);
    CHECK(GetMessageW(&m, w, 0, 0) == 1 && m.message == WM_TIMER && m.wParam == 9);
    CHECK(KillTimer(w, 9));

    // MsgWaitForMultipleObjects: WAIT_OBJECT_0 + count when a message of the
    // wake mask is queued, a handle's index when it is signalled.
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT) == WAIT_TIMEOUT);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 20, QS_ALLINPUT) == WAIT_TIMEOUT);
    CHECK(PostMessageW(w, WM_USER + 3, 0, 0));
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 1000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1);
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 1000, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&m, w, 0, 0, PM_REMOVE) && m.message == WM_USER + 3);
    SetEvent(ev);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 1000, QS_ALLINPUT) == WAIT_OBJECT_0);
    ResetEvent(ev);
    // A message another thread sends ends a wait that asks for it and is
    // not handled in it, nor by GetQueueStatus: retrieving messages is
    // what runs the procedure.
    HANDLE sender = CreateThread(NULL, 0, send_to, w, 0, NULL);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 100, QS_POSTMESSAGE) == WAIT_TIMEOUT);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1);
    CHECK(HIWORD(GetQueueStatus(QS_SENDMESSAGE)) == QS_SENDMESSAGE);
    CHECK(WaitForSingleObject(sender, 20) == WAIT_TIMEOUT);
    PeekMessageW(&m, w, 0, 0, PM_NOREMOVE);
    CHECK(WaitForSingleObject(sender, 5000) == WAIT_OBJECT_0);
    CHECK(HIWORD(GetQueueStatus(QS_SENDMESSAGE)) == 0);
    CloseHandle(sender);
    start = GetTickCount();
    CHECK(SetTimer(w, 8, 30, NULL) == 8);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 5000, QS_TIMER) == WAIT_OBJECT_0);
    CHECK(GetTickCount() - start < 4000);
    CHECK(GetMessageW(&m, w, 0, 0) == 1 && m.message == WM_TIMER && m.wParam == 8);
    CHECK(KillTimer(w, 8));
    CloseHandle(ev);

    // GetMessageTime and GetMessagePos: those of the last message retrieved.
    CHECK(PostMessageW(w, WM_USER + 4, 0, 0));
    CHECK(GetMessageW(&m, w, 0, 0) == 1 && m.message == WM_USER + 4);
    CHECK((DWORD)GetMessageTime() == m.time);
    DWORD pos = GetMessagePos();
    CHECK((short)LOWORD(pos) == m.pt.x && (short)HIWORD(pos) == m.pt.y);

    // TrackMouseEvent (and comctl32's _TrackMouseEvent): WM_MOUSELEAVE asked.
    TRACKMOUSEEVENT tme = {sizeof tme, TME_LEAVE, w, HOVER_DEFAULT};
    CHECK(TrackMouseEvent(&tme));
    CHECK(_TrackMouseEvent(&tme));

    // EnumThreadWindows and EnumWindows: the top-level windows.
    enum_want = w;
    CHECK(EnumThreadWindows(GetCurrentThreadId(), enum_proc, 42) && enum_seen == 1);
    CHECK(!EnumThreadWindows(GetCurrentThreadId(), enum_stop, 0));
    CHECK(EnumWindows(enum_proc, 42) && enum_seen == 2);

    // A WS_POPUP window without a caption has no frame: all client area.
    HWND pop = CreateWindowExW(0, L"User32TestHooks", L"", WS_POPUP, 40, 50, 120, 70, NULL, NULL,
                               GetModuleHandleW(NULL), NULL);
    RECT pr;
    POINT po = {0, 0};
    CHECK(pop != NULL && GetClientRect(pop, &pr) && pr.right == 120 && pr.bottom == 70);
    CHECK(GetWindowRect(pop, &pr) && pr.left == 40 && pr.top == 50 && pr.right == 160);
    CHECK(ClientToScreen(pop, &po) && po.x == 40 && po.y == 50);
    CHECK(DestroyWindow(pop));

    // Scroll bars as data: SetScrollInfo returns the new position, kept
    // within min..max - (page - 1); GetScrollInfo gives what was set.
    SCROLLINFO si = {sizeof si, SIF_RANGE | SIF_PAGE | SIF_POS, 0, 100, 10, 50, 0};
    CHECK(SetScrollInfo(w, SB_VERT, &si, FALSE) == 50);
    SCROLLINFO got = {sizeof got, SIF_ALL};
    CHECK(GetScrollInfo(w, SB_VERT, &got) && got.nMin == 0 && got.nMax == 100 && got.nPage == 10
          && got.nPos == 50);
    si.fMask = SIF_POS;
    si.nPos = 200;
    CHECK(SetScrollInfo(w, SB_VERT, &si, FALSE) == 91 && GetScrollPos(w, SB_VERT) == 91);
    CHECK(SetScrollPos(w, SB_VERT, 5, FALSE) == 91 && GetScrollPos(w, SB_VERT) == 5);
    int lo = -1, hi = -1;
    CHECK(SetScrollRange(w, SB_HORZ, 0, 30, FALSE) && GetScrollRange(w, SB_HORZ, &lo, &hi) && lo == 0
          && hi == 30);
    CHECK(ShowScrollBar(w, SB_VERT, TRUE) && EnableScrollBar(w, SB_VERT, ESB_ENABLE_BOTH));

    // FlashWindowEx: whether the caption was active before.
    FLASHWINFO fw = {sizeof fw, w, FLASHW_ALL, 2, 0};
    CHECK(!FlashWindowEx(&fw) == (GetActiveWindow() != w));
    fw.dwFlags = FLASHW_STOP;
    CHECK(!FlashWindowEx(&fw) == (GetActiveWindow() != w));

    // UnregisterClassW: not while a window of it is there; then gone.
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestGoing";
    CHECK(RegisterClassW(&wc) != 0);
    HWND going = CreateWindowExW(0, L"User32TestGoing", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL,
                                 GetModuleHandleW(NULL), NULL);
    CHECK(going != NULL);
    CHECK(!UnregisterClassW(L"User32TestGoing", GetModuleHandleW(NULL))
          && GetLastError() == ERROR_CLASS_HAS_WINDOWS);
    CHECK(DestroyWindow(going));
    CHECK(UnregisterClassW(L"User32TestGoing", GetModuleHandleW(NULL)));
    CHECK(!UnregisterClassW(L"User32TestGoing", GetModuleHandleW(NULL))
          && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST);

    CHECK(DestroyWindow(w));
}

static int sizes_seen;
static LRESULT CALLBACK size_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_SIZE)
        sizes_seen++;
    return DefWindowProcW(h, msg, wp, lp);
}

/* A window's menu bar is part of its frame: SM_CYMENU high. */
static void menu_bar(void) {
    int bar = GetSystemMetrics(SM_CYMENU);
    CHECK(bar > 0);
    RECT plain = {0, 0, 100, 100}, with_menu = {0, 0, 100, 100};
    CHECK(AdjustWindowRectEx(&plain, WS_OVERLAPPEDWINDOW, FALSE, 0));
    CHECK(AdjustWindowRectEx(&with_menu, WS_OVERLAPPEDWINDOW, TRUE, 0));
    CHECK(plain.top < 0 && plain.right > 100 && with_menu.top == plain.top - bar);
    CHECK(with_menu.bottom == plain.bottom && with_menu.left == plain.left);
    RECT popup = {10, 10, 50, 50};
    CHECK(AdjustWindowRectEx(&popup, WS_POPUP, FALSE, 0) && popup.left == 10 && popup.bottom == 50);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = size_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestMenuBar";
    CHECK(RegisterClassW(&wc) != 0);
    HMENU file = CreatePopupMenu(), bar_menu = CreateMenu();
    CHECK(AppendMenuW(file, MF_STRING, 100, L"E&xit") && AppendMenuW(bar_menu, MF_POPUP, (UINT_PTR)file, L"&File"));
    /* A window made with the menu's frame size and the menu: 300 x 200
       inside. A client area of 100 x 100 would not do -- such a window is
       narrower than the minimum a window has (SM_CXMIN) and is made wider
       than it asked for, client area and all. */
    RECT inner = {0, 0, 300, 200};
    CHECK(AdjustWindowRectEx(&inner, WS_OVERLAPPEDWINDOW, TRUE, 0));
    CHECK(inner.right - inner.left > GetSystemMetrics(SM_CXMIN));
    HWND w = CreateWindowExW(0, L"User32TestMenuBar", L"menu", WS_OVERLAPPEDWINDOW, 0, 0,
                             inner.right - inner.left, inner.bottom - inner.top, NULL,
                             bar_menu, GetModuleHandleW(NULL), NULL);
    RECT c;
    CHECK(w != NULL && GetMenu(w) == bar_menu);
    CHECK(GetClientRect(w, &c) && c.right == 300 && c.bottom == 200);
    // Without it the client area grows by the bar, with WM_SIZE.
    sizes_seen = 0;
    CHECK(SetMenu(w, NULL) && GetMenu(w) == NULL);
    CHECK(GetClientRect(w, &c) && c.right == 300 && c.bottom == 200 + bar && sizes_seen > 0);
    POINT o = {0, 0};
    CHECK(ClientToScreen(w, &o) && o.y == -plain.top);
    CHECK(SetMenu(w, bar_menu) && GetClientRect(w, &c) && c.bottom == 200);
    o.x = o.y = 0;
    CHECK(ClientToScreen(w, &o) && o.y == -with_menu.top);
    CHECK(DrawMenuBar(w));
    CHECK(DestroyWindow(w));
    // The menu went with the window.
    CHECK(!IsMenu(bar_menu) && !IsMenu(file));
}

/* GetMenuBarInfo and SendDlgItemMessageW (what Inno Setup's IDE imports). */
static void menu_bar_info(void) {
    MENUBARINFO mbi;
    mbi.cbSize = sizeof mbi;
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"bar info", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 200,
                             150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, OBJID_MENU, 0, &mbi) && GetLastError() == 0xdeadbeef);
    HMENU bar = CreateMenu();
    CHECK(bar != NULL && SetMenu(w, bar));
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(NULL, OBJID_CLIENT, 0, &mbi) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, OBJID_CLIENT, 0, &mbi) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, OBJID_MENU, -1, &mbi) && GetLastError() == 0xdeadbeef);
    mbi.cbSize = 1000;
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, OBJID_MENU, 0, &mbi) && GetLastError() == ERROR_INVALID_PARAMETER);
    mbi.cbSize = sizeof mbi;
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, 123, 0, &mbi) && GetLastError() == 0xdeadbeef);
    CHECK(GetMenuBarInfo(w, OBJID_MENU, 0, &mbi));
    CHECK(mbi.rcBar.left == 0 && mbi.rcBar.top == 0 && mbi.rcBar.right == 0 && mbi.rcBar.bottom == 0);
    CHECK(mbi.hMenu == bar && !mbi.fBarFocused && !mbi.fFocused);
    CHECK(AppendMenuW(bar, MF_STRING, 100, L"item 1") && AppendMenuW(bar, MF_STRING, 101, L"item 2"));
    CHECK(SetMenu(w, bar));
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(w, OBJID_MENU, 200, &mbi) && GetLastError() == 0xdeadbeef);
    RECT first, second;
    CHECK(GetMenuItemRect(w, bar, 0, &first) && GetMenuItemRect(w, bar, 1, &second));
    CHECK(first.right <= second.left && first.top == second.top && first.bottom > first.top);
    CHECK(GetMenuBarInfo(w, OBJID_MENU, 0, &mbi) && mbi.hMenu == bar);
    CHECK(mbi.rcBar.top == first.top && mbi.rcBar.bottom == first.bottom);
    CHECK(mbi.rcBar.left <= first.left && mbi.rcBar.right >= second.right);
    CHECK(GetMenuBarInfo(w, OBJID_MENU, 2, &mbi) && EqualRect(&mbi.rcBar, &second) && mbi.hMenu == bar);
    CHECK(!mbi.fBarFocused && !mbi.fFocused);

    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 0, 0, 80, 20, w, (HMENU)5,
                                GetModuleHandleW(NULL), NULL);
    CHECK(edit != NULL);
    CHECK(SendDlgItemMessageW(w, 5, WM_SETTEXT, 0, (LPARAM)L"sent") == TRUE);
    wchar_t text[16];
    CHECK(GetWindowTextW(edit, text, 16) == 4 && wcscmp(text, L"sent") == 0);
    CHECK(SendDlgItemMessageW(w, 5, WM_GETTEXTLENGTH, 0, 0) == 4);
    CHECK(SendDlgItemMessageW(w, 99, WM_GETTEXTLENGTH, 0, 0) == 0);
    CHECK(DestroyWindow(w));
}

/* What Scintilla (in Inno Setup's IDE) imports besides: RegisterClassExA
 * and imm32's input-context functions. */
static void scintilla_imports(void) {
    WNDCLASSEXA wca;
    memset(&wca, 0, sizeof wca);
    wca.cbSize = sizeof wca;
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = GetModuleHandleW(NULL);
    wca.lpszClassName = "User32TestAnsiClass";
    ATOM atom = RegisterClassExA(&wca);
    CHECK(atom >= 0xC000);
    SetLastError(0);
    CHECK(!RegisterClassExA(&wca) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS);
    HWND w = CreateWindowExW(0, L"User32TestAnsiClass", L"ansi", WS_POPUP, 0, 0, 10, 10, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    wchar_t cls[32];
    CHECK(w != NULL && GetClassNameW(w, cls, 32) == 19 && wcscmp(cls, L"User32TestAnsiClass") == 0);
    CHECK(DestroyWindow(w));
    /* No input context: ImmNotifyIME fails, a NULL one leaving no error,
     * one that is not a context ERROR_INVALID_HANDLE. */
    SetLastError(0xdeadbeef);
    CHECK(!ImmNotifyIME(NULL, NI_COMPOSITIONSTR, CPS_CANCEL, 0) && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(!ImmNotifyIME((HIMC)0xdeadcafe, NI_COMPOSITIONSTR, CPS_CANCEL, 0) && GetLastError() == ERROR_INVALID_HANDLE);
}

/* What Word's MSO (Mso40UIwin32client.dll) delay-loads from imm32: the
 * input context a window is associated with. The answer is always the
 * context that was there, so the checks are written against what the
 * window has rather than against a context of their own: on Windows a
 * window of a thread with a default input context has one, and where
 * there are no input contexts at all (gala) it has none, and both are the
 * same rule. Whether the last error is set says whether anything
 * happened: a change sets ERROR_SUCCESS, a call that changes nothing
 * leaves it alone. A context of another thread is refused with
 * ERROR_ACCESS_DENIED, which needs a context to see and so is not checked
 * here. Measured on Windows 11. */
static void imm_association(void) {
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"imm", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL);
    /* The context the window starts with, which is its thread's: asking
     * leaves the last error as it is. */
    SetLastError(0xdeadbeef);
    HIMC had = ImmGetContext(w);
    CHECK(GetLastError() == 0xdeadbeef);
    if (had) CHECK(ImmReleaseContext(w, had));

    /* Taking the context away answers with the one that was there, and
     * sets ERROR_SUCCESS only if there was one to take. */
    SetLastError(0xdeadbeef);
    HIMC prev = ImmAssociateContext(w, NULL);
    CHECK(prev == had);
    CHECK(GetLastError() == (had ? ERROR_SUCCESS : 0xdeadbeef));
    /* Taking it away again changes nothing: NULL, and the error stands. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(w, NULL) == NULL && GetLastError() == 0xdeadbeef);
    /* Putting it back answers with the NULL that was there. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(w, had) == NULL);
    CHECK(GetLastError() == (had ? ERROR_SUCCESS : 0xdeadbeef));
    /* The same context again changes nothing, and answers with it. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(w, had) == had && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext(w) == had && GetLastError() == 0xdeadbeef);
    if (had) CHECK(ImmReleaseContext(w, had));

    /* A handle that is no context: ERROR_INVALID_HANDLE, and the window
     * keeps what it had. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(w, (HIMC)0xdeadcafe) == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext(w) == had && GetLastError() == 0xdeadbeef);
    if (had) CHECK(ImmReleaseContext(w, had));
    /* ImmReleaseContext takes a context that is none and one that is no
     * context at all. */
    SetLastError(0xdeadbeef);
    CHECK(ImmReleaseContext(w, NULL) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(ImmReleaseContext(w, (HIMC)0xdeadcafe) && GetLastError() == 0xdeadbeef);

    /* A child window is its thread's too, and starts with the same
     * context as its parent. */
    HWND child = CreateWindowExW(0, L"User32TestHooks", L"immchild", WS_CHILD, 0, 0, 20, 20, w, NULL,
                                 GetModuleHandleW(NULL), NULL);
    CHECK(child != NULL);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext(child) == had && GetLastError() == 0xdeadbeef);
    if (had) CHECK(ImmReleaseContext(child, had));
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(child, NULL) == had);
    CHECK(GetLastError() == (had ? ERROR_SUCCESS : 0xdeadbeef));
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(child, had) == NULL);
    CHECK(GetLastError() == (had ? ERROR_SUCCESS : 0xdeadbeef));

    /* A NULL window is a silent nothing, whatever the context: the
     * context is not even looked at. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(NULL, NULL) == NULL && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(NULL, (HIMC)0xdeadcafe) == NULL && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext(NULL) == NULL && GetLastError() == 0xdeadbeef);

    /* A handle that is no window is ERROR_INVALID_WINDOW_HANDLE, before
     * the context is looked at. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext((HWND)0xdeadcafe, NULL) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext((HWND)0xdeadcafe, (HIMC)0xdeadcafe) == NULL
          && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext((HWND)0xdeadcafe) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* The desktop is a window with no context of its own: taking none
     * away is that same silent nothing, and a handle that is no context
     * is still ERROR_INVALID_HANDLE. */
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(GetDesktopWindow(), NULL) == NULL && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(GetDesktopWindow(), (HIMC)0xdeadcafe) == NULL
          && GetLastError() == ERROR_INVALID_HANDLE);

    /* A window that is gone is no window. */
    CHECK(DestroyWindow(w));
    SetLastError(0xdeadbeef);
    CHECK(ImmAssociateContext(w, NULL) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(ImmGetContext(w) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

/* What Mesa's llvmpipe (libgallium_wgl.dll) imports besides: RegisterClassA
 * registers a class CreateWindowExA finds by its name (again:
 * ERROR_CLASS_ALREADY_EXISTS); EnumDisplaySettingsA's current mode is the
 * screen's size (SM_CXSCREEN x SM_CYSCREEN), in DEVMODEA's own layout. */
static void mesa_imports(void) {
    WNDCLASSA wca;
    memset(&wca, 0, sizeof wca);
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = GetModuleHandleW(NULL);
    wca.lpszClassName = "User32TestAnsiPlain";
    ATOM atom = RegisterClassA(&wca);
    CHECK(atom >= 0xC000);
    SetLastError(0);
    CHECK(!RegisterClassA(&wca) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS);
    HWND w = CreateWindowExA(0, "User32TestAnsiPlain", "ansi", WS_POPUP, 0, 0, 10, 10, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    wchar_t cls[32];
    CHECK(w != NULL && GetClassNameW(w, cls, 32) == 19 && wcscmp(cls, L"User32TestAnsiPlain") == 0);
    /* WindowFromDC: the window a DC from GetDC draws on; a memory DC has
     * none. */
    HDC dc = GetDC(w);
    CHECK(dc != NULL && WindowFromDC(dc) == w);
    HDC mem = CreateCompatibleDC(dc);
    CHECK(mem != NULL && WindowFromDC(mem) == NULL);
    DeleteDC(mem);
    ReleaseDC(w, dc);
    CHECK(DestroyWindow(w));
    DEVMODEA mode;
    memset(&mode, 0, sizeof mode);
    mode.dmSize = sizeof mode;
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &mode));
    CHECK(mode.dmPelsWidth == (DWORD)GetSystemMetrics(SM_CXSCREEN));
    CHECK(mode.dmPelsHeight == (DWORD)GetSystemMetrics(SM_CYSCREEN));
    CHECK((mode.dmFields & (DM_PELSWIDTH | DM_PELSHEIGHT)) == (DM_PELSWIDTH | DM_PELSHEIGHT));
    CHECK(mode.dmBitsPerPel >= 24);
}

static int monitors_seen;
static HMONITOR monitor_seen;
static RECT monitor_rect;
static BOOL CALLBACK monitor_proc(HMONITOR m, HDC dc, LPRECT r, LPARAM data) {
    if (data == 42 && dc == NULL) {
        monitors_seen++;
        monitor_seen = m;
        monitor_rect = *r;
    }
    return TRUE;
}

static void monitors(void) {
    int cx = GetSystemMetrics(SM_CXSCREEN), cy = GetSystemMetrics(SM_CYSCREEN);
    CHECK(cx > 0 && cy > 0 && GetSystemMetrics(SM_CMONITORS) == 1);
    CHECK(EnumDisplayMonitors(NULL, NULL, monitor_proc, 42));
    CHECK(monitors_seen == 1 && monitor_seen != NULL);
    CHECK(monitor_rect.left == 0 && monitor_rect.top == 0 && monitor_rect.right == cx
          && monitor_rect.bottom == cy);
    POINT on = {10, 10}, off = {-5000, -5000};
    CHECK(MonitorFromPoint(on, MONITOR_DEFAULTTONULL) == monitor_seen);
    CHECK(MonitorFromPoint(off, MONITOR_DEFAULTTONULL) == NULL);
    CHECK(MonitorFromPoint(off, MONITOR_DEFAULTTOPRIMARY) == monitor_seen);
    MONITORINFOEXW mi;
    mi.cbSize = sizeof(MONITORINFO);
    CHECK(GetMonitorInfoW(monitor_seen, (MONITORINFO *)&mi));
    CHECK(mi.rcMonitor.right == cx && mi.rcMonitor.bottom == cy && (mi.dwFlags & MONITORINFOF_PRIMARY));
    CHECK(mi.rcWork.left >= 0 && mi.rcWork.top >= 0 && mi.rcWork.right <= cx && mi.rcWork.bottom <= cy
          && mi.rcWork.bottom > 0);
    mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(monitor_seen, (MONITORINFO *)&mi) && wcsncmp(mi.szDevice, L"\\\\.\\DISPLAY", 11) == 0);
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"monitors", WS_OVERLAPPEDWINDOW, 10, 10,
                             200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(MonitorFromWindow(w, MONITOR_DEFAULTTONULL) == monitor_seen);
    DestroyWindow(w);
}

static void menus(void) {
    HMENU bar = CreateMenu(), file = CreatePopupMenu();
    CHECK(bar != NULL && file != NULL && IsMenu(bar) && GetMenuItemCount(bar) == 0);
    CHECK(AppendMenuW(file, MF_STRING, 101, L"&Open"));
    CHECK(AppendMenuW(file, MF_SEPARATOR, 0, NULL));
    CHECK(AppendMenuW(file, MF_STRING | MF_GRAYED, 102, L"E&xit"));
    CHECK(GetMenuItemCount(file) == 3 && GetMenuItemID(file, 0) == 101 && GetMenuItemID(file, 1) == 0);
    CHECK(AppendMenuW(bar, MF_POPUP, (UINT_PTR)file, L"&File"));
    CHECK(GetSubMenu(bar, 0) == file && GetMenuItemID(bar, 0) == (UINT)-1);
    WCHAR text[64];
    CHECK(GetMenuStringW(bar, 0, text, 64, MF_BYPOSITION) == 5 && wcscmp(text, L"&File") == 0);
    CHECK(GetMenuStringW(bar, 102, text, 64, MF_BYCOMMAND) == 5 && wcscmp(text, L"E&xit") == 0);
    CHECK(EnableMenuItem(bar, 102, MF_BYCOMMAND | MF_ENABLED) == MF_GRAYED);
    CHECK((GetMenuState(file, 102, MF_BYCOMMAND) & MF_GRAYED) == 0);
    CHECK(CheckMenuItem(file, 101, MF_BYCOMMAND | MF_CHECKED) == MF_UNCHECKED);
    CHECK(CheckMenuItem(file, 101, MF_BYCOMMAND | MF_CHECKED) == MF_CHECKED);
    CHECK(EnableMenuItem(file, 999, MF_BYCOMMAND | MF_GRAYED) == (UINT)-1);

    MENUITEMINFOW mii = {0};
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_STRING;
    mii.wID = 100;
    mii.dwTypeData = L"New";
    CHECK(InsertMenuItemW(file, 0, TRUE, &mii));
    CHECK(GetMenuItemCount(file) == 4 && GetMenuItemID(file, 0) == 100);
    MENUITEMINFOW q = {0};
    q.cbSize = sizeof q;
    q.fMask = MIIM_STRING;
    CHECK(GetMenuItemInfoW(file, 100, FALSE, &q) && q.cch == 3);
    q.dwTypeData = text;
    q.cch = 64;
    CHECK(GetMenuItemInfoW(file, 100, FALSE, &q) && q.cch == 3 && wcscmp(text, L"New") == 0);
    MENUITEMINFOW st = {0};
    st.cbSize = sizeof st;
    st.fMask = MIIM_STATE;
    st.fState = MFS_CHECKED;
    CHECK(SetMenuItemInfoW(file, 100, FALSE, &st));
    CHECK(GetMenuState(file, 100, MF_BYCOMMAND) & MF_CHECKED);
    CHECK(ModifyMenuW(file, 100, MF_BYCOMMAND | MF_STRING, 105, L"Create"));
    CHECK(GetMenuItemID(file, 0) == 105);
    CHECK(RemoveMenu(file, 0, MF_BYPOSITION) && GetMenuItemCount(file) == 3);
    CHECK(DeleteMenu(file, 102, MF_BYCOMMAND) && GetMenuItemCount(file) == 2);

    HWND w = CreateWindowExW(0, L"User32TestHooks", L"menus", WS_OVERLAPPEDWINDOW, 10, 10, 300,
                             200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(SetMenu(w, bar) && GetMenu(w) == bar && DrawMenuBar(w));
    HMENU sys = GetSystemMenu(w, FALSE);
    CHECK(sys != NULL && GetSystemMenu(w, FALSE) == sys);
    CHECK(GetMenuState(sys, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1);
    CHECK(SetMenu(w, NULL) && GetMenu(w) == NULL);
    MENUINFO mi = {sizeof mi, MIM_STYLE | MIM_MENUDATA | MIM_APPLYTOSUBMENUS, MNS_NOTIFYBYPOS, 0, NULL, 0, 77};
    CHECK(SetMenuInfo(bar, &mi));
    MENUINFO got = {sizeof got, MIM_STYLE | MIM_MENUDATA};
    CHECK(GetMenuInfo(file, &got) && got.dwStyle == MNS_NOTIFYBYPOS && got.dwMenuData == 77);
    CHECK(DestroyMenu(bar) && !IsMenu(bar) && !IsMenu(file));
    DestroyWindow(w);
}

static int enumerated;
static BOOL CALLBACK count_children(HWND hwnd, LPARAM data) {
    if (data == 5 && IsWindow(hwnd))
        enumerated++;
    return TRUE;
}

static void children(void) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    HWND p = CreateWindowExW(0, L"User32TestHooks", L"parent", WS_OVERLAPPEDWINDOW, 50, 60, 400, 300,
                             NULL, NULL, inst, NULL);
    CHECK(p != NULL);
    HWND c = CreateWindowExW(0, L"User32TestHooks", L"child", WS_CHILD | WS_VISIBLE, 10, 20, 100, 50, p,
                             (HMENU)7, inst, NULL);
    HWND c2 = CreateWindowExW(0, L"User32TestHooks", L"second", WS_CHILD | WS_VISIBLE, 10, 100, 100, 50,
                              p, (HMENU)8, inst, NULL);
    CHECK(c != NULL && c2 != NULL);
    CHECK(GetParent(c) == p && GetDlgCtrlID(c) == 7 && GetDlgItem(p, 8) == c2 && IsChild(p, c));
    CHECK(GetAncestor(c, GA_ROOT) == p && GetWindow(p, GW_CHILD) == c && GetWindow(c, GW_HWNDNEXT) == c2);
    CHECK(EnumChildWindows(p, count_children, 5) && enumerated == 2);
    RECT r;
    CHECK(GetClientRect(c, &r) && r.left == 0 && r.top == 0 && r.right == 100 && r.bottom == 50);
    POINT pc = {0, 0}, pp = {10, 20};
    CHECK(ClientToScreen(c, &pc) && ClientToScreen(p, &pp) && pc.x == pp.x && pc.y == pp.y);
    CHECK(GetWindowRect(c, &r) && r.left == pc.x && r.top == pc.y && r.right - r.left == 100);
    CHECK((GetWindowLongW(c, GWL_STYLE) & WS_CHILD) && GetWindowLongW(c, GWL_ID) == 7);
    CHECK(SetWindowTextW(c, L"hello") && GetWindowTextLengthW(c) == 5);
    WCHAR text[64];
    CHECK(GetWindowTextW(c, text, 64) == 5 && wcscmp(text, L"hello") == 0);
    CHECK(GetWindowTextW(p, text, 64) == 6 && wcscmp(text, L"parent") == 0);
    CHECK(EnableWindow(c, FALSE) == 0 && !IsWindowEnabled(c) && EnableWindow(c, TRUE) != 0);
    CHECK(IsWindowEnabled(c));

    watched = c;
    CHECK(MoveWindow(c, 30, 40, 120, 60, TRUE));
    CHECK(last_size == MAKELPARAM(120, 60) && last_move == MAKELPARAM(30, 40));
    CHECK(GetClientRect(c, &r) && r.right == 120 && r.bottom == 60);
    watched = p;
    CHECK(SetWindowPos(p, NULL, 0, 0, 500, 400, SWP_NOMOVE | SWP_NOZORDER));
    CHECK(GetWindowRect(p, &r) && r.right - r.left == 500 && r.bottom - r.top == 400);
    RECT client;
    CHECK(GetClientRect(p, &client) && client.right > 400 && client.right <= 500);
    CHECK(last_size == MAKELPARAM(client.right, client.bottom));

    /* A child draws in its parent's area: the parent's DC sees it. */
    ShowWindow(p, SW_SHOW);
    HDC cdc = GetDC(c);
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT all = {0, 0, 120, 60};
    CHECK(FillRect(cdc, &all, red));
    ReleaseDC(c, cdc);
    HDC pdc = GetDC(p);
    CHECK(GetPixel(pdc, 31, 41) == RGB(255, 0, 0) && GetPixel(pdc, 29, 39) != RGB(255, 0, 0));
    ReleaseDC(p, pdc);
    DeleteObject(red);

    RECT before, after;
    GetWindowRect(c2, &before);
    CHECK(ScrollWindow(p, 5, -7, NULL, NULL));
    GetWindowRect(c2, &after);
    CHECK(after.left == before.left + 5 && after.top == before.top - 7);
    watched = NULL;
    SetWindowLongPtrW(p, GWLP_ID, 1);
    destroys = 0;
    CHECK(DestroyWindow(p));
    CHECK(!IsWindow(c) && !IsWindow(c2) && destroys == 3 && destroy_order[0] == 1);
}

static void icons(void) {
    HDC screen = GetDC(NULL);
    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *bits = NULL;
    HBITMAP color = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(color != NULL && bits != NULL);
    for (int i = 0; i < 256; i++)
        bits[i] = 0x00ff0000; /* red, no alpha: the mask decides */
    BYTE zeros[32] = {0};
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, zeros);
    ICONINFO ii = {TRUE, 0, 0, mask, color};
    HICON icon = CreateIconIndirect(&ii);
    CHECK(icon != NULL);
    ICONINFO back;
    CHECK(GetIconInfo(icon, &back) && back.fIcon && back.hbmColor != NULL && back.hbmColor != color);
    BITMAP bm;
    CHECK(GetObjectW(back.hbmColor, sizeof bm, &bm) && bm.bmWidth == 16 && bm.bmHeight == 16);
    DeleteObject(back.hbmColor);
    DeleteObject(back.hbmMask);

    HDC mem = CreateCompatibleDC(screen);
    HBITMAP canvas = CreateCompatibleBitmap(screen, 40, 40);
    HGDIOBJ old = SelectObject(mem, canvas);
    PatBlt(mem, 0, 0, 40, 40, WHITENESS);
    CHECK(DrawIconEx(mem, 2, 2, icon, 0, 0, 0, NULL, DI_NORMAL));
    CHECK(GetPixel(mem, 5, 5) == RGB(255, 0, 0) && GetPixel(mem, 20, 20) == RGB(255, 255, 255));

    /* Monochrome: AND half 0 (keep nothing), XOR half 1 (white). */
    BYTE mono[64];
    memset(mono, 0x00, 32);
    memset(mono + 32, 0xff, 32);
    HBITMAP mono_mask = CreateBitmap(16, 32, 1, 1, mono);
    ICONINFO mi = {TRUE, 0, 0, mono_mask, NULL};
    HICON mono_icon = CreateIconIndirect(&mi);
    CHECK(mono_icon != NULL);
    PatBlt(mem, 0, 0, 40, 40, BLACKNESS);
    CHECK(DrawIconEx(mem, 20, 20, mono_icon, 0, 0, 0, NULL, DI_NORMAL));
    CHECK(GetPixel(mem, 25, 25) == RGB(255, 255, 255) && GetPixel(mem, 5, 5) == RGB(0, 0, 0));
    SelectObject(mem, old);
    DeleteDC(mem);
    DeleteObject(canvas);

    /* A window's icons: WM_SETICON returns the previous one, WM_GETICON
     * what was set (the taskbar and caption show it). */
    HWND iw = CreateWindowExW(0, L"User32TestHooks", L"icons", WS_OVERLAPPEDWINDOW, 10, 10, 200, 100,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(iw != NULL);
    CHECK(SendMessageW(iw, WM_SETICON, ICON_BIG, (LPARAM)icon) == 0);
    CHECK(SendMessageW(iw, WM_SETICON, ICON_SMALL, (LPARAM)mono_icon) == 0);
    CHECK(SendMessageW(iw, WM_GETICON, ICON_BIG, 0) == (LRESULT)icon);
    CHECK(SendMessageW(iw, WM_GETICON, ICON_SMALL, 0) == (LRESULT)mono_icon);
    CHECK(SendMessageW(iw, WM_SETICON, ICON_BIG, 0) == (LRESULT)icon);
    CHECK(SendMessageW(iw, WM_GETICON, ICON_BIG, 0) == 0);
    CHECK(DestroyWindow(iw));

    CHECK(DestroyIcon(icon) && !DestroyIcon(icon) && DestroyIcon(mono_icon));
    DeleteObject(color);
    DeleteObject(mask);
    DeleteObject(mono_mask);
    HICON app = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    HCURSOR arrow = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    CHECK(app != NULL && arrow != NULL);
    CHECK(GetIconInfo(arrow, &back) && !back.fIcon);
    DeleteObject(back.hbmColor);
    DeleteObject(back.hbmMask);
    ReleaseDC(NULL, screen);
}

// LoadBitmapW: a DDB of the screen's depth from the module's RT_BITMAP
// resource (named "square" in resources.rc: bottom row blue, green; top
// row red, white); an unknown name gives NULL.
static void bitmaps(void) {
    HBITMAP b = LoadBitmapW(GetModuleHandleW(NULL), L"SQUARE");
    CHECK(b != NULL);
    BITMAP bm;
    CHECK(GetObjectW(b, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 2 && bm.bmHeight == 2 && bm.bmBitsPixel == 32);
    HDC screen = GetDC(NULL);
    HDC mem = CreateCompatibleDC(screen);
    HGDIOBJ old = SelectObject(mem, b);
    CHECK(GetPixel(mem, 0, 0) == RGB(255, 0, 0) && GetPixel(mem, 1, 0) == RGB(255, 255, 255));
    CHECK(GetPixel(mem, 0, 1) == RGB(0, 0, 255) && GetPixel(mem, 1, 1) == RGB(0, 255, 0));
    SelectObject(mem, old);
    DeleteDC(mem);
    ReleaseDC(NULL, screen);
    CHECK(DeleteObject(b));
    CHECK(LoadBitmapW(GetModuleHandleW(NULL), L"NOSUCH") == NULL);
}

// RedrawWindow: RDW_INVALIDATE marks the window for painting (WM_PAINT
// comes later), RDW_UPDATENOW paints it before returning, RDW_VALIDATE
// takes the invalidation back.
/* GetDialogBaseUnits: the system font's average width (low word) and
 * height (high word), both positive. */
/* Whether this process may set the foreground (dialog_units'
 * SetForegroundWindow succeeded): what decides whether a SetWindowPos
 * activates (positions). */
static int foreground_rights;

static void dialog_units(void) {
    LONG u = GetDialogBaseUnits();
    CHECK(LOWORD(u) > 0 && HIWORD(u) > LOWORD(u));
    /* EndMenu with no menu open succeeds. */
    CHECK(EndMenu());
    /* Activation: SetForegroundWindow makes a window the foreground and
     * (its thread's) active one; SetActiveWindow returns the previous
     * active window; BringWindowToTop succeeds. */
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"active", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL,
                             NULL, GetModuleHandleW(NULL), NULL);
    if (!SetForegroundWindow(w)) {
        /* The documented foreground lock: a process that is not the
         * foreground one and had no recent input (started from a
         * background shell) may not take the foreground. */
        CHECK(GetForegroundWindow() != w);
        printf("user32_test: activation skipped (no foreground rights)\n");
        fflush(stdout);
    } else {
        foreground_rights = 1;
        CHECK(GetForegroundWindow() == w && GetActiveWindow() == w);
        CHECK(SetActiveWindow(w) == w && BringWindowToTop(w));
    }
    DestroyWindow(w);
}

static WNDPROC listbox_proc;
static LRESULT CALLBACK sub_listbox(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    return CallWindowProcW(listbox_proc, hwnd, msg, wparam, lparam);
}

static void classes(void) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = {0};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wndproc;
    wc.cbWndExtra = 8;
    wc.hInstance = inst;
    wc.lpszClassName = L"User32TestClassInfo";
    CHECK(RegisterClassW(&wc) != 0);
    WNDCLASSW got;
    memset(&got, 0xcc, sizeof got);
    CHECK(GetClassInfoW(inst, L"User32TestClassInfo", &got));
    CHECK(got.lpfnWndProc == wndproc && got.style == (CS_HREDRAW | CS_VREDRAW));
    /* A superclass of a system class, as Delphi's controls are. */
    WNDCLASSW lb;
    CHECK(GetClassInfoW(NULL, L"LISTBOX", &lb) && lb.lpfnWndProc != NULL);
    listbox_proc = lb.lpfnWndProc;
    lb.lpfnWndProc = sub_listbox;
    lb.hInstance = inst;
    lb.lpszClassName = L"User32TestListBox";
    CHECK(RegisterClassW(&lb) != 0);
    HWND parent = CreateWindowExW(0, L"User32TestClassInfo", L"classes", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL,
                                  NULL, inst, NULL);
    HWND list = CreateWindowExW(0, L"User32TestListBox", L"", WS_CHILD | LBS_NOTIFY, 0, 0, 100, 50, parent, NULL,
                                inst, NULL);
    CHECK(parent != NULL && list != NULL);
    /* The class's 8 extra bytes: zeroed, a pointer-sized long at 0, 4-byte
     * longs at 0 and 4; nothing past them (ERROR_INVALID_INDEX). */
    CHECK(got.cbWndExtra == 8);
    CHECK(GetWindowLongPtrW(parent, 0) == 0);
    CHECK(SetWindowLongPtrW(parent, 0, (LONG_PTR)0x1122334455667788ll) == 0);
    CHECK(GetWindowLongPtrW(parent, 0) == (LONG_PTR)0x1122334455667788ll);
    CHECK(GetWindowLongW(parent, 4) == 0x11223344 && GetWindowLongW(parent, 0) == 0x55667788);
    CHECK(SetWindowLongW(parent, 4, -2) == 0x11223344 && GetWindowLongPtrW(parent, 0) == (LONG_PTR)0xfffffffe55667788ll);
    SetLastError(0);
    CHECK(GetWindowLongPtrW(parent, 4) == 0 && GetLastError() == ERROR_INVALID_INDEX);
    SetLastError(0);
    CHECK(SetWindowLongW(parent, 8, 1) == 0 && GetLastError() == ERROR_INVALID_INDEX);
    CHECK(SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)L"one") == 0 && SendMessageW(list, LB_GETCOUNT, 0, 0) == 1);
    SetLastError(0);
    CHECK(!UnregisterClassW(L"User32TestClassInfo", inst) && GetLastError() == ERROR_CLASS_HAS_WINDOWS);
    SetLastError(0);
    CHECK(RegisterClassW(&wc) == 0 && GetLastError() == ERROR_CLASS_ALREADY_EXISTS);
    DestroyWindow(parent);
    CHECK(UnregisterClassW(L"User32TestClassInfo", inst) && RegisterClassW(&wc) != 0);
    CHECK(UnregisterClassW(L"User32TestListBox", inst));
}

static void effects(void) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    HWND w = CreateWindowExW(WS_EX_LAYERED, L"User32TestHooks", L"layered", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100,
                             NULL, NULL, inst, NULL);
    COLORREF key = 1;
    BYTE alpha = 1;
    DWORD flags = 1;
    CHECK(w != NULL && !GetLayeredWindowAttributes(w, &key, &alpha, &flags));
    CHECK(SetLayeredWindowAttributes(w, RGB(1, 2, 3), 200, LWA_ALPHA | LWA_COLORKEY));
    CHECK(GetLayeredWindowAttributes(w, &key, &alpha, &flags));
    CHECK(key == RGB(1, 2, 3) && alpha == 200 && flags == (LWA_ALPHA | LWA_COLORKEY));
    CHECK(SetLayeredWindowAttributes(w, 0, 255, LWA_ALPHA) && GetLayeredWindowAttributes(w, NULL, &alpha, &flags));
    CHECK(alpha == 255 && flags == LWA_ALPHA);
    DestroyWindow(w);
    w = CreateWindowExW(0, L"User32TestHooks", L"plain", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, inst,
                        NULL);
    CHECK(!SetLayeredWindowAttributes(w, 0, 128, LWA_ALPHA));
    /* AnimateWindow. */
    CHECK(!IsWindowVisible(w) && !AnimateWindow(w, 10, AW_HIDE | AW_BLEND));
    CHECK(!AnimateWindow(w, 10, AW_SLIDE) && !IsWindowVisible(w));
    CHECK(AnimateWindow(w, 10, AW_BLEND | AW_ACTIVATE) && IsWindowVisible(w) && GetActiveWindow() == w);
    CHECK(!AnimateWindow(w, 10, AW_BLEND));
    CHECK(AnimateWindow(w, 10, AW_HIDE | AW_SLIDE | AW_VER_POSITIVE) && !IsWindowVisible(w));
    CHECK(AnimateWindow(w, 10, AW_CENTER) && IsWindowVisible(w));
    /* Ghosting and shutdown reasons. */
    DisableProcessWindowsGhosting();
    WCHAR reason[32];
    DWORD n = 0;
    CHECK(ShutdownBlockReasonCreate(w, L"Installing"));
    CHECK(ShutdownBlockReasonQuery(w, NULL, &n) && n == 11);
    n = 32;
    CHECK(ShutdownBlockReasonQuery(w, reason, &n) && wcscmp(reason, L"Installing") == 0);
    CHECK(ShutdownBlockReasonDestroy(w));
    n = 32;
    CHECK(!ShutdownBlockReasonQuery(w, reason, &n));
    /* Owned popups. */
    HWND p = CreateWindowExW(0, L"User32TestHooks", L"popup", WS_POPUP | WS_CAPTION, 0, 0, 50, 50, w, NULL, inst, NULL);
    CHECK(p != NULL && GetLastActivePopup(w) == w);
    ShowWindow(p, SW_SHOW);
    CHECK(GetActiveWindow() == p && GetLastActivePopup(w) == p && GetLastActivePopup(p) == p);
    CHECK(ShowOwnedPopups(w, FALSE) && !IsWindowVisible(p));
    CHECK(ShowOwnedPopups(w, TRUE) && IsWindowVisible(p));
    DestroyWindow(p);
    CHECK(GetLastActivePopup(w) == w);
    /* Input scopes (msctf.dll). */
    HMODULE tsf = LoadLibraryW(L"msctf.dll");
    CHECK(tsf != NULL);
    HRESULT (WINAPI *set_scope)(HWND, int) = (void *)GetProcAddress(tsf, "SetInputScope");
    HRESULT (WINAPI *set_scopes)(HWND, const int *, UINT, WCHAR **, UINT, WCHAR *, WCHAR *) =
        (void *)GetProcAddress(tsf, "SetInputScopes");
    int scopes[2] = {1 /* IS_URL */, 5 /* IS_EMAIL_SMTPEMAILADDRESS */};
    CHECK(set_scope != NULL && set_scope(w, 1) == S_OK);
    CHECK(set_scopes != NULL && set_scopes(w, scopes, 2, NULL, 0, NULL, NULL) == S_OK);
    DestroyWindow(w);
}

static void unknown_class(void) {
    SetLastError(0);
    CHECK(CreateWindowExW(0, L"GalaNoSuchClass", L"x", WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL,
                          GetModuleHandleW(NULL), NULL) == NULL);
    CHECK(GetLastError() == ERROR_CANNOT_FIND_WND_CLASS);
}

static void redraw(void) {
    HWND w = CreateWindowExW(0, L"User32TestHooks", L"redraw", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 100,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL && UpdateWindow(w));
    int before = paints;
    CHECK(RedrawWindow(w, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW) && paints == before + 1);
    CHECK(RedrawWindow(w, NULL, NULL, RDW_INVALIDATE | RDW_ERASE) && paints == before + 1);
    CHECK(RedrawWindow(w, NULL, NULL, RDW_VALIDATE) && UpdateWindow(w) && paints == before + 1);
    /* The update region: the client area while invalid (gala keeps no
     * finer one), empty once valid; GetUpdateRect alike. */
    HRGN upd = CreateRectRgn(0, 0, 0, 0);
    RECT cr, ur, box;
    GetClientRect(w, &cr);
    CHECK(GetUpdateRgn(w, upd, FALSE) == NULLREGION && !GetUpdateRect(w, &ur, FALSE));
    InvalidateRect(w, NULL, FALSE);
    CHECK(GetUpdateRgn(w, upd, FALSE) == SIMPLEREGION && GetRgnBox(upd, &box) == SIMPLEREGION);
    CHECK(box.right == cr.right && box.bottom == cr.bottom);
    CHECK(GetUpdateRect(w, &ur, FALSE) && ur.right == cr.right);
    ValidateRect(w, NULL);
    DeleteObject(upd);
    RECT r = {0, 0, 20, 20};
    CHECK(RedrawWindow(w, &r, NULL, RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW));
    CHECK(paints == before + 2);
    CHECK(DestroyWindow(w));
}

// Registered clipboard formats: one value in 0xC000..0xFFFF per name,
// case-insensitive; GetClipboardFormatNameW gives the name as first
// registered; the predefined formats have none.
static void clipboard_formats(void) {
    UINT f = RegisterClipboardFormatW(L"Gala Format");
    CHECK(f >= 0xC000 && f <= 0xFFFF && RegisterClipboardFormatW(L"GALA FORMAT") == f);
    CHECK(RegisterClipboardFormatW(L"Another") != f);
    WCHAR name[64];
    CHECK(GetClipboardFormatNameW(f, name, 64) == 11 && wcscmp(name, L"Gala Format") == 0);
    CHECK(GetClipboardFormatNameW(f, name, 5) == 4 && wcscmp(name, L"Gala") == 0);
    CHECK(GetClipboardFormatNameW(CF_TEXT, name, 64) == 0);
}

// SetWindowPos's messages (what wx's layout relies on when a window is
// resized, e.g. snapped): WM_WINDOWPOSCHANGING may change the WINDOWPOS
// and the window gets what it says; WM_WINDOWPOSCHANGED and then WM_SIZE
// (DefWindowProc) see the new rectangle; WM_SIZE's wParam is
// SIZE_MAXIMIZED after SC_MAXIMIZE, else SIZE_RESTORED. The first
// SetWindowPos without SWP_NOACTIVATE of a window that is not active
// activates it, when the process may set the foreground (Windows 11 25H2,
// a never-shown window: WM_WINDOWPOSCHANGING, WM_GETMINMAXINFO,
// WM_NCCALCSIZE, WM_WINDOWPOSCHANGING again, then WM_ACTIVATEAPP,
// WM_NCACTIVATE and WM_ACTIVATE, WM_SETFOCUS, then WM_WINDOWPOSCHANGED and
// WM_SIZE); the next SetWindowPos of the active window does not.
static int pos_force_cx, pos_seq[8], pos_n, pos_changed_w, pos_size_client_w;
/* pos_n when WM_ACTIVATE(WA_ACTIVE) came (-1: not yet). */
static int pos_activate_at;
static WPARAM pos_size_wparam;
static LRESULT CALLBACK pos_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    RECT r;
    if (msg == WM_WINDOWPOSCHANGING) {
        WINDOWPOS *p = (WINDOWPOS *)lparam;
        if (pos_n < 8)
            pos_seq[pos_n++] = 1;
        if (pos_force_cx && !(p->flags & SWP_NOSIZE))
            p->cx = pos_force_cx;
    } else if (msg == WM_WINDOWPOSCHANGED) {
        if (pos_n < 8)
            pos_seq[pos_n++] = 2;
        GetWindowRect(hwnd, &r);
        pos_changed_w = r.right - r.left;
    } else if (msg == WM_ACTIVATE && LOWORD(wparam) == WA_ACTIVE) {
        pos_activate_at = pos_n;
    } else if (msg == WM_SIZE) {
        if (pos_n < 8)
            pos_seq[pos_n++] = 3;
        pos_size_wparam = wparam;
        GetClientRect(hwnd, &r);
        pos_size_client_w = r.right;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static void positions(void) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = pos_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestPos";
    CHECK(RegisterClassW(&wc));
    HWND w = CreateWindowExW(0, L"User32TestPos", L"pos", WS_OVERLAPPEDWINDOW, 30, 40, 300, 200, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL);
    RECT r, c;
    CHECK(GetActiveWindow() != w);
    pos_n = 0;
    pos_activate_at = -1;
    pos_size_wparam = 99;
    CHECK(SetWindowPos(w, NULL, 0, 0, 320, 220, SWP_NOMOVE | SWP_NOZORDER));
    int activated = GetActiveWindow() == w;
    /* Activation: a second WM_WINDOWPOSCHANGING, WM_ACTIVATE after it. */
    int first_ok = activated ? pos_n == 4 && pos_seq[0] == 1 && pos_seq[1] == 1 && pos_seq[2] == 2 && pos_seq[3] == 3
                                   && pos_activate_at == 2
                             : pos_n == 3 && pos_seq[0] == 1 && pos_seq[1] == 2 && pos_seq[2] == 3;
    if (!first_ok || activated != foreground_rights) {
        printf("user32_test: first SetWindowPos: foreground rights %d, activated %d, WM_ACTIVATE at %d, pos_n %d, "
               "pos_seq",
               foreground_rights, activated, pos_activate_at, pos_n);
        for (int i = 0; i < pos_n && i < 8; i++)
            printf(" %d", pos_seq[i]);
        printf("\n");
        fflush(stdout);
    }
    CHECK(first_ok);
    CHECK(activated == foreground_rights);
    CHECK(pos_changed_w == 320 && pos_size_wparam == SIZE_RESTORED);
    /* WM_SIZE saw the client rectangle GetClientRect gives (Windows 11:
       304 of 320, its 8-pixel sides; gala's frame is its own). */
    CHECK(GetClientRect(w, &c) && pos_size_client_w == c.right);
    /* The window procedure narrows it in WM_WINDOWPOSCHANGING. Now
       active (or not to be), the window is not activated again. */
    pos_force_cx = 260;
    pos_n = 0;
    pos_activate_at = -1;
    CHECK(SetWindowPos(w, NULL, 0, 0, 400, 220, SWP_NOMOVE | SWP_NOZORDER));
    CHECK(pos_n == 3 && pos_seq[0] == 1 && pos_seq[1] == 2 && pos_seq[2] == 3 && pos_activate_at == -1);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == 260 && r.left == 30 && pos_changed_w == 260);
    CHECK(GetClientRect(w, &c) && pos_size_client_w == c.right && c.right < 260);
    /* SWP_NOSENDCHANGING: no WM_WINDOWPOSCHANGING, so no say in it. */
    pos_n = 0;
    CHECK(SetWindowPos(w, NULL, 0, 0, 280, 220, SWP_NOMOVE | SWP_NOZORDER | SWP_NOSENDCHANGING));
    CHECK(pos_n == 2 && pos_seq[0] == 2 && pos_seq[1] == 3);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == 280 && pos_changed_w == 280);
    pos_force_cx = 0;
    CHECK(SetWindowPos(w, NULL, 0, 0, 260, 220, SWP_NOMOVE | SWP_NOZORDER));
    SendMessageW(w, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
    CHECK(IsZoomed(w) && pos_size_wparam == SIZE_MAXIMIZED);
    SendMessageW(w, WM_SYSCOMMAND, SC_RESTORE, 0);
    CHECK(!IsZoomed(w) && pos_size_wparam == SIZE_RESTORED);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == 260);
    /* SC_MINIMIZE: IsIconic, WS_MINIMIZE, WM_SIZE SIZE_MINIMIZED; still
       visible. SC_RESTORE: back (SIZE_RESTORED). */
    SendMessageW(w, WM_SYSCOMMAND, SC_MINIMIZE, 0);
    CHECK(IsIconic(w) && !IsZoomed(w) && pos_size_wparam == SIZE_MINIMIZED);
    CHECK((GetWindowLongW(w, GWL_STYLE) & WS_MINIMIZE) && IsWindowVisible(w));
    SendMessageW(w, WM_SYSCOMMAND, SC_RESTORE, 0);
    CHECK(!IsIconic(w) && pos_size_wparam == SIZE_RESTORED && !(GetWindowLongW(w, GWL_STYLE) & WS_MINIMIZE));
    /* ShowWindow's state commands: SW_SHOWMAXIMIZED, SW_MINIMIZE (a
       maximized window comes back maximized), SW_RESTORE twice. */
    ShowWindow(w, SW_SHOWMAXIMIZED);
    CHECK(IsZoomed(w) && !IsIconic(w));
    ShowWindow(w, SW_MINIMIZE);
    CHECK(IsIconic(w));
    ShowWindow(w, SW_RESTORE);
    CHECK(!IsIconic(w) && IsZoomed(w) && pos_size_wparam == SIZE_MAXIMIZED);
    ShowWindow(w, SW_RESTORE);
    CHECK(!IsZoomed(w) && GetWindowRect(w, &r) && r.right - r.left == 260);
    DestroyWindow(w);
}

static int ncc_seen, ncc_mode;
static WPARAM ncc_wparam;

static LRESULT CALLBACK ncc_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_NCCALCSIZE) {
        /* Both forms start with the window's new rectangle. */
        RECT *r = (RECT *)lparam;
        ncc_seen++;
        ncc_wparam = wparam;
        if (ncc_mode == 1) {
            r->left += 8;
            r->right -= 8;
            r->bottom -= 8;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

/* Activation messages seen: message, LOWORD(wParam), lParam. */
static UINT act_msg[16];
static WPARAM act_w[16];
static LPARAM act_l[16];
static int act_n;

static LRESULT CALLBACK act_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if ((msg == WM_NCACTIVATE || msg == WM_ACTIVATE || msg == WM_SETFOCUS || msg == WM_KILLFOCUS) && act_n < 16) {
        act_msg[act_n] = msg;
        act_w[act_n] = LOWORD(wparam);
        act_l[act_n] = lparam;
        act_n++;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

#define ANY ((WPARAM)-1)

/* Message `m` with wParam's low word `w` (ANY: any), seen at or after
   index `from`: its index, or -1. */
static int act_find(int from, UINT m, WPARAM w) {
    for (int i = from; i < act_n; i++)
        if (act_msg[i] == m && (w == ANY || act_w[i] == w))
            return i;
    return -1;
}

static void activation(void) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = act_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestAct";
    CHECK(RegisterClassW(&wc));
    HWND a = CreateWindowExW(0, L"User32TestAct", L"a", WS_OVERLAPPEDWINDOW, 10, 10, 200, 100, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    HWND b = CreateWindowExW(0, L"User32TestAct", L"b", WS_OVERLAPPEDWINDOW, 40, 40, 200, 100, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    HWND c = CreateWindowExW(0, L"User32TestAct", L"c", WS_OVERLAPPEDWINDOW, 70, 70, 200, 100, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    CHECK(a && b && c);
    act_n = 0;
    ShowWindow(a, SW_SHOW);
    int nc = act_find(0, WM_NCACTIVATE, TRUE), ac = act_find(0, WM_ACTIVATE, WA_ACTIVE);
    CHECK(nc >= 0 && ac > nc && act_find(ac, WM_SETFOCUS, ANY) > ac);
    CHECK(GetActiveWindow() == a && GetFocus() == a);
    act_n = 0;
    ShowWindow(b, SW_SHOW);
    int off = act_find(0, WM_ACTIVATE, WA_INACTIVE);
    CHECK(off >= 0 && act_l[off] == (LPARAM)b && act_find(0, WM_NCACTIVATE, FALSE) >= 0);
    CHECK(act_find(0, WM_KILLFOCUS, ANY) >= 0);
    int on = act_find(off, WM_ACTIVATE, WA_ACTIVE);
    CHECK(on > off && act_l[on] == (LPARAM)a);
    CHECK(GetActiveWindow() == b && GetFocus() == b);
    ShowWindow(c, SW_SHOWNOACTIVATE);
    CHECK(GetActiveWindow() == b && IsWindowVisible(c));
    CHECK(SetActiveWindow(a) == b && GetActiveWindow() == a && GetFocus() == a);
    DestroyWindow(c);
    DestroyWindow(b);
    DestroyWindow(a);
}

static void custom_frame(void) {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = ncc_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"User32TestFrame";
    CHECK(RegisterClassW(&wc));
    ncc_seen = 0;
    ncc_mode = 0;
    HWND w = CreateWindowExW(0, L"User32TestFrame", L"custom", WS_OVERLAPPEDWINDOW, 50, 60, 300, 200, NULL, NULL,
                             GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL && ncc_seen >= 1);
    RECT c, r;
    POINT p = {0, 0};
    CHECK(GetClientRect(w, &c) && c.right == 300 && c.bottom == 200);
    CHECK(ClientToScreen(w, &p) && p.x == 50 && p.y == 60);
    ncc_mode = 1;
    ncc_seen = 0;
    CHECK(SetWindowPos(w, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED));
    CHECK(ncc_seen >= 1 && ncc_wparam == TRUE);
    CHECK(GetClientRect(w, &c) && c.right == 284 && c.bottom == 192);
    p.x = p.y = 0;
    CHECK(ClientToScreen(w, &p) && p.x == 58 && p.y == 60);
    CHECK(GetWindowRect(w, &r) && r.left == 50 && r.top == 60 && r.right == 350 && r.bottom == 260);
    DestroyWindow(w);
    /* Alt+F4 sent to DefWindowProc without the Alt key held: the window
       survives, F4 alone or with the Alt bit in lParam (measured on 26200,
       issue #59). */
    HWND f4 = CreateWindowExW(0, L"User32TestPos", L"alt f4", WS_OVERLAPPEDWINDOW, 50, 60, 300, 200, NULL, NULL,
                              GetModuleHandleW(NULL), NULL);
    CHECK(f4 != NULL);
    DefWindowProcW(f4, WM_SYSKEYDOWN, VK_F4, 0);
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
        DispatchMessageW(&m);
    CHECK(IsWindow(f4));
    DefWindowProcW(f4, WM_SYSKEYDOWN, VK_F4, 1 << 29);
    CHECK(IsWindow(f4));
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
        DispatchMessageW(&m);
    CHECK(IsWindow(f4));
    DestroyWindow(f4);

    /* DefWindowProc's frame: a caption above the client area. */
    HWND plain = CreateWindowExW(0, L"User32TestPos", L"plain", WS_OVERLAPPEDWINDOW, 50, 60, 300, 200, NULL,
                                 NULL, GetModuleHandleW(NULL), NULL);
    p.x = p.y = 0;
    CHECK(plain != NULL && GetClientRect(plain, &c) && c.bottom < 200);
    CHECK(ClientToScreen(plain, &p) && p.y > 60);
    DestroyWindow(plain);
}

// Deferred positioning: DeferWindowPos records, EndDeferWindowPos moves
// every window at once.
static void deferred(void) {
    HWND top = CreateWindowExW(0, L"User32TestHooks", L"defer", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL,
                               GetModuleHandleW(NULL), NULL);
    HWND a = CreateWindowExW(0, L"User32TestHooks", L"a", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, top, (HMENU)1,
                             GetModuleHandleW(NULL), NULL);
    HWND b = CreateWindowExW(0, L"User32TestHooks", L"b", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, top, (HMENU)2,
                             GetModuleHandleW(NULL), NULL);
    HDWP d = BeginDeferWindowPos(2);
    CHECK(d != NULL);
    d = DeferWindowPos(d, a, NULL, 5, 6, 20, 30, SWP_NOZORDER);
    CHECK(d != NULL);
    d = DeferWindowPos(d, b, NULL, 40, 50, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
    CHECK(d != NULL);
    RECT r;
    GetClientRect(a, &r);
    CHECK(r.right == 10); // nothing moved yet
    CHECK(EndDeferWindowPos(d));
    POINT p = {0, 0};
    CHECK(GetClientRect(a, &r) && r.right == 20 && r.bottom == 30);
    CHECK(MapWindowPoints(a, top, &p, 1) || p.x == 5);
    CHECK(p.x == 5 && p.y == 6);
    p.x = p.y = 0;
    MapWindowPoints(b, top, &p, 1);
    CHECK(GetClientRect(b, &r) && r.right == 10 && p.x == 40 && p.y == 50);
    CHECK(DestroyWindow(top));
}

// shell32's SHGetFileInfoW with SHGFI_USEFILEATTRIBUTES (no file needed):
// SHGFI_SYSICONINDEX returns the system image list (small: the small
// icon size) and the type's index in it; folders and files differ;
// SHGFI_TYPENAME gives "File folder" for a folder and "<EXT> File" for
// an extension nothing describes; SHGFI_DISPLAYNAME the name part;
// SHGFI_ICON an icon.
static void file_info(void) {
    SHFILEINFOW fi;
    UINT flags = SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES;
    HIMAGELIST small = (HIMAGELIST)SHGetFileInfoW(L"a.zzq", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi, flags);
    CHECK(small != NULL);
    int file = fi.iIcon;
    int cx = 0, cy = 0;
    CHECK(ImageList_GetIconSize(small, &cx, &cy) && cx == GetSystemMetrics(SM_CXSMICON) && cy == cx);
    CHECK(file >= 0 && file < ImageList_GetImageCount(small));
    CHECK((HIMAGELIST)SHGetFileInfoW(L"dir", FILE_ATTRIBUTE_DIRECTORY, &fi, sizeof fi, flags) == small);
    CHECK(fi.iIcon >= 0 && fi.iIcon != file);
    HIMAGELIST large = (HIMAGELIST)SHGetFileInfoW(L"a.zzq", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi,
                                                  SHGFI_SYSICONINDEX | SHGFI_USEFILEATTRIBUTES);
    CHECK(large != NULL && large != small && ImageList_GetIconSize(large, &cx, &cy) && cx == GetSystemMetrics(SM_CXICON));
    CHECK(SHGetFileInfoW(L"dir", FILE_ATTRIBUTE_DIRECTORY, &fi, sizeof fi, SHGFI_TYPENAME | SHGFI_USEFILEATTRIBUTES));
    CHECK(wcscmp(fi.szTypeName, L"File folder") == 0);
    CHECK(SHGetFileInfoW(L"C:\\x\\a.zzq", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi,
                         SHGFI_TYPENAME | SHGFI_DISPLAYNAME | SHGFI_USEFILEATTRIBUTES));
    CHECK(wcscmp(fi.szTypeName, L"ZZQ File") == 0 && wcscmp(fi.szDisplayName, L"a.zzq") == 0);
    CHECK(SHGetFileInfoW(L"a.zzq", FILE_ATTRIBUTE_NORMAL, &fi, sizeof fi,
                         SHGFI_ICON | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES));
    CHECK(fi.hIcon != NULL && DestroyIcon(fi.hIcon));
}

// Item ID lists: SHGetSpecialFolderLocation gives a folder's list (the
// desktop's is empty, the root), SHGetPathFromIDListW its path (none for
// a virtual folder such as CSIDL_DRIVES); SHGetMalloc the task allocator.
static void item_ids(void) {
    LPITEMIDLIST pidl = NULL;
    WCHAR want[MAX_PATH], got[MAX_PATH];
    CHECK(SHGetSpecialFolderLocation(NULL, CSIDL_APPDATA, &pidl) == S_OK && pidl != NULL);
    CHECK(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, want) == S_OK);
    char want_a[MAX_PATH], got_a[MAX_PATH];
    CHECK(SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, want_a) == S_OK);
    CHECK(SHGetSpecialFolderPathA(NULL, got_a, CSIDL_APPDATA, FALSE) && strcmp(got_a, want_a) == 0);
    WCHAR got_w[MAX_PATH];
    CHECK(SHGetSpecialFolderPathW(NULL, got_w, CSIDL_APPDATA, FALSE) && wcscmp(got_w, want) == 0);
    CHECK(SHGetPathFromIDListW(pidl, got) && wcscmp(got, want) == 0);
    CoTaskMemFree(pidl);
    CHECK(SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &pidl) == S_OK && pidl->mkid.cb == 0);
    CHECK(SHGetFolderPathW(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, want) == S_OK);
    CHECK(SHGetPathFromIDListW(pidl, got) && wcscmp(got, want) == 0);
    CoTaskMemFree(pidl);
    CHECK(SHGetSpecialFolderLocation(NULL, CSIDL_DRIVES, &pidl) == S_OK && pidl->mkid.cb != 0);
    CHECK(!SHGetPathFromIDListW(pidl, got));
    CoTaskMemFree(pidl);
    IMalloc *m = NULL;
    CHECK(SHGetMalloc(&m) == S_OK && m != NULL);
    void *p = m->lpVtbl->Alloc(m, 16);
    CHECK(p != NULL);
    m->lpVtbl->Free(m, p);
    m->lpVtbl->Release(m);
}

// mpr's WNetGetConnectionW: a local drive is not a network connection
// (ERROR_NOT_CONNECTED); a name that is no device, ERROR_BAD_DEVICE.
static void wnet(void) {
    WCHAR remote[MAX_PATH];
    DWORD n = MAX_PATH;
    CHECK(WNetGetConnectionW(L"C:", remote, &n) == ERROR_NOT_CONNECTED);
    n = MAX_PATH;
    CHECK(WNetGetConnectionW(L"nothing", remote, &n) == ERROR_BAD_DEVICE);
    CHECK(WNetCancelConnection2W(L"Z:", 0, FALSE) == ERROR_NOT_CONNECTED);
}

/* Posted messages come out in the order they were posted. */
static void posted_order(void) {
    MSG m;
    for (int i = 1; i <= 3; i++)
        CHECK(PostMessageW(NULL, WM_APP + 7, i, 0));
    CHECK(PeekMessageW(&m, NULL, WM_APP + 7, WM_APP + 7, PM_REMOVE) && m.wParam == 1);
    CHECK(PostMessageW(NULL, WM_APP + 7, 4, 0));
    for (int i = 2; i <= 4; i++)
        CHECK(PeekMessageW(&m, NULL, WM_APP + 7, WM_APP + 7, PM_REMOVE) && m.wParam == (WPARAM)i);
    CHECK(!PeekMessageW(&m, NULL, WM_APP + 7, WM_APP + 7, PM_REMOVE));
}

/* The minimum size a window has, and a client area of nothing at all.
   WM_GETMINMAXINFO decides both: it is prefilled with ptMinTrackSize =
   SM_CXMIN x SM_CYMIN for a window with a caption (DefWindowProc leaves
   it as it is and answers 0), and the window is never made or sized below
   what comes back -- side by side with the minimum the window asks for
   itself, whichever is larger in each direction.
   On a resize the clamp is DefWindowProc's own, in its
   WM_WINDOWPOSCHANGING: it is what asks the window with WM_GETMINMAXINFO
   and writes the size the window gets into the WINDOWPOS, which is why
   WM_WINDOWPOSCHANGING carries the size that was asked for and
   WM_WINDOWPOSCHANGED the one it gets. A window whose procedure answers
   WM_WINDOWPOSCHANGING itself, without DefWindowProc, is held to nothing,
   and so is one sized with SWP_NOSENDCHANGING, which skips the message:
   that is how a window ends up smaller than its own frame, its client
   area nothing at all, not one pixel of it. A popup and a child have no
   minimum and are never asked for one. Office's shared runtime makes a
   0 x 0 window, hidden, before the first real window of Word. Measured on
   Windows 11 26300. */

static int tiny_min_on, tiny_min_w, tiny_min_h, tiny_minmax, tiny_def_w, tiny_def_h;
static int tiny_swallow;
static int tiny_create_cx, tiny_create_cy, tiny_changing_cx, tiny_changing_cy;
static int tiny_changed_cx, tiny_changed_cy, tiny_size_w, tiny_size_h;

static LRESULT CALLBACK tiny_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
    case WM_GETMINMAXINFO: {
        LRESULT r = DefWindowProcW(hwnd, msg, wparam, lparam);
        MINMAXINFO *i = (MINMAXINFO *)lparam;
        tiny_minmax++;
        tiny_def_w = i->ptMinTrackSize.x;
        tiny_def_h = i->ptMinTrackSize.y;
        if (tiny_min_on) {
            i->ptMinTrackSize.x = tiny_min_w;
            i->ptMinTrackSize.y = tiny_min_h;
        }
        return r;
    }
    case WM_CREATE:
        tiny_create_cx = ((CREATESTRUCTW *)lparam)->cx;
        tiny_create_cy = ((CREATESTRUCTW *)lparam)->cy;
        break;
    case WM_WINDOWPOSCHANGING:
        tiny_changing_cx = ((WINDOWPOS *)lparam)->cx;
        tiny_changing_cy = ((WINDOWPOS *)lparam)->cy;
        if (tiny_swallow)
            return 0; /* no DefWindowProc, so nothing holds the size */
        break;
    case WM_WINDOWPOSCHANGED:
        tiny_changed_cx = ((WINDOWPOS *)lparam)->cx;
        tiny_changed_cy = ((WINDOWPOS *)lparam)->cy;
        break;
    case WM_SIZE:
        tiny_size_w = (int)(short)LOWORD(lparam);
        tiny_size_h = (int)(short)HIWORD(lparam);
        break;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static HWND tiny_make(HINSTANCE inst, DWORD style, int w, int h, HWND parent) {
    return CreateWindowExW(0, L"User32TestTiny", L"tiny", style, 0, 0, w, h, parent, NULL, inst, NULL);
}

static void tiny_windows(void) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = tiny_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"User32TestTiny";
    CHECK(RegisterClassW(&wc));
    RECT r, c;
    /* The minimum a window with a caption has, and the frame such a window
       has: the minimum is exactly as tall as the frame, so the smallest one
       has no client height at all. */
    int mw = GetSystemMetrics(SM_CXMIN), mh = GetSystemMetrics(SM_CYMIN);
    CHECK(mw > 0 && mh > 0);
    CHECK(GetSystemMetrics(SM_CXMINTRACK) == mw && GetSystemMetrics(SM_CYMINTRACK) == mh);
    RECT f = {0, 0, 0, 0};
    CHECK(AdjustWindowRect(&f, WS_OVERLAPPEDWINDOW, FALSE));
    int fw = f.right - f.left, fh = f.bottom - f.top;
    CHECK(fw > 0 && fh == mh && mw > fw);
    /* Asked for nothing, a top-level window is made at that minimum, and
       its client area is what is left of it: no height at all. The
       CREATESTRUCT keeps the size that was asked for. */
    tiny_minmax = 0; tiny_create_cx = -1; tiny_create_cy = -1;
    HWND w = tiny_make(inst, WS_OVERLAPPEDWINDOW, 0, 0, NULL);
    CHECK(w != NULL);
    CHECK(tiny_minmax == 1 && tiny_def_w == mw && tiny_def_h == mh);
    CHECK(tiny_create_cx == 0 && tiny_create_cy == 0);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == mw && r.bottom - r.top == mh);
    CHECK(GetClientRect(w, &c) && c.right == mw - fw && c.bottom == 0);
    /* The size that was asked for in WM_WINDOWPOSCHANGING, the size the
       window gets in WM_WINDOWPOSCHANGED, and the client area WM_SIZE
       reports. */
    CHECK(SetWindowPos(w, NULL, 0, 0, 300, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    tiny_changing_cx = tiny_changed_cx = tiny_size_w = -1;
    CHECK(SetWindowPos(w, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(tiny_changing_cx == 0 && tiny_changing_cy == 0);
    CHECK(tiny_changed_cx == mw && tiny_changed_cy == mh);
    CHECK(tiny_size_w == mw - fw && tiny_size_h == 0);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == mw && r.bottom - r.top == mh);
    CHECK(GetClientRect(w, &c) && c.right == mw - fw && c.bottom == 0);
    /* A minimum the window asks for itself, taken side by side with the one
       the system has. */
    tiny_min_on = 1; tiny_min_w = mw - 10; tiny_min_h = mh + 11;
    CHECK(SetWindowPos(w, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(GetWindowRect(w, &r) && r.right - r.left == mw && r.bottom - r.top == mh + 11);
    tiny_min_w = mw + 60; tiny_min_h = mh + 11;
    CHECK(SetWindowPos(w, NULL, 0, 0, 10, 10, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(GetWindowRect(w, &r) && r.right - r.left == mw + 60 && r.bottom - r.top == mh + 11);
    /* A window made while it asks for one is made at that size. */
    tiny_min_w = mw + 40; tiny_min_h = mh + 30;
    HWND own = tiny_make(inst, WS_OVERLAPPEDWINDOW, 10, 10, NULL);
    CHECK(own != NULL);
    CHECK(GetWindowRect(own, &r) && r.right - r.left == mw + 40 && r.bottom - r.top == mh + 30);
    CHECK(DestroyWindow(own));
    tiny_min_on = 0;
    /* Neither the message nor the clamp: a window smaller than its own
       frame, whose client area is nothing at all. */
    tiny_minmax = 0;
    CHECK(SetWindowPos(w, NULL, 0, 0, fw, fh, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSENDCHANGING));
    CHECK(tiny_minmax == 0);
    CHECK(GetWindowRect(w, &r) && r.right - r.left == fw && r.bottom - r.top == fh);
    CHECK(GetClientRect(w, &c) && c.right == 0 && c.bottom == 0);
    CHECK(SetWindowPos(w, NULL, 0, 0, fw + 1, fh + 1, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSENDCHANGING));
    CHECK(GetClientRect(w, &c) && c.right == 1 && c.bottom == 1);
    CHECK(SetWindowPos(w, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSENDCHANGING));
    CHECK(GetWindowRect(w, &r) && r.right - r.left == 0 && r.bottom - r.top == 0);
    CHECK(GetClientRect(w, &c) && c.right == 0 && c.bottom == 0);
    CHECK(DestroyWindow(w));
    /* The clamp is DefWindowProc's: a window that answers
       WM_WINDOWPOSCHANGING without it is held to no minimum, and is not
       even asked for one. */
    HWND swal = tiny_make(inst, WS_OVERLAPPEDWINDOW, 300, 200, NULL);
    CHECK(swal != NULL);
    tiny_swallow = 1; tiny_minmax = 0;
    CHECK(SetWindowPos(swal, NULL, 0, 0, fw, fh, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(tiny_minmax == 0);
    CHECK(GetWindowRect(swal, &r) && r.right - r.left == fw && r.bottom - r.top == fh);
    CHECK(GetClientRect(swal, &c) && c.right == 0 && c.bottom == 0);
    tiny_swallow = 0;
    CHECK(DestroyWindow(swal));
    /* A window with a caption and no sizing border has the same minimum. */
    HWND fixed = tiny_make(inst, WS_OVERLAPPED | WS_CAPTION, 300, 200, NULL);
    CHECK(fixed != NULL);
    CHECK(SetWindowPos(fixed, NULL, 0, 0, 10, 10, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(GetWindowRect(fixed, &r) && r.right - r.left == mw && r.bottom - r.top == mh);
    CHECK(DestroyWindow(fixed));
    /* A popup is the size it was made at, and so is a child. */
    tiny_minmax = 0;
    HWND pop = tiny_make(inst, WS_POPUP, 0, 0, NULL);
    CHECK(pop != NULL && tiny_minmax == 0);
    CHECK(GetWindowRect(pop, &r) && r.right - r.left == 0 && r.bottom - r.top == 0);
    CHECK(GetClientRect(pop, &c) && c.right == 0 && c.bottom == 0);
    CHECK(SetWindowPos(pop, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(tiny_minmax == 0);
    CHECK(GetWindowRect(pop, &r) && r.right - r.left == 0 && r.bottom - r.top == 0);
    CHECK(DestroyWindow(pop));
    HWND parent = tiny_make(inst, WS_OVERLAPPEDWINDOW, 300, 200, NULL);
    CHECK(parent != NULL);
    tiny_minmax = 0;
    HWND kid = tiny_make(inst, WS_CHILD, 0, 0, parent);
    CHECK(kid != NULL && tiny_minmax == 0);
    CHECK(GetClientRect(kid, &c) && c.right == 0 && c.bottom == 0);
    CHECK(DestroyWindow(parent));
    CHECK(UnregisterClassW(L"User32TestTiny", inst));
}


/* Window stations and desktops, and the two routes through
 * SetUserObjectInformationW. */
static void winsta(void) {
    HWINSTA sta = GetProcessWindowStation();
    HDESK desk = GetThreadDesktop(GetCurrentThreadId());
    CHECK(sta != NULL && desk != NULL && sta == GetProcessWindowStation());
    WCHAR name[128];
    DWORD need = 0;
    CHECK(GetUserObjectInformationW(sta, UOI_NAME, name, sizeof name, &need));
    CHECK(wcscmp(name, L"WinSta0") == 0 && need == 16);
    CHECK(GetUserObjectInformationW(sta, UOI_TYPE, name, sizeof name, &need));
    CHECK(wcscmp(name, L"WindowStation") == 0 && need == 28);
    CHECK(GetUserObjectInformationW(desk, UOI_NAME, name, sizeof name, &need));
    CHECK(wcscmp(name, L"Default") == 0 && need == 16);
    CHECK(GetUserObjectInformationW(desk, UOI_TYPE, name, sizeof name, &need));
    CHECK(wcscmp(name, L"Desktop") == 0 && need == 16);
    /* A short buffer: ERROR_INSUFFICIENT_BUFFER, *lpnLengthNeeded the
     * size the name wants (with its NUL). */
    need = 0;
    CHECK(!GetUserObjectInformationW(sta, UOI_NAME, name, 4, &need));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 16);
    /* UOI_IO is a desktop's; the window station refuses it. */
    BOOL io = FALSE;
    CHECK(GetUserObjectInformationW(desk, UOI_IO, &io, sizeof io, &need) && io && need == 4);
    CHECK(!GetUserObjectInformationW(sta, UOI_IO, &io, sizeof io, &need));
    CHECK(GetLastError() == ERROR_INVALID_FUNCTION);
    USEROBJECTFLAGS flags;
    CHECK(GetUserObjectInformationW(sta, UOI_FLAGS, &flags, sizeof flags, &need));
    CHECK(need == sizeof flags && !flags.fInherit && (flags.dwFlags & WSF_VISIBLE));
    need = 0;
    CHECK(!GetUserObjectInformationW(sta, UOI_FLAGS, &flags, 4, &need));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == sizeof flags);
    CHECK(!GetUserObjectInformationW(sta, 99, name, sizeof name, &need));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetUserObjectInformationW((HANDLE)(UINT_PTR)0x1234, UOI_TYPE, name, sizeof name, &need));

    /* A window station or desktop handle takes UOI_FLAGS and nothing
     * else; the buffer must hold a whole USEROBJECTFLAGS, and a larger
     * one is taken as well. */
    CHECK(SetUserObjectInformationW(sta, UOI_FLAGS, &flags, sizeof flags));
    CHECK(SetUserObjectInformationW(sta, UOI_FLAGS, &flags, sizeof flags + 1));
    CHECK(SetUserObjectInformationW(desk, UOI_FLAGS, &flags, sizeof flags));
    CHECK(!SetUserObjectInformationW(sta, UOI_FLAGS, &flags, sizeof flags - 1));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(!SetUserObjectInformationW(sta, UOI_FLAGS, &flags, 0));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(!SetUserObjectInformationW(sta, UOI_NAME, name, sizeof name));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetUserObjectInformationW(sta, UOI_IO, &io, sizeof io));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetUserObjectInformationW(sta, UOI_TIMERPROC_EXCEPTION_SUPPRESSION, &io, sizeof io));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetUserObjectInformationW(sta, 99, name, sizeof name));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    /* A handle that is no user object fails (the error it leaves is not
     * documented, and Windows leaves the last one standing). */
    CHECK(!SetUserObjectInformationW(NULL, UOI_FLAGS, &flags, sizeof flags));
    CHECK(!SetUserObjectInformationW((HANDLE)(UINT_PTR)0x1234, UOI_FLAGS, &flags, sizeof flags));

    /* The current process's pseudo handle is the other route: it takes
     * UOI_TIMERPROC_EXCEPTION_SUPPRESSION only, a BOOL of exactly four
     * bytes. A real handle to the same process is not that route, and
     * the setting cannot be read back. */
    BOOL suppress = FALSE;
    CHECK(SetUserObjectInformationW(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                    &suppress, sizeof suppress));
    CHECK(!SetUserObjectInformationW(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                     &suppress, 1));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetUserObjectInformationW(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                     &suppress, sizeof suppress + 4));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetUserObjectInformationW(GetCurrentProcess(), UOI_FLAGS, &flags, sizeof flags));
    CHECK(GetLastError() == ERROR_INVALID_FUNCTION);
    CHECK(!GetUserObjectInformationW(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                     &suppress, sizeof suppress, &need));
    CHECK(GetLastError() == ERROR_INVALID_FUNCTION);
    HANDLE self = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, FALSE,
                              GetCurrentProcessId());
    CHECK(self != NULL);
    CHECK(!SetUserObjectInformationW(self, UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                     &suppress, sizeof suppress));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CloseHandle(self));
    /* TRUE is the default since Windows 2000: the process is left as it
     * was found. */
    suppress = TRUE;
    CHECK(SetUserObjectInformationW(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                    &suppress, sizeof suppress));
    /* SetUserObjectInformationA is the same call: no index it takes
     * holds text. */
    CHECK(SetUserObjectInformationA(sta, UOI_FLAGS, &flags, sizeof flags));
    CHECK(!SetUserObjectInformationA(sta, UOI_FLAGS, &flags, sizeof flags - 1));
    CHECK(GetLastError() == ERROR_INVALID_DATA);
    CHECK(SetUserObjectInformationA(GetCurrentProcess(), UOI_TIMERPROC_EXCEPTION_SUPPRESSION,
                                    &suppress, sizeof suppress));
    CHECK(!SetUserObjectInformationA(GetCurrentProcess(), UOI_FLAGS, &flags, sizeof flags));
    CHECK(GetLastError() == ERROR_INVALID_FUNCTION);
    CHECK(!SetUserObjectInformationA(sta, UOI_NAME, name, sizeof name));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
}

/* The style bits Windows decides for itself, whatever the caller asked:
 * a window that is not WS_CHILD always carries WS_CLIPSIBLINGS, one that
 * is neither child nor popup gains WS_CAPTION at creation, and
 * WS_EX_WINDOWEDGE is never the caller's -- it is computed from the
 * frame the style asks for, dropped when asked for without being
 * earned, and recomputed by every SetWindowLong of either style. And the
 * four bits a window's state owns (WS_VISIBLE, WS_DISABLED,
 * WS_MAXIMIZE, WS_MINIMIZE) are in the style GetWindowLong answers, not
 * beside it. */
static void style_bits(void) {
    WNDCLASSW c;
    HWND parent, h;
    WINDOWPLACEMENT pl;
    ZeroMemory(&c, sizeof c);
    c.lpfnWndProc = DefWindowProcW;
    c.hInstance = GetModuleHandleW(NULL);
    c.lpszClassName = L"User32TestStyle";
    CHECK(RegisterClassW(&c) != 0);
    parent = CreateWindowExW(0, L"User32TestStyle", L"style parent", WS_OVERLAPPEDWINDOW, 0, 0, 600,
                             400, NULL, NULL, c.hInstance, NULL);
    CHECK(parent != NULL);

    /* neither child nor popup: WS_CLIPSIBLINGS and a caption arrive
       unasked, and the caption's WS_DLGFRAME earns WS_EX_WINDOWEDGE */
    h = CreateWindowExW(0, L"User32TestStyle", L"s0", 0, 10, 10, 200, 150, NULL, NULL, c.hInstance,
                        NULL);
    CHECK(h != NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_CLIPSIBLINGS | WS_CAPTION));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    DestroyWindow(h);

    h = CreateWindowExW(0, L"User32TestStyle", L"s1", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL,
                        NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_OVERLAPPEDWINDOW | WS_CLIPSIBLINGS));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    DestroyWindow(h);

    /* a popup keeps its own frame: no caption added, and no edge
       without WS_DLGFRAME or WS_THICKFRAME */
    h = CreateWindowExW(0, L"User32TestStyle", L"s2", WS_POPUP, 10, 10, 200, 150, NULL, NULL,
                        c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_POPUP | WS_CLIPSIBLINGS));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    DestroyWindow(h);
    h = CreateWindowExW(0, L"User32TestStyle", L"s3", WS_POPUP | WS_BORDER, 10, 10, 200, 150, NULL,
                        NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_POPUP | WS_BORDER | WS_CLIPSIBLINGS));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    DestroyWindow(h);
    h = CreateWindowExW(0, L"User32TestStyle", L"s4", WS_POPUP | WS_THICKFRAME, 10, 10, 200, 150,
                        NULL, NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    DestroyWindow(h);

    /* the visible and disabled bits are the window's state, whatever it
       was created with; setting them sets it */
    h = CreateWindowExW(0, L"User32TestStyle", L"state", WS_CHILD | WS_VISIBLE | WS_DISABLED, 0, 0,
                        30, 30, parent, NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_CHILD | WS_VISIBLE | WS_DISABLED));
    ShowWindow(h, SW_HIDE);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_CHILD | WS_DISABLED));
    EnableWindow(h, TRUE);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)WS_CHILD);
    CHECK(SetWindowLongW(h, GWL_STYLE, WS_CHILD | WS_VISIBLE | WS_DISABLED) == (LONG)WS_CHILD);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)(WS_CHILD | WS_VISIBLE | WS_DISABLED));
    CHECK(!IsWindowEnabled(h));
    CHECK(SetWindowLongW(h, GWL_STYLE, WS_CHILD) == (LONG)(WS_CHILD | WS_VISIBLE | WS_DISABLED));
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)WS_CHILD && IsWindowEnabled(h));
    DestroyWindow(h);

    /* a child gains nothing, but earns the edge the same way */
    h = CreateWindowExW(0, L"User32TestStyle", L"s5", WS_CHILD, 0, 0, 50, 50, parent, NULL,
                        c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)WS_CHILD);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    DestroyWindow(h);
    h = CreateWindowExW(0, L"User32TestStyle", L"s6", WS_CHILD | WS_DLGFRAME, 0, 0, 50, 50, parent,
                        NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    DestroyWindow(h);
    h = CreateWindowExW(WS_EX_DLGMODALFRAME, L"User32TestStyle", L"s7", WS_CHILD, 0, 0, 50, 50,
                        parent, NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)(WS_EX_DLGMODALFRAME | WS_EX_WINDOWEDGE));
    DestroyWindow(h);
    /* WS_EX_TOOLWINDOW does not take the edge away */
    h = CreateWindowExW(WS_EX_TOOLWINDOW, L"User32TestStyle", L"s8", WS_POPUP | WS_CAPTION, 10, 10,
                        200, 150, NULL, NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)(WS_EX_TOOLWINDOW | WS_EX_WINDOWEDGE));
    DestroyWindow(h);
    /* asked for without being earned, the edge is dropped */
    h = CreateWindowExW(WS_EX_WINDOWEDGE, L"User32TestStyle", L"s9", WS_POPUP, 10, 10, 200, 150,
                        NULL, NULL, c.hInstance, NULL);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    DestroyWindow(h);

    /* SetWindowLong: the clipping bit comes back, the caption does not,
       and the edge follows the new frame */
    h = CreateWindowExW(0, L"User32TestStyle", L"sA", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL,
                        NULL, c.hInstance, NULL);
    SetWindowLongW(h, GWL_STYLE, (LONG)(WS_OVERLAPPEDWINDOW & ~(WS_CLIPSIBLINGS | WS_BORDER)));
    CHECK(GetWindowLongW(h, GWL_STYLE)
          == (LONG)((WS_OVERLAPPEDWINDOW & ~WS_BORDER) | WS_CLIPSIBLINGS));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    SetWindowLongW(h, GWL_STYLE, 0);
    CHECK(GetWindowLongW(h, GWL_STYLE) == (LONG)WS_CLIPSIBLINGS);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    SetWindowLongW(h, GWL_STYLE, (LONG)(WS_POPUP | WS_THICKFRAME));
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_WINDOWEDGE);
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_CLIENTEDGE);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)(WS_EX_CLIENTEDGE | WS_EX_WINDOWEDGE));
    SetWindowLongW(h, GWL_STYLE, (LONG)WS_POPUP);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == (LONG)WS_EX_CLIENTEDGE);
    SetWindowLongW(h, GWL_EXSTYLE, WS_EX_WINDOWEDGE);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) == 0);
    DestroyWindow(h);

    /* the four bits a window's state owns are in the style */
    h = CreateWindowExW(0, L"User32TestStyle", L"sB", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL,
                        NULL, c.hInstance, NULL);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) == 0 && !IsWindowVisible(h));
    ShowWindow(h, SW_SHOW);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) != 0 && IsWindowVisible(h));
    EnableWindow(h, FALSE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_DISABLED) != 0 && !IsWindowEnabled(h));
    EnableWindow(h, TRUE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_DISABLED) == 0);
    ShowWindow(h, SW_MAXIMIZE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0 && IsZoomed(h));
    pl.length = sizeof pl;
    CHECK(GetWindowPlacement(h, &pl) && pl.showCmd == SW_SHOWMAXIMIZED
          && pl.flags == WPF_RESTORETOMAXIMIZED);
    /* minimized: a window is minimized or maximized, never both -- it is
       still visible, no longer maximized, and what it would come back to
       is in the placement's flags, not in the style */
    ShowWindow(h, SW_MINIMIZE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE) != 0 && IsIconic(h));
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) != 0);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) == 0 && !IsZoomed(h));
    pl.length = sizeof pl;
    CHECK(GetWindowPlacement(h, &pl) && pl.showCmd == SW_SHOWMINIMIZED
          && pl.flags == WPF_RESTORETOMAXIMIZED);
    ShowWindow(h, SW_RESTORE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0 && IsZoomed(h));
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MINIMIZE) == 0 && !IsIconic(h));
    /* hidden: the maximized state is not about being on screen */
    ShowWindow(h, SW_HIDE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) == 0);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0 && IsZoomed(h));
    DestroyWindow(h);
    DestroyWindow(parent);
}

/* PrintWindow, IsWindowRedirectedForPrint and the thread's DPI hosting
   behaviour, measured on the pinned build before any of it was written:
   the window being printed is asked to paint, with a WM_ERASEBKGND from
   inside BeginPaint and nothing of PrintWindow's own -- no WM_PRINT, no
   WM_PRINTCLIENT. IsWindowRedirectedForPrint is an undocumented export
   (GetProcAddress only) that Word's start-up dialog asks 26 times while
   it paints; it answers for the window being printed, inside that paint,
   leaving the last error alone -- unless the handle is no window, which
   is ERROR_INVALID_WINDOW_HANDLE. */
static int (WINAPI *pw_is_redirected)(HWND);
static int pw_erases, pw_paints, pw_ferase, pw_prints, pw_printclients;
static int pw_red_self, pw_red_other; /* 1 true, -1 false, 0 never asked */
static RECT pw_rect;
static HWND pw_other;
static HDC pw_mem;
static HBITMAP pw_canvas, pw_old;
static int pw_bw, pw_bh;

static LRESULT CALLBACK pw_proc(HWND h, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_PRINT)
        pw_prints++;
    if (msg == WM_PRINTCLIENT)
        pw_printclients++;
    if (msg == WM_ERASEBKGND) {
        RECT r;
        HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
        pw_erases++;
        GetClientRect(h, &r);
        FillRect((HDC)wparam, &r, b);
        DeleteObject(b);
        return 1;
    }
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        RECT fill = {4, 4, 20, 20};
        HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
        HDC dc;
        pw_paints++;
        if (pw_is_redirected) {
            pw_red_self = pw_is_redirected(h) ? 1 : -1;
            pw_red_other = pw_other ? (pw_is_redirected(pw_other) ? 1 : -1) : 0;
        }
        /* A child's square sits elsewhere, so a print taken at the wrong
           offset cannot pass for the parent's. */
        if ((GetWindowLongW(h, GWL_STYLE) & WS_CHILD) != 0) {
            fill.left = fill.top = 24;
            fill.right = fill.bottom = 40;
        }
        dc = BeginPaint(h, &ps);
        pw_rect = ps.rcPaint;
        pw_ferase = ps.fErase;
        FillRect(dc, &fill, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, msg, wparam, lparam);
}

static void pw_reset(void) {
    RECT all;
    HBRUSH green = CreateSolidBrush(RGB(0, 255, 0));
    pw_erases = pw_paints = pw_ferase = pw_prints = pw_printclients = 0;
    pw_red_self = pw_red_other = 0;
    pw_rect.left = pw_rect.top = pw_rect.right = pw_rect.bottom = -1;
    all.left = all.top = 0;
    all.right = pw_bw;
    all.bottom = pw_bh;
    FillRect(pw_mem, &all, green);
    DeleteObject(green);
}

static COLORREF pw_px(int x, int y) {
    return GetPixel(pw_mem, x, y);
}

static void print_window(void) {
    WNDCLASSW cls;
    HWND w, child, hidden;
    HDC screen;
    RECT wr, cr;
    POINT origin;
    MSG m;
    DWORD err;
    int rc, ox, oy, cw, ch, i;
    /* every other flag, and the top bit a caller might stumble on */
    static const UINT refused[] = {4, 5, 8, 0x40000000};

    pw_is_redirected =
        (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "IsWindowRedirectedForPrint");
    CHECK(pw_is_redirected != NULL);

    ZeroMemory(&cls, sizeof cls);
    cls.lpfnWndProc = pw_proc;
    cls.hInstance = GetModuleHandleW(NULL);
    cls.lpszClassName = L"User32TestPrint";
    CHECK(RegisterClassW(&cls) != 0);
    w = CreateWindowExW(0, L"User32TestPrint", L"print", WS_OVERLAPPEDWINDOW, 50, 50, 200, 150,
                        NULL, NULL, cls.hInstance, NULL);
    CHECK(w != NULL);
    pw_other = CreateWindowExW(0, L"User32TestPrint", L"other", WS_OVERLAPPEDWINDOW, 300, 50, 200,
                               150, NULL, NULL, cls.hInstance, NULL);
    CHECK(pw_other != NULL);
    ShowWindow(w, SW_SHOW);
    ShowWindow(pw_other, SW_SHOW);
    UpdateWindow(w);
    UpdateWindow(pw_other);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
        DispatchMessageW(&m);

    /* The destination is as large as the whole window, and every
       assertion below is computed from the window's own measurements:
       how much frame a window has is the system's. */
    GetWindowRect(w, &wr);
    GetClientRect(w, &cr);
    origin.x = origin.y = 0;
    ClientToScreen(w, &origin);
    pw_bw = wr.right - wr.left;
    pw_bh = wr.bottom - wr.top;
    cw = cr.right;
    ch = cr.bottom;
    ox = origin.x - wr.left;
    oy = origin.y - wr.top;
    CHECK(cw > 32 && ch > 32 && ox >= 0 && oy >= 0);
    screen = GetDC(NULL);
    CHECK(screen != NULL);
    pw_mem = CreateCompatibleDC(screen);
    pw_canvas = CreateCompatibleBitmap(screen, pw_bw, pw_bh);
    ReleaseDC(NULL, screen);
    CHECK(pw_mem != NULL && pw_canvas != NULL);
    pw_old = SelectObject(pw_mem, pw_canvas);

    /* 1. the whole window: one paint, whose erase is the window's own */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, pw_mem, 0);
    err = GetLastError();
    CHECK(rc != 0);
    CHECK(err == 0);
    CHECK(pw_paints == 1 && pw_erases == 1);
    CHECK(pw_prints == 0 && pw_printclients == 0);
    /* the whole client area is owed, and BeginPaint erased it already */
    CHECK(pw_rect.left == 0 && pw_rect.top == 0 && pw_rect.right == cw && pw_rect.bottom == ch);
    CHECK(pw_ferase == 0);
    /* the client area lands where it sits inside the window */
    CHECK(pw_px(ox + 1, oy + 1) == RGB(0, 0, 255));
    CHECK(pw_px(ox + 10, oy + 10) == RGB(255, 0, 0));
    CHECK(pw_px(ox + cw - 1, oy + ch - 1) == RGB(0, 0, 255));
    /* and the window is left owing nothing */
    CHECK(GetUpdateRect(w, &cr, FALSE) == 0);

    /* 2. PW_CLIENTONLY: the client area at the destination's origin, and
          nothing outside it touched */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, pw_mem, PW_CLIENTONLY);
    err = GetLastError();
    CHECK(rc != 0 && err == 0);
    CHECK(pw_paints == 1 && pw_erases == 1);
    CHECK(pw_px(1, 1) == RGB(0, 0, 255));
    CHECK(pw_px(10, 10) == RGB(255, 0, 0));
    CHECK(pw_px(cw - 1, ch - 1) == RGB(0, 0, 255));
    CHECK(pw_px(pw_bw - 1, pw_bh - 1) == RGB(0, 255, 0));

    /* 3. PW_RENDERFULLCONTENT: the window is asked to paint just the
          same, but it is not told it is being printed, and the last
          error is left alone. What the destination gets comes from the
          compositor's copy of the window on Windows, so no pixel here is
          the window's own. */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, pw_mem, PW_RENDERFULLCONTENT);
    err = GetLastError();
    CHECK(rc != 0 && err == 0xdeadbeef);
    CHECK(pw_paints == 1 && pw_erases == 1);
    CHECK(pw_red_self == -1);

    /* 4. both: PW_CLIENTONLY still decides the geometry */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, pw_mem, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
    err = GetLastError();
    CHECK(rc != 0 && err == 0xdeadbeef);
    CHECK(pw_paints == 1 && pw_red_self == -1);

    /* 5. any other flag: refused, nothing painted, nothing written */
    for (i = 0; i < (int)(sizeof refused / sizeof refused[0]); i++) {
        pw_reset();
        SetLastError(0xdeadbeef);
        rc = PrintWindow(w, pw_mem, refused[i]);
        err = GetLastError();
        CHECK(rc == 0);
        CHECK(err == ERROR_INVALID_PARAMETER);
        CHECK(pw_paints == 0 && pw_erases == 0);
        CHECK(pw_px(ox + 10, oy + 10) == RGB(0, 255, 0));
    }

    /* 6. the redirect flag is the printing window's, not the thread's */
    pw_reset();
    rc = PrintWindow(w, pw_mem, 0);
    CHECK(rc != 0);
    CHECK(pw_red_self == 1);
    CHECK(pw_red_other == -1);

    /* 7. outside a print nothing is redirected: a window is answered
          with the last error left alone, a handle that is no window
          with ERROR_INVALID_WINDOW_HANDLE */
    SetLastError(0xdeadbeef);
    CHECK(pw_is_redirected(w) == 0);
    CHECK(GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(pw_is_redirected(GetDesktopWindow()) == 0);
    CHECK(GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(pw_is_redirected(NULL) == 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(pw_is_redirected((HWND)(ULONG_PTR)0x1234) == 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* 8. a destination that is no DC: the window is asked to paint all
          the same and the call still says it printed, with
          ERROR_INVALID_HANDLE left behind */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, NULL, 0);
    err = GetLastError();
    CHECK(rc != 0 && err == ERROR_INVALID_HANDLE);
    CHECK(pw_paints == 1 && pw_erases == 1);
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow(w, (HDC)(ULONG_PTR)0x1234, 0);
    err = GetLastError();
    CHECK(rc != 0 && err == ERROR_INVALID_HANDLE);
    CHECK(pw_paints == 1);

    /* 9. a handle that is no window: nothing painted,
          ERROR_INVALID_WINDOW_HANDLE, and it is the handle that is
          looked at first -- a flag that would be refused does not get
          the chance */
    pw_reset();
    SetLastError(0xdeadbeef);
    rc = PrintWindow((HWND)(ULONG_PTR)0x1234, pw_mem, 0);
    err = GetLastError();
    CHECK(rc == 0 && err == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    rc = PrintWindow(NULL, pw_mem, 0);
    err = GetLastError();
    CHECK(rc == 0 && err == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    rc = PrintWindow((HWND)(ULONG_PTR)0x1234, pw_mem, 4);
    err = GetLastError();
    CHECK(rc == 0 && err == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(pw_paints == 0);

    /* 10. a child window prints its own pixels, at the destination's
           origin and nowhere else */
    child = CreateWindowExW(0, L"User32TestPrint", L"kid", WS_CHILD | WS_VISIBLE, 30, 20, 50, 50, w,
                            (HMENU)(ULONG_PTR)7, cls.hInstance, NULL);
    CHECK(child != NULL);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
        DispatchMessageW(&m);
    pw_reset();
    rc = PrintWindow(child, pw_mem, PW_CLIENTONLY);
    CHECK(rc != 0);
    CHECK(pw_paints == 1);
    CHECK(pw_px(1, 1) == RGB(0, 0, 255));
    CHECK(pw_px(25, 25) == RGB(255, 0, 0));
    CHECK(pw_px(10, 10) == RGB(0, 0, 255)); /* not the parent's square */
    CHECK(pw_px(45, 45) == RGB(0, 0, 255));
    CHECK(pw_px(60, 60) == RGB(0, 255, 0)); /* and nothing past the child */

    /* 11. a window that was never shown is asked to paint, but not to
           erase */
    hidden = CreateWindowExW(0, L"User32TestPrint", L"hidden", WS_OVERLAPPEDWINDOW, 0, 0, 120, 90,
                             NULL, NULL, cls.hInstance, NULL);
    CHECK(hidden != NULL);
    pw_reset();
    rc = PrintWindow(hidden, pw_mem, 0);
    CHECK(rc != 0);
    CHECK(pw_paints == 1 && pw_erases == 0);

    SelectObject(pw_mem, pw_old);
    DeleteObject(pw_canvas);
    DeleteDC(pw_mem);
    pw_mem = NULL;
    DestroyWindow(child);
    DestroyWindow(hidden);
    DestroyWindow(w);
    DestroyWindow(pw_other);
    pw_other = NULL;
}

/* The DPI hosting behaviour a thread sets and a window keeps: Office's
   shared runtime asks for the mixed one before it makes its windows. */
static void dpi_hosting(void) {
    WNDCLASSW cls;
    HWND before, after;
    DPI_HOSTING_BEHAVIOR prev;
    DWORD err;

    ZeroMemory(&cls, sizeof cls);
    cls.lpfnWndProc = DefWindowProcW;
    cls.hInstance = GetModuleHandleW(NULL);
    cls.lpszClassName = L"User32TestHosting";
    CHECK(RegisterClassW(&cls) != 0);
    before = CreateWindowExW(0, L"User32TestHosting", L"before", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60,
                             NULL, NULL, cls.hInstance, NULL);
    CHECK(before != NULL);

    /* a thread starts at DEFAULT, and Set answers what was in force */
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_DEFAULT);
    SetLastError(0xdeadbeef);
    prev = SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_MIXED);
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(err == 0xdeadbeef);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_MIXED);

    /* neither of the two: INVALID, ERROR_INVALID_PARAMETER, and the
       thread keeps the behaviour it had */
    SetLastError(0xdeadbeef);
    prev = SetThreadDpiHostingBehavior((DPI_HOSTING_BEHAVIOR)2);
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(err == ERROR_INVALID_PARAMETER);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_MIXED);
    SetLastError(0xdeadbeef);
    prev = SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_INVALID);
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(err == ERROR_INVALID_PARAMETER);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_MIXED);

    /* a window keeps the behaviour its thread had when it was made */
    after = CreateWindowExW(0, L"User32TestHosting", L"after", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60,
                            NULL, NULL, cls.hInstance, NULL);
    CHECK(after != NULL);
    CHECK(GetWindowDpiHostingBehavior(before) == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(GetWindowDpiHostingBehavior(after) == DPI_HOSTING_BEHAVIOR_MIXED);

    /* and keeps it after the thread goes back */
    prev = SetThreadDpiHostingBehavior(DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(prev == DPI_HOSTING_BEHAVIOR_MIXED);
    CHECK(GetThreadDpiHostingBehavior() == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(GetWindowDpiHostingBehavior(after) == DPI_HOSTING_BEHAVIOR_MIXED);

    /* a handle that is no window is refused with
       ERROR_INVALID_PARAMETER, not the window-handle error; the desktop
       is a window and answers DEFAULT with the last error left alone */
    SetLastError(0xdeadbeef);
    prev = GetWindowDpiHostingBehavior(NULL);
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(err == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    prev = GetWindowDpiHostingBehavior((HWND)(ULONG_PTR)0x1234);
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_INVALID);
    CHECK(err == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    prev = GetWindowDpiHostingBehavior(GetDesktopWindow());
    err = GetLastError();
    CHECK(prev == DPI_HOSTING_BEHAVIOR_DEFAULT);
    CHECK(err == 0xdeadbeef);

    DestroyWindow(before);
    DestroyWindow(after);
}


/* The caret, as Windows answers for it. A thread has one: a window owns
 * it, it has a size and a position, and the position outlives the caret
 * itself. Every call but GetCaretPos fails when the thread has not got
 * one, with ERROR_ACCESS_DENIED; GetCaretPos answers for a thread
 * without one and refuses only a NULL point (ERROR_NOACCESS). Word's
 * OART.DLL asks for GetCaretPos as Word builds its window. */
static void caret(void) {
    HWND window = CreateWindowExW(0, L"User32TestHooks", L"caret one", WS_OVERLAPPEDWINDOW, 0, 0,
                                  200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND other = CreateWindowExW(0, L"User32TestHooks", L"caret two", WS_OVERLAPPEDWINDOW, 0, 0,
                                 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    POINT p;
    CHECK(window != NULL && other != NULL);

    /* Before the thread has a caret. */
    p.x = -1;
    p.y = -1;
    SetLastError(0);
    CHECK(GetCaretPos(&p));
    CHECK(p.x == 0 && p.y == 0);
    SetLastError(0);
    CHECK(!SetCaretPos(5, 6) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!ShowCaret(window) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!HideCaret(window) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!DestroyCaret() && GetLastError() == ERROR_ACCESS_DENIED);

    /* One of its own: created at the origin, and moved. */
    CHECK(CreateCaret(window, NULL, 2, 16));
    CHECK(GetCaretPos(&p) && p.x == 0 && p.y == 0);
    CHECK(SetCaretPos(5, 6));
    CHECK(GetCaretPos(&p) && p.x == 5 && p.y == 6);

    /* Showing and hiding: the owner's calls are taken, NULL means the
     * window that owns it, and a window that does not own the caret
     * cannot show it -- Windows fails that one without touching the last
     * error, so only the answer is asserted. */
    CHECK(ShowCaret(window));
    CHECK(ShowCaret(window));
    CHECK(HideCaret(window));
    CHECK(HideCaret(NULL));
    CHECK(!ShowCaret(other));
    CHECK(ShowCaret(NULL));

    /* Another window's caret takes it over, and keeps where it was. */
    CHECK(CreateCaret(other, NULL, 3, 17));
    CHECK(GetCaretPos(&p) && p.x == 5 && p.y == 6);
    CHECK(SetCaretPos(7, 8));
    CHECK(GetCaretPos(&p) && p.x == 7 && p.y == 8);

    /* Destroyed: the position is still answered for, and nothing moves
     * it any more. */
    CHECK(DestroyCaret());
    CHECK(GetCaretPos(&p) && p.x == 7 && p.y == 8);
    SetLastError(0);
    CHECK(!SetCaretPos(9, 10) && GetLastError() == ERROR_ACCESS_DENIED);

    /* A window that is none, nowhere to put the position, and a caret of
     * no size (which is allowed, and keeps the position). */
    SetLastError(0);
    CHECK(!CreateCaret(NULL, NULL, 2, 16));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(!CreateCaret((HWND)0x1234, NULL, 2, 16));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(!GetCaretPos(NULL));
    CHECK(GetLastError() == ERROR_NOACCESS);
    CHECK(CreateCaret(window, NULL, 0, 0));
    CHECK(GetCaretPos(&p) && p.x == 7 && p.y == 8);
    CHECK(DestroyCaret());

    /* The blink time, which has been answered all along. */
    CHECK(GetCaretBlinkTime() == 530);

    CHECK(DestroyWindow(window));
    CHECK(DestroyWindow(other));
}

/* What a program asks about a window, the input queue's state, a format
 * name in ANSI, a key translated to ANSI, and the touch call a program
 * with no touch screen makes. All of it measured on Windows first; the
 * values that are this machine's own (a border's thickness, a class
 * atom) are asserted as relations, not as numbers. These names were
 * among the 28 that Office's DLLs delay-load and gala exported nothing
 * for, which is an 0xc06d007f the first time one is reached. */
static void window_information(void) {
    HWND window = CreateWindowExW(0, L"User32TestHooks", L"info", WS_OVERLAPPEDWINDOW, 10, 20,
                                  300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    WINDOWINFO wi;
    WCHAR name[64];
    UINT n;
    CHECK(window != NULL);

    /* GetWindowInfo: the frame in one answer. */
    memset(&wi, 0, sizeof wi);
    wi.cbSize = sizeof wi;
    SetLastError(0);
    CHECK(GetWindowInfo(window, &wi));
    CHECK(GetLastError() == 0);
    {
        RECT wr, cr;
        POINT origin;
        CHECK(GetWindowRect(window, &wr));
        CHECK(wi.rcWindow.left == wr.left && wi.rcWindow.top == wr.top
              && wi.rcWindow.right == wr.right && wi.rcWindow.bottom == wr.bottom);
        CHECK(GetClientRect(window, &cr));
        origin.x = 0;
        origin.y = 0;
        CHECK(ClientToScreen(window, &origin));
        /* The client rectangle is in screen coordinates, and inside the
         * window's own. */
        CHECK(wi.rcClient.left == origin.x && wi.rcClient.top == origin.y);
        CHECK(wi.rcClient.right - wi.rcClient.left == cr.right - cr.left);
        CHECK(wi.rcClient.bottom - wi.rcClient.top == cr.bottom - cr.top);
        CHECK(wi.rcClient.left >= wi.rcWindow.left && wi.rcClient.top >= wi.rcWindow.top
              && wi.rcClient.right <= wi.rcWindow.right
              && wi.rcClient.bottom <= wi.rcWindow.bottom);
    }
    CHECK(wi.dwStyle == (DWORD)GetWindowLongW(window, GWL_STYLE));
    CHECK(wi.dwExStyle == (DWORD)GetWindowLongW(window, GWL_EXSTYLE));
    /* The border's thickness is the same both ways, and the caption is
     * not part of it (the client area starts lower than it is wide). */
    CHECK(wi.cxWindowBorders == wi.cyWindowBorders);
    CHECK(wi.cxWindowBorders > 0);
    CHECK(wi.atomWindowType != 0);
    CHECK(wi.wCreatorVersion == 0x0500);
    CHECK(wi.dwWindowStatus == 0 || wi.dwWindowStatus == WS_ACTIVECAPTION);

    /* A cbSize that is not the structure's size: Windows answers anyway
     * and leaves ERROR_INVALID_PARAMETER behind. */
    memset(&wi, 0, sizeof wi);
    wi.cbSize = 4;
    SetLastError(0);
    CHECK(GetWindowInfo(window, &wi));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetWindowInfo(NULL, &wi));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* RealGetWindowClassW: the class the window was made with. */
    name[0] = 0;
    SetLastError(0);
    n = RealGetWindowClassW(window, name, 64);
    CHECK(n == wcslen(L"User32TestHooks"));
    CHECK(wcscmp(name, L"User32TestHooks") == 0);
    {
        WCHAR other[64];
        other[0] = 0;
        CHECK(GetClassNameW(window, other, 64) == (int)n);
        CHECK(wcscmp(other, name) == 0);
    }
    name[0] = 0;
    n = RealGetWindowClassW(window, name, 3);
    CHECK(n == 2 && wcslen(name) == 2);
    SetLastError(0);
    CHECK(RealGetWindowClassW(NULL, name, 64) == 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* ShowWindowAsync: posted, so the window has not changed when it
     * answers. */
    CHECK(!IsWindowVisible(window));
    SetLastError(0);
    CHECK(ShowWindowAsync(window, SW_SHOW));
    CHECK(!IsWindowVisible(window));
    CHECK(ShowWindowAsync(window, SW_SHOW));
    SetLastError(0);
    CHECK(!ShowWindowAsync(NULL, SW_SHOW));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    {
        /* Pumping is what applies it. */
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        CHECK(IsWindowVisible(window));
    }

    /* OpenIcon: TRUE either way, and an iconic window is restored. */
    SetLastError(0);
    CHECK(OpenIcon(window));
    CHECK(!IsIconic(window));
    ShowWindow(window, SW_MINIMIZE);
    CHECK(OpenIcon(window));
    CHECK(!IsIconic(window));
    SetLastError(0);
    CHECK(!OpenIcon(NULL));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* ArrangeIconicWindows: no iconic children, so nothing arranged. */
    SetLastError(0);
    CHECK(ArrangeIconicWindows(window) == 0);
    CHECK(GetLastError() == 0);
    SetLastError(0);
    CHECK(ArrangeIconicWindows(NULL) == 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* The input queue: nothing of ours is in it. */
    {
        INPUT_MESSAGE_SOURCE src;
        memset(&src, 0xcd, sizeof src);
        SetLastError(0);
        CHECK(GetCurrentInputMessageSource(&src));
        CHECK(GetLastError() == 0);
        CHECK(src.deviceType == IMDT_UNAVAILABLE);
        CHECK(src.originId == IMO_UNAVAILABLE);
        SetLastError(0);
        CHECK(!GetInputState());
        CHECK(GetLastError() == 0);
        /* A posted message is not input. */
        CHECK(PostMessageW(window, WM_USER + 9, 0, 0));
        CHECK(!GetInputState());
        {
            MSG m;
            CHECK(GetMessageW(&m, window, 0, 0) == 1 && m.message == WM_USER + 9);
        }
    }

    /* A clipboard format's name in ANSI. */
    {
        char ansi[64];
        UINT fmt = RegisterClipboardFormatW(L"User32TestFormatA");
        int got;
        CHECK(fmt >= 0xc000);
        ansi[0] = 0;
        SetLastError(0);
        got = GetClipboardFormatNameA(fmt, ansi, 64);
        CHECK(got == (int)strlen("User32TestFormatA"));
        CHECK(strcmp(ansi, "User32TestFormatA") == 0);
        ansi[0] = 0;
        got = GetClipboardFormatNameA(fmt, ansi, 5);
        CHECK(got == 4 && strlen(ansi) == 4);
        SetLastError(0);
        got = GetClipboardFormatNameA(CF_TEXT, ansi, 64);
        CHECK(got == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* A key translated to ANSI, which is ToUnicodeEx narrowed. */
    {
        BYTE state[256];
        WORD out[2];
        int got;
        memset(state, 0, sizeof state);
        out[0] = 0;
        got = ToAscii('A', MapVirtualKeyW('A', MAPVK_VK_TO_VSC), state, out, 0);
        CHECK(got == 1 && out[0] == 'a');
        state[VK_SHIFT] = 0x80;
        out[0] = 0;
        got = ToAscii('A', MapVirtualKeyW('A', MAPVK_VK_TO_VSC), state, out, 0);
        CHECK(got == 1 && out[0] == 'A');
        memset(state, 0, sizeof state);
        out[0] = 0;
        got = ToAsciiEx('B', MapVirtualKeyW('B', MAPVK_VK_TO_VSC), state, out, 0,
                        GetKeyboardLayout(0));
        CHECK(got == 1 && out[0] == 'b');
        /* A key that is no character at all. */
        out[0] = 0;
        CHECK(ToAscii(VK_SHIFT, MapVirtualKeyW(VK_SHIFT, MAPVK_VK_TO_VSC), state, out, 0) == 0);
        CHECK(ToAscii(VK_F1, MapVirtualKeyW(VK_F1, MAPVK_VK_TO_VSC), state, out, 0) == 0);
    }

    /* Touch, which a machine without a touch screen refuses. */
    {
        POINTER_TOUCH_INFO ti;
        memset(&ti, 0, sizeof ti);
        SetLastError(0);
        CHECK(!GetPointerTouchInfo(1, &ti));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!GetPointerTouchInfo(1, NULL));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    }

    CHECK(DestroyWindow(window));
}

int main(void) {
    style_bits();
    print_window();
    dpi_hosting();
    bitmaps();
    wnet();
    item_ids();
    file_info();
    clipboard_formats();
    hooks();
    posted_order();
    redraw();
    unknown_class();
    classes();
    effects();
    dialog_units();
    deferred();
    positions();
    tiny_windows();
    custom_frame();
    activation();
    timers();
    menu_bar();
    menu_bar_info();
    scintilla_imports();
    imm_association();
    mesa_imports();
    monitors();
    menus();
    children();
    icons();
    caret();
    window_information();
    HWND zw = CreateWindowExW(0, L"User32TestHooks", L"zoom", WS_OVERLAPPEDWINDOW, 30, 40, 300, 200, NULL, NULL,
                              GetModuleHandleW(NULL), NULL);
    RECT wa, zr;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    SendMessageW(zw, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
    CHECK(IsZoomed(zw) && (GetWindowLongW(zw, GWL_STYLE) & WS_MAXIMIZE));
    CHECK(GetWindowRect(zw, &zr) && zr.left == wa.left && zr.top == wa.top && zr.right == wa.right
          && zr.bottom == wa.bottom);
    SendMessageW(zw, WM_SYSCOMMAND, SC_RESTORE, 0);
    CHECK(!IsZoomed(zw) && GetWindowRect(zw, &zr) && zr.left == 30 && zr.top == 40 && zr.right == 330);
    SendMessageW(zw, WM_SYSCOMMAND, SC_CLOSE, 0);
    CHECK(!IsWindow(zw));
    RECT ra, rb, rc;
    CHECK(SetRect(&ra, 0, 0, 10, 10) && SetRect(&rb, 5, 5, 15, 15) && !IsRectEmpty(&ra));
    CHECK(IntersectRect(&rc, &ra, &rb) && rc.left == 5 && rc.right == 10);
    SetRect(&rb, 20, 20, 30, 30);
    CHECK(!IntersectRect(&rc, &ra, &rb) && IsRectEmpty(&rc) && rc.left == 0 && rc.right == 0);
    CHECK(UnionRect(&rc, &ra, &rb) && rc.left == 0 && rc.right == 30 && rc.bottom == 30);
    CHECK(InflateRect(&ra, 2, 3) && ra.left == -2 && ra.bottom == 13 && OffsetRect(&ra, 2, 3) && ra.left == 0);
    POINT in = {0, 0}, edge = {14, 5};
    CHECK(PtInRect(&ra, in) && !PtInRect(&ra, edge) && EqualRect(&ra, &ra));
    SetRect(&ra, 0, 0, 10, 10);
    SetRect(&rb, -1, -1, 11, 4);
    CHECK(SubtractRect(&rc, &ra, &rb) && rc.top == 4 && rc.bottom == 10 && rc.left == 0);
    SetRect(&rb, 2, 2, 4, 4);
    CHECK(SubtractRect(&rc, &ra, &rb) && EqualRect(&rc, &ra));
    CHECK(SetRectEmpty(&ra) && IsRectEmpty(&ra));
    ACCEL keys[2] = {{FVIRTKEY | FCONTROL, 'O', 100}, {FVIRTKEY, VK_F5, 101}};
    HACCEL acc = CreateAcceleratorTableW(keys, 2);
    CHECK(acc != NULL && CopyAcceleratorTableW(acc, NULL, 0) == 2);
    ACCEL back[2];
    CHECK(CopyAcceleratorTableW(acc, back, 2) == 2 && back[1].key == VK_F5 && back[1].cmd == 101);
    HWND aw = CreateWindowExW(0, L"User32TestHooks", L"accel", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL,
                              GetModuleHandleW(NULL), NULL);
    MSG key = {aw, WM_KEYDOWN, VK_F5, 0};
    CHECK(TranslateAcceleratorW(aw, acc, &key) && last_command == MAKEWPARAM(101, 1));
    MSG ctrl_o = {aw, WM_KEYDOWN, 'O', 0};
    CHECK(!TranslateAcceleratorW(aw, acc, &ctrl_o));
    CHECK(DestroyAcceleratorTable(acc));
    DestroyWindow(aw);
    CHECK(VkKeyScanW(L'a') == 'A' && VkKeyScanW(L'A') == 0x141 && VkKeyScanW(L'!') == 0x131);
    CHECK(VkKeyScanW(L' ') == 0x20 && VkKeyScanW(L';') == 0xba && VkKeyScanW(0x263a) == -1);
    CHECK(MapVirtualKeyW('A', MAPVK_VK_TO_VSC) == 0x1e && MapVirtualKeyW(0x1e, MAPVK_VSC_TO_VK) == 'A');
    CHECK(MapVirtualKeyW('A', MAPVK_VK_TO_CHAR) == 'A' && MapVirtualKeyW(VK_OEM_1, MAPVK_VK_TO_CHAR) == ';');
    /* The US layout, loaded by its KLID, is the thread's; ToUnicode
     * translates with the given key state. */
    HKL us = LoadKeyboardLayoutW(L"00000409", 0);
    CHECK(us != NULL && us == GetKeyboardLayout(0));
    BYTE kbstate[256] = { 0 };
    WCHAR typed[4] = { 0 };
    CHECK(ToUnicode('A', 0x1e, kbstate, typed, 4, 0) == 1 && typed[0] == L'a');
    CHECK(ToUnicode(VK_SPACE, 0x39, kbstate, typed, 4, 0) == 1 && typed[0] == L' ');
    CHECK(ToUnicode(VK_RETURN, 0x1c, kbstate, typed, 4, 0) == 1 && typed[0] == L'\r');
    CHECK(ToUnicode(VK_LEFT, 0x4b, kbstate, typed, 4, 0) == 0);
    kbstate[VK_SHIFT] = 0x80;
    CHECK(ToUnicode('A', 0x1e, kbstate, typed, 4, 0) == 1 && typed[0] == L'A');
    CHECK(ToUnicode('1', 0x02, kbstate, typed, 4, 0) == 1 && typed[0] == L'!');
    CHECK(ToUnicodeEx(VK_OEM_1, 0x27, kbstate, typed, 4, 0, us) == 1 && typed[0] == L':');
    kbstate[VK_SHIFT] = 0;
    kbstate[VK_CONTROL] = 0x80;
    CHECK(ToUnicode('C', 0x2e, kbstate, typed, 4, 0) == 1 && typed[0] == 3);
    CHECK(!IsAppThemed() && !IsThemeActive());
    HWND tw = CreateWindowExW(0, L"User32TestHooks", L"themes", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL,
                              GetModuleHandleW(NULL), NULL);
    CHECK(OpenThemeData(tw, L"BUTTON") == NULL && SetWindowTheme(tw, L"", L"") == S_OK);
    CHECK(GetThemeSysColor(NULL, COLOR_WINDOW) == GetSysColor(COLOR_WINDOW));
    DestroyWindow(tw);
    NONCLIENTMETRICSW ncm = {0};
    ncm.cbSize = sizeof ncm;
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0));
    CHECK(ncm.iCaptionHeight == GetSystemMetrics(SM_CYCAPTION) && ncm.lfMessageFont.lfHeight < 0);
    CHECK(ncm.lfMessageFont.lfFaceName[0] != 0 && ncm.lfMenuFont.lfHeight != 0);
    ncm.cbSize = 7;
    CHECK(!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 7, &ncm, 0));
    RECT work;
    CHECK(SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0));
    CHECK(work.left == 0 && work.top == 0 && work.right == GetSystemMetrics(SM_CXSCREEN)
          && work.bottom <= GetSystemMetrics(SM_CYSCREEN) && work.bottom > 0);
    LOGFONTW icon;
    CHECK(SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof icon, &icon, 0) && icon.lfHeight != 0);
    HIGHCONTRASTW hc = {sizeof hc};
    CHECK(SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof hc, &hc, 0) && !(hc.dwFlags & HCF_HIGHCONTRASTON));
    UINT lines = 0;
    CHECK(SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0) && lines == 3);
    UINT a = RegisterWindowMessageW(L"GalaTestMessage"), b = RegisterWindowMessageW(L"galatestmessage");
    CHECK(a >= 0xC000 && a <= 0xFFFF && a == b && RegisterWindowMessageW(L"Other") != a);
    ole();
    CHECK(SetCurrentProcessExplicitAppUserModelID(L"Gala.Test") == S_OK);
    CHECK(SetThreadLocale(0x0407) && GetThreadLocale() == 0x0407);
    CHECK(!SetThreadLocale(0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetThreadLocale(0x0409) && GetThreadLocale() == 0x0409);
    SECURITY_DESCRIPTOR sd;
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED));
    CHECK(GetSecurityDescriptorControl(&sd, &control, &revision) && (control & SE_DACL_PROTECTED));
    CHECK(!SetSecurityDescriptorControl(&sd, SE_DACL_PRESENT, SE_DACL_PRESENT)
          && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetSecurityDescriptorSacl(&sd, TRUE, NULL, FALSE));
    CHECK(GetSecurityDescriptorControl(&sd, &control, &revision) && (control & SE_SACL_PRESENT));
    BYTE world[SECURITY_MAX_SID_SIZE];
    DWORD world_size = sizeof world;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, world, &world_size));
    CHECK(SetSecurityDescriptorGroup(&sd, world, TRUE));
    PSID group = NULL;
    BOOL group_defaulted = FALSE;
    CHECK(GetSecurityDescriptorGroup(&sd, &group, &group_defaulted) && group == world && group_defaulted);
    winsta();
    printf("user32_test: ok\n");
    return 0;
}
