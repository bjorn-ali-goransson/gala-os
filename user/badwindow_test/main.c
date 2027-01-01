/* What user32's functions answer for a window that is none (one that has
 * been destroyed, or that a job's limits keep from the caller): each
 * fails and says so, with ERROR_INVALID_WINDOW_HANDLE but for a few. The
 * expected values are Windows 11's, the odd ones too: SetWindowText and
 * InvalidateRect return TRUE and set the error all the same. Then for
 * NULL, for a window without the property, the item or the caret asked
 * for, and for the desktop's window. Last, FindWindow and FindWindowEx:
 * what they find, and that finding nothing is no error.
 *
 * Prints every call that differs, then "badwindow_test: ok (N calls)" or
 * how many differ, which is the exit code. build.sh builds it with mingw,
 * for x86 too (wow64_badwindow_test). */
#define UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>

#ifndef NAME
#define NAME "badwindow_test"
#endif

/* The error a call leaves: none (what was there before), or that there is
 * no such window. */
#define KEPT 0xdead
#define NONE ERROR_INVALID_WINDOW_HANDLE

static int calls, differ;

static BOOL CALLBACK each(HWND w, LPARAM l) {
    (void)w;
    (void)l;
    return TRUE;
}

static void is(const char *call, long long got, DWORD error, long long want, DWORD want_error) {
    calls++;
    if (got == want && error == want_error) return;
    differ++;
    printf(NAME ": %s: %lld (error %lu), not %lld (error %lu)\n", call, got, error, want, want_error);
}

#define IS(call, want, want_error)                                                                 \
    do {                                                                                           \
        SetLastError(KEPT);                                                                        \
        const long long got = (LONG_PTR)(call);                                                    \
        const DWORD error = GetLastError();                                                        \
        is(#call, got, error, want, want_error);                                                   \
    } while (0)

/* FindWindow and FindWindowEx, `gone` being a window there was. The ASCII
 * letters of a class or a title match in either case, every other character
 * exactly; the search goes from the highest window down. */
static void searches(HWND gone) {
    WNDCLASSW class = {.lpfnWndProc = DefWindowProcW,
                       .hInstance = GetModuleHandleW(NULL),
                       .lpszClassName = L"Gala_Find_\u00c4"};
    const LPCWSTR atom = MAKEINTATOM(RegisterClassW(&class));
    HWND a = CreateWindowExW(0, class.lpszClassName, L"Some Title \u00c4", WS_POPUP, 0, 0, 9, 9, NULL, NULL,
                             NULL, NULL);
    HWND b = CreateWindowExW(0, class.lpszClassName, L"some title \u00e4", WS_POPUP, 0, 0, 9, 9, NULL, NULL,
                             NULL, NULL);
    HWND c = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 9, 9, a, NULL, NULL, NULL);
    HWND e = CreateWindowExW(0, L"STATIC", L"e", WS_CHILD, 0, 0, 9, 9, a, NULL, NULL, NULL);
    IS(a && b && c && e, 1, KEPT);
    IS(FindWindowW(L"Gala_Find_\u00c4", NULL) == b, 1, KEPT);
    IS(FindWindowW(L"gALA_fIND_\u00c4", NULL) == b, 1, KEPT);
    IS(FindWindowW(L"gala_find_\u00e4", NULL), 0, KEPT);
    IS(FindWindowW(NULL, L"Some Title \u00c4") == a, 1, KEPT);
    IS(FindWindowW(NULL, L"SOME TITLE \u00c4") == a, 1, KEPT);
    IS(FindWindowW(NULL, L"Some Title \u00e4") == b, 1, KEPT);
    IS(FindWindowW(atom, NULL) == b, 1, KEPT);
    IS(FindWindowW(atom, L"some title \u00c4") == a, 1, KEPT);
    IS(FindWindowW(MAKEINTATOM(0xfff0), NULL), 0, KEPT);
    IS(FindWindowW(L"gala_find_none", NULL), 0, KEPT);
    IS(FindWindowW(class.lpszClassName, L"no such title"), 0, KEPT);
    IS(FindWindowW(class.lpszClassName, L""), 0, KEPT);
    IS(FindWindowW(L"", NULL), 0, ERROR_INVALID_NAME);
    IS(FindWindowW(NULL, NULL) != NULL, 1, KEPT);
    IS(FindWindowExW(NULL, b, class.lpszClassName, NULL) == a, 1, KEPT);
    IS(FindWindowExW(GetDesktopWindow(), b, class.lpszClassName, NULL) == a, 1, KEPT);
    IS(FindWindowExW(NULL, a, class.lpszClassName, NULL), 0, KEPT);
    IS(FindWindowExW(NULL, c, class.lpszClassName, NULL), 0, KEPT);
    IS(FindWindowExW(NULL, gone, class.lpszClassName, NULL), 0, NONE);
    IS(FindWindowExW(gone, NULL, NULL, NULL), 0, NONE);
    IS(FindWindowExW(HWND_MESSAGE, NULL, class.lpszClassName, NULL), 0, KEPT);
    IS(FindWindowExW(a, NULL, NULL, NULL) == c, 1, KEPT);
    IS(FindWindowExW(a, c, NULL, NULL) == e, 1, KEPT);
    IS(FindWindowExW(a, e, NULL, NULL), 0, KEPT);
    IS(FindWindowExW(a, NULL, L"static", L"E") == e, 1, KEPT);
    IS(FindWindowExW(a, b, NULL, NULL), 0, KEPT);
    DestroyWindow(a);
    DestroyWindow(b);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    /* A window there was. */
    HWND gone = CreateWindowExW(0, L"STATIC", L"gone", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL);
    if (!gone || !IsWindow(gone) || !DestroyWindow(gone)) {
        printf(NAME ": no window to begin with: %lu\n", GetLastError());
        return 1;
    }
    RECT r;
    POINT pt = {0, 0};
    WCHAR text[64];
    WINDOWPLACEMENT wp = {.length = sizeof wp};
    PAINTSTRUCT ps = {0};
    SCROLLINFO si = {.cbSize = sizeof si, .fMask = SIF_ALL, .nMax = 10, .nPage = 1, .nPos = 1};
    MSG msg = {.hwnd = gone};
    WINDOWINFO wi = {.cbSize = sizeof wi};
    DWORD d;
    DWORD_PTR dp;
    BOOL b;
    FLASHWINFO fi = {.cbSize = sizeof fi, .hwnd = gone, .dwFlags = FLASHW_STOP};
    TRACKMOUSEEVENT tm = {.cbSize = sizeof tm, .dwFlags = TME_LEAVE, .hwndTrack = gone};
    BYTE by;
    COLORREF cr;
    int a1, a2;
    HRGN rgn = CreateRectRgn(0, 0, 1, 1);

    IS(IsWindow(gone), 0, KEPT);
    IS(IsWindowVisible(gone), 0, NONE);
    IS(IsWindowEnabled(gone), 0, NONE);
    IS(IsWindowUnicode(gone), 0, NONE);
    IS(IsIconic(gone), 0, NONE);
    IS(IsZoomed(gone), 0, NONE);
    IS(GetWindowRect(gone, &r), 0, NONE);
    IS(GetClientRect(gone, &r), 0, NONE);
    IS(ClientToScreen(gone, &pt), 0, NONE);
    IS(ScreenToClient(gone, &pt), 0, NONE);
    IS(MapWindowPoints(gone, NULL, &pt, 1), 0, NONE);
    IS(MapWindowPoints(NULL, gone, &pt, 1), 0, NONE);
    IS(GetParent(gone), 0, NONE);
    IS(GetAncestor(gone, GA_ROOT), 0, NONE);
    IS(GetWindow(gone, GW_OWNER), 0, NONE);
    IS(GetTopWindow(gone), 0, NONE);
    IS(IsChild(gone, gone), 0, NONE);
    IS(GetWindowThreadProcessId(gone, &d), 0, NONE);
    IS(GetWindowTextW(gone, text, 64), 0, NONE);
    IS(GetWindowTextLengthW(gone), 0, NONE);
    IS(SetWindowTextW(gone, L"x"), 1, NONE);
    IS(GetClassNameW(gone, text, 64), 0, NONE);
    IS(GetWindowLongW(gone, GWL_STYLE), 0, NONE);
    IS(GetWindowLongPtrW(gone, GWLP_USERDATA), 0, NONE);
    IS(SetWindowLongW(gone, GWL_STYLE, 0), 0, NONE);
    IS(SetWindowLongPtrW(gone, GWLP_USERDATA, 0), 0, NONE);
    IS(GetClassLongW(gone, GCL_STYLE), 0, NONE);
    IS(SetClassLongW(gone, GCL_STYLE, 0), 0, NONE);
    IS(GetWindowPlacement(gone, &wp), 0, NONE);
    IS(SetWindowPlacement(gone, &wp), 0, NONE);
    IS(ShowWindow(gone, SW_HIDE), 0, NONE);
    IS(ShowWindowAsync(gone, SW_HIDE), 0, NONE);
    IS(MoveWindow(gone, 0, 0, 1, 1, FALSE), 0, NONE);
    IS(SetWindowPos(gone, 0, 0, 0, 1, 1, SWP_NOACTIVATE), 0, NONE);
    IS(BringWindowToTop(gone), 0, NONE);
    IS(SetForegroundWindow(gone), 0, NONE);
    IS(SetActiveWindow(gone), 0, NONE);
    IS(SetFocus(gone), 0, NONE);
    IS(EnableWindow(gone, TRUE), 0, NONE);
    IS(DestroyWindow(gone), 0, NONE);
    IS(OpenIcon(gone), 0, NONE);
    IS(UpdateWindow(gone), 0, NONE);
    IS(InvalidateRect(gone, NULL, FALSE), 1, NONE);
    IS(ValidateRect(gone, NULL), 0, NONE);
    IS(InvalidateRgn(gone, NULL, FALSE), 0, NONE);
    IS(RedrawWindow(gone, NULL, NULL, RDW_VALIDATE), 0, NONE);
    IS(GetUpdateRect(gone, &r, FALSE), 0, NONE);
    IS(GetUpdateRgn(gone, rgn, FALSE), 0, NONE);
    IS(GetDC(gone), 0, NONE);
    IS(GetWindowDC(gone), 0, NONE);
    IS(BeginPaint(gone, &ps), 0, NONE);
    IS(EndPaint(gone, &ps), 0, NONE);
    IS(SendMessageW(gone, WM_NULL, 0, 0), 0, NONE);
    IS(PostMessageW(gone, WM_NULL, 0, 0), 0, NONE);
    IS(SendNotifyMessageW(gone, WM_NULL, 0, 0), 0, NONE);
    IS(SendMessageTimeoutW(gone, WM_NULL, 0, 0, SMTO_NORMAL, 100, &dp), 0, NONE);
    IS(SendMessageCallbackW(gone, WM_NULL, 0, 0, NULL, 0), 0, NONE);
    IS(SetTimer(gone, 1, 1000, NULL), 0, NONE);
    IS(KillTimer(gone, 1), 0, NONE);
    IS(SetPropW(gone, L"x", (HANDLE)1), 0, NONE);
    IS(GetPropW(gone, L"x"), 0, NONE);
    IS(RemovePropW(gone, L"x"), 0, ERROR_FILE_NOT_FOUND);
    IS(GetScrollInfo(gone, SB_VERT, &si), 0, NONE);
    IS(SetScrollInfo(gone, SB_VERT, &si, FALSE), 0, NONE);
    IS(GetScrollPos(gone, SB_VERT), 0, NONE);
    IS(SetScrollPos(gone, SB_VERT, 1, FALSE), 0, NONE);
    IS(GetScrollRange(gone, SB_VERT, &a1, &a2), 0, NONE);
    IS(SetScrollRange(gone, SB_VERT, 0, 9, FALSE), 0, NONE);
    IS(ShowScrollBar(gone, SB_VERT, FALSE), 0, NONE);
    IS(EnableScrollBar(gone, SB_VERT, 0), 0, NONE);
    IS(ScrollWindowEx(gone, 1, 1, NULL, NULL, NULL, NULL, 0), 0, NONE);
    IS(ScrollWindow(gone, 1, 1, NULL, NULL), 0, NONE);
    IS(GetMenu(gone), 0, NONE);
    IS(SetMenu(gone, NULL), 0, NONE);
    IS(GetSystemMenu(gone, FALSE), 0, NONE);
    IS(DrawMenuBar(gone), 0, NONE);
    IS(SetCapture(gone), 0, NONE);
    IS(SetParent(gone, NULL), 0, NONE);
    IS(GetDlgItem(gone, 1), 0, NONE);
    IS(GetDlgCtrlID(gone), 0, NONE);
    IS(GetDlgItemTextW(gone, 1, text, 64), 0, NONE);
    IS(SetDlgItemTextW(gone, 1, L"x"), 0, NONE);
    IS(GetDlgItemInt(gone, 1, &b, FALSE), 0, NONE);
    IS(SetDlgItemInt(gone, 1, 1, FALSE), 0, NONE);
    IS(CheckDlgButton(gone, 1, 0), 0, NONE);
    IS(IsDlgButtonChecked(gone, 1), 0, NONE);
    IS(SendDlgItemMessageW(gone, 1, WM_NULL, 0, 0), 0, NONE);
    IS(EndDialog(gone, 0), 0, NONE);
    IS(GetNextDlgTabItem(gone, NULL, FALSE), 0, NONE);
    IS(GetNextDlgGroupItem(gone, NULL, FALSE), 0, NONE);
    IS(IsDialogMessageW(gone, &msg), 0, KEPT);
    IS(MapDialogRect(gone, &r), 0, NONE);
    IS(DefWindowProcW(gone, WM_NULL, 0, 0), 0, NONE);
    IS(FlashWindow(gone, FALSE), 0, ERROR_INVALID_PARAMETER);
    IS(FlashWindowEx(&fi), 0, ERROR_INVALID_PARAMETER);
    IS(SetLayeredWindowAttributes(gone, 0, 0, LWA_ALPHA), 0, NONE);
    IS(GetLayeredWindowAttributes(gone, &cr, &by, &d), 0, NONE);
    IS(UpdateLayeredWindow(gone, NULL, NULL, NULL, NULL, NULL, 0, NULL, ULW_ALPHA), 0, NONE);
    IS(SetWindowRgn(gone, NULL, FALSE), 0, NONE);
    IS(GetWindowRgn(gone, rgn), 0, NONE);
    IS(GetWindowRgnBox(gone, &r), 0, NONE);
    IS(TrackMouseEvent(&tm), 0, NONE);
    IS(RegisterTouchWindow(gone, 0), 0, NONE);
    IS(RegisterHotKey(gone, 1, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_F24), 0, NONE);
    IS(UnregisterHotKey(gone, 1), 0, NONE);
    IS(MonitorFromWindow(gone, MONITOR_DEFAULTTONULL), 0, NONE);
    IS(MonitorFromWindow(gone, MONITOR_DEFAULTTOPRIMARY) != NULL, 0, NONE);
    IS(GetDpiForWindow(gone), 0, ERROR_INVALID_PARAMETER);
    IS(GetWindowInfo(gone, &wi), 0, NONE);
    IS(GetLastActivePopup(gone), 0, NONE);
    IS(AnimateWindow(gone, 1, AW_HIDE), 0, KEPT);
    IS(OpenClipboard(gone), 0, NONE);
    IS(AddClipboardFormatListener(gone), 0, NONE);
    IS(CreateCaret(gone, NULL, 1, 1), 0, NONE);
    IS(HideCaret(gone), 0, NONE);
    IS(ShowCaret(gone), 0, NONE);
    IS(EnumChildWindows(gone, NULL, 0), 0, NONE);
    IS(FindWindowExW(gone, NULL, L"x", NULL), 0, NONE);
    IS(ArrangeIconicWindows(gone), 0, NONE);
    IS(GetWindowContextHelpId(gone), 0, NONE);
    IS(SetWindowContextHelpId(gone, 1), 0, NONE);
    IS(PrintWindow(gone, NULL, 0), 0, NONE);
    IS(GetWindowDisplayAffinity(gone, &d), 0, NONE);
    IS(SetWindowDisplayAffinity(gone, 0), 0, NONE);
    IS(IsTouchWindow(gone, NULL), 0, NONE);
    IS(ChangeWindowMessageFilterEx(gone, WM_USER, MSGFLT_ALLOW, NULL), 0, NONE);
    IS(RealChildWindowFromPoint(gone, pt) != NULL, 0, NONE);
    IS(RealGetWindowClassW(gone, text, 64), 0, NONE);

    /* No window named. */
    HWND null = NULL;
    IS(IsWindow(null), 0, KEPT);
    IS(IsWindowVisible(null), 0, NONE);
    IS(GetWindowRect(null, &r), 0, NONE);
    IS(GetClientRect(null, &r), 0, NONE);
    IS(ClientToScreen(null, &pt), 0, NONE);
    IS(GetParent(null), 0, NONE);
    IS(GetAncestor(null, GA_ROOT), 0, NONE);
    IS(GetWindow(null, GW_OWNER), 0, NONE);
    IS(GetWindow(null, GW_CHILD), 0, NONE);
    IS(IsChild(null, null), 0, NONE);
    IS(GetWindowTextW(null, text, 64), 0, NONE);
    IS(SetWindowTextW(null, L"x"), 1, NONE);
    IS(GetWindowLongW(null, GWL_STYLE), 0, NONE);
    IS(GetPropW(null, L"x"), 0, NONE);
    IS(SetPropW(null, L"x", (HANDLE)1), 0, NONE);
    IS(GetMenu(null), 0, NONE);
    IS(GetSystemMenu(null, FALSE), 0, NONE);
    IS(DrawMenuBar(null), 0, NONE);
    IS(GetDlgItem(null, 1), 0, NONE);
    IS(GetDlgCtrlID(null), 0, NONE);
    IS(EnableWindow(null, TRUE), 0, NONE);
    IS(UpdateWindow(null), 0, NONE);
    IS(GetUpdateRect(null, &r, FALSE), 0, NONE);
    IS(MonitorFromWindow(null, MONITOR_DEFAULTTONULL), 0, KEPT);
    IS(MonitorFromWindow(null, MONITOR_DEFAULTTOPRIMARY) != NULL, 1, KEPT);
    IS(SetCapture(null), 0, KEPT);
    IS(SetForegroundWindow(null), 0, NONE);
    IS(GetDpiForWindow(null), 0, ERROR_INVALID_PARAMETER);
    IS(FlashWindow(null, FALSE), 0, ERROR_INVALID_PARAMETER);
    IS(EnumChildWindows(null, each, 0), 1, KEPT);
    IS(GetWindowDisplayAffinity(null, &d), 0, NONE);
    IS(IsTouchWindow(null, NULL), 0, NONE);
    IS(BeginPaint(null, &ps), 0, NONE);
    IS(EndPaint(null, &ps), 0, NONE);
    IS(MapDialogRect(null, &r), 0, NONE);
    msg.hwnd = NULL;
    IS(IsDialogMessageW(null, &msg), 0, KEPT);
    IS(HideCaret(null), 0, ERROR_ACCESS_DENIED);
    IS(ShowWindow(null, SW_HIDE), 0, NONE);
    IS(DestroyWindow(null), 0, NONE);
    IS(RedrawWindow(null, NULL, NULL, RDW_VALIDATE), 1, KEPT);
    IS(DefWindowProcW(null, WM_NULL, 0, 0), 0, NONE);
    IS(SendMessageW(null, WM_NULL, 0, 0), 0, NONE);
    IS(PostMessageW(null, WM_NULL, 0, 0), 1, KEPT);
    IS(GetWindowThreadProcessId(null, &d), 0, NONE);
    IS(GetClassNameW(null, text, 64), 0, NONE);

    /* A window there is, without what is asked for. */
    HWND mine = CreateWindowExW(0, L"STATIC", L"mine", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL);
    IS(IsWindowVisible(mine), 0, KEPT);
    IS(IsWindowEnabled(mine), 1, KEPT);
    IS(IsWindowUnicode(mine), 1, KEPT);
    IS(IsIconic(mine), 0, KEPT);
    IS(IsZoomed(mine), 0, KEPT);
    IS(GetParent(mine), 0, KEPT);
    IS(GetWindow(mine, GW_OWNER), 0, KEPT);
    IS(GetWindow(mine, GW_CHILD), 0, KEPT);
    IS(GetTopWindow(mine), 0, KEPT);
    IS(IsChild(mine, mine), 0, KEPT);
    IS(GetWindowTextLengthW(mine), 4, KEPT);
    IS(GetMenu(mine), 0, KEPT);
    IS(GetDlgCtrlID(mine), 0, KEPT);
    IS(GetWindowRgn(mine, rgn), 0, KEPT);
    IS(GetWindowContextHelpId(mine), 0, KEPT);
    IS(IsTouchWindow(mine, NULL), 0, KEPT);
    IS(EnumChildWindows(mine, each, 0), 0, KEPT);
    IS(GetUpdateRect(mine, &r, FALSE), 0, KEPT);
    IS(FlashWindow(mine, FALSE), 0, KEPT);
    IS(GetPropW(mine, L"x"), 0, ERROR_FILE_NOT_FOUND);
    IS(RemovePropW(mine, L"x"), 0, ERROR_FILE_NOT_FOUND);
    IS(SetPropW(mine, L"x", (HANDLE)7), 1, KEPT);
    IS(GetPropW(mine, L"X"), 7, KEPT);
    IS(RemovePropW(mine, L"x"), 7, KEPT);
    IS(GetPropW(mine, L"x"), 0, ERROR_FILE_NOT_FOUND);
    IS(GetDlgItem(mine, 1), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(SendDlgItemMessageW(mine, 1, WM_NULL, 0, 0), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(SetDlgItemTextW(mine, 1, L"x"), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(CheckDlgButton(mine, 1, 0), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(IsDlgButtonChecked(mine, 1), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(GetDlgItemInt(mine, 1, NULL, FALSE), 0, ERROR_CONTROL_ID_NOT_FOUND);
    IS(MapDialogRect(mine, &r), 0, ERROR_WINDOW_NOT_DIALOG);
    IS(EndDialog(mine, 0), 0, ERROR_WINDOW_NOT_DIALOG);
    IS(HideCaret(mine), 0, ERROR_ACCESS_DENIED);
    IS(ShowCaret(mine), 0, ERROR_ACCESS_DENIED);
    IS(InvalidateRect(mine, NULL, FALSE), 1, KEPT);
    IS(InvalidateRgn(mine, NULL, FALSE), 1, KEPT);
    IS(ValidateRect(mine, NULL), 1, KEPT);
    IS(EnableWindow(mine, TRUE), 0, KEPT);
    IS(SetWindowLongPtrW(mine, GWLP_USERDATA, 0), 0, KEPT);
    IS(SetWindowTextW(mine, L"x"), 1, KEPT);
    DestroyWindow(mine);

    /* The desktop's window. */
    HWND desktop = GetDesktopWindow();
    IS(IsWindow(desktop), 1, KEPT);
    IS(IsWindowVisible(desktop), 1, KEPT);
    IS(IsWindowEnabled(desktop), 1, KEPT);
    IS(IsWindowUnicode(desktop), 1, KEPT);
    IS(IsIconic(desktop), 0, KEPT);
    IS(IsZoomed(desktop), 0, KEPT);
    IS(GetClientRect(desktop, &r), 1, KEPT);
    IS(r.left | r.top, 0, KEPT);
    IS(r.right == GetSystemMetrics(SM_CXSCREEN), 1, KEPT);
    IS(r.bottom == GetSystemMetrics(SM_CYSCREEN), 1, KEPT);
    pt.x = pt.y = 5;
    IS(ClientToScreen(desktop, &pt), 1, KEPT);
    IS(ScreenToClient(desktop, &pt), 1, KEPT);
    IS(MapWindowPoints(desktop, NULL, &pt, 1), 0, KEPT);
    IS(pt.x == 5 && pt.y == 5, 1, KEPT);
    IS(GetParent(desktop), 0, KEPT);
    IS(GetAncestor(desktop, GA_ROOT), 0, KEPT);
    IS(GetWindow(desktop, GW_OWNER), 0, KEPT);
    IS(GetWindow(desktop, GW_HWNDNEXT), 0, KEPT);
    IS(IsChild(desktop, desktop), 0, KEPT);
    IS(GetWindowTextLengthW(desktop), 0, KEPT);
    IS(GetWindowTextW(desktop, text, 64), 0, KEPT);
    IS(GetClassNameW(desktop, text, 64), 6, KEPT);
    IS(wcscmp(text, L"#32769"), 0, KEPT);
    IS(GetMenu(desktop), 0, KEPT);
    IS(GetDlgCtrlID(desktop), 0, KEPT);
    IS(GetPropW(desktop, L"x"), 0, ERROR_FILE_NOT_FOUND);
    IS(GetWindowDisplayAffinity(desktop, &d), 0, ERROR_INVALID_PARAMETER);
    IS(GetDpiForWindow(desktop) != 0, 1, KEPT);
    HDC screen = GetDC(desktop);
    IS(screen != NULL, 1, KEPT);
    IS(ReleaseDC(desktop, screen), 1, KEPT);

    searches(gone);

    if (differ) printf(NAME ": %d of %d calls differ\n", differ, calls);
    else printf(NAME ": ok (%d calls)\n", calls);
    return differ;
}
