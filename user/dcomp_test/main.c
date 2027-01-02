/* What Chromium's GPU process shows its pictures with when there is no
 * GPU (ARCHITECTURE "DirectComposition"): a software Direct3D 11 device's
 * textures, a DXGI swap chain for composition, a DirectComposition tree,
 * and a child window that the browser's process takes into its own window.
 * Every expected answer is Windows 11's. Where Windows' device (feature
 * level 11.0) and gala's (9.1) may differ, the test asks nothing.
 *
 * The program runs itself a second time as the "GPU process"; the first
 * one asks it for each step with a sent message.
 *
 * dcomp_screen_test is the same source with visible windows: it shows a
 * state after another, each until a key, and the scenario checks the
 * screen. */
#define COBJMACROS
#define INITGUID
#include <d3d11.h>
#include <dxgi1_2.h>
#include <stdarg.h>
#include <stdio.h>
#include <windows.h>

static const GUID IID_DCompDevice = {
    0xc37ea93a, 0xe7aa, 0x450d, {0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3}};

static int checks, differ;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got != want) {
        differ++;
        printf(NAME ": %s: %llx, Windows %llx\n", what, got, want);
        fflush(stdout);
    }
}

static void hr(const char *what, HRESULT got, unsigned want) {
    is(what, (unsigned)got, want);
}

/* ---- Direct3D 11 and DXGI ---- */

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static IDXGIFactory2 *factory;
static ID3D11Texture2D *back; /* to read pixels back through */

#define RES(t) ((ID3D11Resource *)(t))

static HRESULT texture(UINT w, UINT usage, UINT bind, UINT cpu, const void *init,
                       ID3D11Texture2D **out) {
    D3D11_TEXTURE2D_DESC d = {w,     16,   1,   1, DXGI_FORMAT_B8G8R8A8_UNORM, {1, 0},
                              usage, bind, cpu, 0};
    D3D11_SUBRESOURCE_DATA s = {init, w * 4, 0};
    ID3D11Texture2D *t = 0;
    HRESULT r = ID3D11Device_CreateTexture2D(dev, &d, init ? &s : 0, &t);
    if (out) *out = t;
    else if (t) ID3D11Texture2D_Release(t);
    return r;
}

static DWORD at(ID3D11Texture2D *t, int x, int y) {
    D3D11_MAPPED_SUBRESOURCE m;
    ID3D11DeviceContext_CopyResource(ctx, RES(back), RES(t));
    if (ID3D11DeviceContext_Map(ctx, RES(back), 0, D3D11_MAP_READ, 0, &m)) return 0xbad;
    DWORD v = ((DWORD *)((char *)m.pData + y * m.RowPitch))[x];
    ID3D11DeviceContext_Unmap(ctx, RES(back), 0);
    return v;
}

static void device(void) {
    D3D_FEATURE_LEVEL level = 0;
    ID3D11Device *d2 = 0;
    ID3D11DeviceContext *c2 = 0;
    hr("CreateDXGIFactory1(2)", CreateDXGIFactory1(&IID_IDXGIFactory2, (void **)&factory), 0);
#define CREATE(type, sdk, d, l, c) D3D11CreateDevice(0, type, 0, 1, 0, 0, sdk, d, l, c)
    hr("another SDK", CREATE(D3D_DRIVER_TYPE_WARP, 6, &dev, &level, 0), 0x80070057);
    hr("no outputs", CREATE(D3D_DRIVER_TYPE_WARP, 7, 0, 0, 0), 1);
    hr("no adapter", CREATE(D3D_DRIVER_TYPE_UNKNOWN, 7, &dev, &level, 0), 0x80070057);
    hr("WARP", CREATE(D3D_DRIVER_TYPE_WARP, 7, &dev, &level, &ctx), 0);
    if (!dev || !ctx) return;
    is("a level", level >= D3D_FEATURE_LEVEL_9_1, 1);
    is("GetFeatureLevel", ID3D11Device_GetFeatureLevel(dev), level);
    is("GetCreationFlags", ID3D11Device_GetCreationFlags(dev), 1);
    hr("GetDeviceRemovedReason", ID3D11Device_GetDeviceRemovedReason(dev), 0);
    ID3D11Device_GetImmediateContext(dev, &c2);
    is("one context", c2 == ctx, 1);
    ID3D11DeviceContext_GetDevice(ctx, &d2);
    is("its device", d2 == dev, 1);
    is("GetType", ID3D11DeviceContext_GetType(ctx), 0);
    ID3D11DeviceContext_Release(c2);
    ID3D11Device_Release(d2);
}

static void textures(void) {
    DWORD px[256];
    ID3D11Texture2D *st, *de;
    D3D11_MAPPED_SUBRESOURCE m = {0};
    for (int i = 0; i < 256; i++) px[i] = i;
    hr("texture of no width", texture(0, 0, 8, 0, 0, 0), 0x80070057);
    hr("staging, bound", texture(16, 3, 8, 0x30000, 0, 0), 0x80070057);
    hr("staging, no CPU", texture(16, 3, 0, 0, 0, 0), 0x80070057);
    hr("default", texture(16, 0, 0, 0, 0, 0), 0);
    hr("dynamic", texture(16, 2, 8, 0x10000, 0, 0), 0);
    hr("dynamic, read", texture(16, 2, 8, 0x30000, 0, 0), 0x80070057);
    hr("immutable, empty", texture(16, 1, 8, 0, 0, 0), 0x80070057);
    hr("immutable", texture(16, 1, 8, 0, px, 0), 0);
    hr("staging", texture(16, 3, 0, 0x30000, px, &st), 0);
    hr("target", texture(16, 0, 0x28, 0, 0, &de), 0);
    hr("staging, read", texture(16, 3, 0, 0x20000, 0, &back), 0);
    if (!st || !de || !back) return;
#define MAP(t, sub, kind, out) ID3D11DeviceContext_Map(ctx, RES(t), sub, kind, 0, out)
    hr("Map", MAP(st, 0, D3D11_MAP_READ_WRITE, &m), 0);
    is("RowPitch", m.RowPitch, 64);
    is("DepthPitch", m.DepthPitch, 1024);
    is("mapped", ((DWORD *)m.pData)[17], 17);
    ID3D11DeviceContext_Unmap(ctx, RES(st), 0);
    hr("Map subresource 1", MAP(st, 1, D3D11_MAP_READ, &m), 0x80070057);
    hr("Map, discard", MAP(st, 0, D3D11_MAP_WRITE_DISCARD, &m), 0x80070057);
    hr("Map a default one", MAP(de, 0, D3D11_MAP_READ, &m), 0x80070057);
    hr("Map to write", MAP(back, 0, D3D11_MAP_WRITE, &m), 0x80070057);
    hr("Map to nowhere", MAP(st, 0, D3D11_MAP_READ, 0), 0x80070057);
    is("a new texture", at(de, 3, 3), 0);
    D3D11_BOX b = {2, 2, 0, 6, 6, 1}, none = {5, 5, 0, 5, 9, 1};
    ID3D11DeviceContext_CopySubresourceRegion(ctx, RES(de), 0, 4, 4, 0, RES(st), 0, &b);
    is("copied", at(de, 4, 4), 34);
    is("copied, last", at(de, 7, 7), 85);
    is("beside it", at(de, 8, 8), 0);
    ID3D11DeviceContext_CopySubresourceRegion(ctx, RES(de), 0, 4, 4, 0, RES(st), 0, &none);
    is("an empty box", at(de, 4, 4), 34);
    ID3D11DeviceContext_UpdateSubresource(ctx, RES(de), 0, &b, px, 64, 0);
    is("UpdateSubresource", at(de, 3, 3), 17);
    ID3D11RenderTargetView *view = 0;
    hr("CreateRenderTargetView", ID3D11Device_CreateRenderTargetView(dev, RES(de), 0, &view), 0);
    FLOAT colour[4] = {1, 0.5f, 0.25f, 1};
    if (view) {
        ID3D11DeviceContext_ClearRenderTargetView(ctx, view, colour);
        is("cleared", at(de, 9, 9), 0xffff8040);
        ID3D11RenderTargetView_Release(view);
    }
    ID3D11Texture2D_Release(st);
    ID3D11Texture2D_Release(de);
}

static HRESULT chain(UINT w, UINT h, UINT format, UINT count, UINT scaling, UINT effect, UINT alpha,
                     IDXGISwapChain1 **out) {
    DXGI_SWAP_CHAIN_DESC1 d = {w,     h,       format, 0,     {1, 0}, 0,
                               count, scaling, effect, alpha, 0};
    IDXGISwapChain1 *s = 0;
    HRESULT r =
        IDXGIFactory2_CreateSwapChainForComposition(factory, (IUnknown *)dev, &d, 0, &s);
    if (out) *out = s;
    else if (s) IDXGISwapChain1_Release(s);
    return r;
}

static void fill(IDXGISwapChain1 *s, DWORD colour, const D3D11_BOX *box) {
    static DWORD px[256];
    ID3D11Texture2D *b = 0;
    for (int i = 0; i < 256; i++) px[i] = colour;
    IDXGISwapChain1_GetBuffer(s, 0, &IID_ID3D11Texture2D, (void **)&b);
    if (!b) return;
    ID3D11DeviceContext_UpdateSubresource(ctx, RES(b), 0, box, px, 64, 0);
    ID3D11Texture2D_Release(b);
}

static void buffers(const char *what, IDXGISwapChain1 *s, DWORD a, DWORD a5, DWORD b, DWORD b5) {
    DWORD want[2][2] = {{a, a5}, {b, b5}};
    for (int i = 0; i < 2; i++) {
        ID3D11Texture2D *t = 0;
        hr(what, IDXGISwapChain1_GetBuffer(s, i, &IID_ID3D11Texture2D, (void **)&t), 0);
        if (!t) continue;
        is(what, at(t, 0, 0), want[i][0]);
        is(what, at(t, 5, 5), want[i][1]);
        ID3D11Texture2D_Release(t);
    }
}

static void chains(void) {
    static const struct {
        const char *what;
        UINT w, format, count, scaling, effect, alpha, want;
    } k[] = {
        {"one buffer", 16, 87, 1, 0, 3, 1, 0x887a0001},
        {"17 buffers", 16, 87, 17, 0, 3, 1, 0x887a0001},
        {"scaling none", 16, 87, 2, 1, 3, 1, 0},
        {"scaling aspect", 16, 87, 2, 2, 3, 1, 0x887a0001},
        {"discard", 16, 87, 2, 0, 0, 1, 0x887a0001},
        {"sequential", 16, 87, 2, 0, 1, 1, 0x887a0001},
        {"flip discard", 16, 87, 2, 0, 4, 1, 0},
        {"alpha unspecified", 16, 87, 2, 0, 3, 0, 0},
        {"alpha straight", 16, 87, 2, 0, 3, 2, 0x887a0001},
        {"alpha ignored", 16, 87, 2, 0, 3, 3, 0},
        {"no width", 0, 87, 2, 0, 3, 1, 0x887a0001},
        {"R8G8B8A8", 16, 28, 2, 0, 3, 1, 0},
        {"R8", 16, 61, 2, 0, 3, 1, 0x887a0001},
        {"B8G8R8X8", 16, 88, 2, 0, 3, 1, 0x887a0001},
    };
    for (unsigned i = 0; i < sizeof k / sizeof *k; i++)
        hr(k[i].what, chain(k[i].w, 16, k[i].format, k[i].count, k[i].scaling, k[i].effect,
                            k[i].alpha, 0), k[i].want);
    IDXGISwapChain1 *s = 0;
    hr("a swap chain", chain(16, 16, 87, 2, 0, 3, 1, &s), 0);
    if (!s) return;
    DXGI_SWAP_CHAIN_DESC1 d1 = {0};
    DXGI_SWAP_CHAIN_DESC d = {0};
    hr("GetDesc1", IDXGISwapChain1_GetDesc1(s, &d1), 0);
    is("its width", d1.Width, 16);
    is("its buffers", d1.BufferCount, 2);
    is("its alpha", d1.AlphaMode, 1);
    hr("GetDesc", IDXGISwapChain1_GetDesc(s, &d), 0);
    is("windowed", d.Windowed, 1);
    is("no window", (INT_PTR)d.OutputWindow, 0);
    HWND hw = (HWND)5;
    BOOL full = 5;
    IDXGIOutput *output = 0;
    UINT n = 9;
    hr("GetHwnd", IDXGISwapChain1_GetHwnd(s, &hw), 0x887a0001);
    hr("GetFullscreenState", IDXGISwapChain1_GetFullscreenState(s, &full, &output), 0);
    is("not full screen", full, 0);
    hr("SetFullscreenState", IDXGISwapChain1_SetFullscreenState(s, TRUE, 0), 0x887a0001);
    hr("GetContainingOutput", IDXGISwapChain1_GetContainingOutput(s, &output), 0x887a0004);
    ID3D11Texture2D *a = 0, *b = 0, *c = 0;
    hr("GetBuffer", IDXGISwapChain1_GetBuffer(s, 0, &IID_ID3D11Texture2D, (void **)&a), 0);
    hr("GetBuffer again", IDXGISwapChain1_GetBuffer(s, 0, &IID_ID3D11Texture2D, (void **)&b), 0);
    hr("GetBuffer 2", IDXGISwapChain1_GetBuffer(s, 2, &IID_ID3D11Texture2D, (void **)&c),
       0x887a0001);
    is("one texture", a == b, 1);
    hr("ResizeBuffers, held", IDXGISwapChain1_ResizeBuffers(s, 2, 16, 16, 87, 0), 0x887a0001);
    if (a) ID3D11Texture2D_Release(a);
    if (b) ID3D11Texture2D_Release(b);

    /* The buffers go round; what a dirty rectangle leaves out is the
     * picture before. */
    fill(s, 0xff111111, 0);
    hr("Present, test", IDXGISwapChain1_Present(s, 0, DXGI_PRESENT_TEST), 0);
    hr("Present", IDXGISwapChain1_Present(s, 0, 0), 0);
    buffers("first", s, 0, 0, 0xff111111, 0xff111111);
    fill(s, 0xff222222, 0);
    hr("Present 2", IDXGISwapChain1_Present(s, 0, 0), 0);
    buffers("second", s, 0xff111111, 0xff111111, 0xff222222, 0xff222222);
    RECT r = {4, 4, 8, 8}, outside = {4, 4, 20, 20}, empty = {4, 4, 4, 4};
    D3D11_BOX box = {4, 4, 0, 8, 8, 1};
    DXGI_PRESENT_PARAMETERS p = {1, &r, 0, 0};
    fill(s, 0xff333333, &box);
    hr("Present1", IDXGISwapChain1_Present1(s, 0, 0, &p), 0);
    buffers("third", s, 0xff222222, 0xff222222, 0xff222222, 0xff333333);
    fill(s, 0xff444444, &box);
    hr("Present1 again", IDXGISwapChain1_Present1(s, 0, 0, &p), 0);
    buffers("fourth", s, 0xff222222, 0xff333333, 0xff222222, 0xff444444);
    p.pDirtyRects = &outside;
    hr("dirty outside", IDXGISwapChain1_Present1(s, 0, 0, &p), 0x887a0001);
    p.pDirtyRects = &empty;
    hr("dirty nothing", IDXGISwapChain1_Present1(s, 0, 0, &p), 0x887a0001);
    hr("interval 5", IDXGISwapChain1_Present(s, 5, 0), 0x887a0001);
    hr("GetLastPresentCount", IDXGISwapChain1_GetLastPresentCount(s, &n), 0);
    is("presents", n, 4);
    hr("ResizeBuffers", IDXGISwapChain1_ResizeBuffers(s, 2, 32, 24, 87, 0), 0);
    IDXGISwapChain1_GetDesc1(s, &d1);
    is("the new width", d1.Width, 32);
    is("the new height", d1.Height, 24);
    hr("ResizeBuffers to a window", IDXGISwapChain1_ResizeBuffers(s, 0, 0, 0, 0, 0), 0x80070057);
    IDXGISwapChain1_Release(s);
}

/* ---- DirectComposition ---- */

#define SLOT(o, i) (((void ***)(o))[0][i])
static HRESULT call0(void *o, int i) { return ((HRESULT(WINAPI *)(void *))SLOT(o, i))(o); }
static HRESULT call1(void *o, int i, void *a) {
    return ((HRESULT(WINAPI *)(void *, void *))SLOT(o, i))(o, a);
}
static HRESULT place(void *o, int i, float v) {
    return ((HRESULT(WINAPI *)(void *, float))SLOT(o, i))(o, v);
}
static HRESULT add(void *o, void *child, BOOL above, void *beside) {
    return ((HRESULT(WINAPI *)(void *, void *, BOOL, void *))SLOT(o, 16))(o, child, above, beside);
}
static HRESULT target(void *dc, HWND w, BOOL top, void **out) {
    return ((HRESULT(WINAPI *)(void *, HWND, BOOL, void **))SLOT(dc, 6))(dc, w, top, out);
}
enum { COMMIT = 3, WAIT = 4, VISUAL = 7, STATE = 26, ROOT = 3, X = 4, Y = 6, CONTENT = 15,
       REMOVE = 17 };

typedef HRESULT(WINAPI *CreateDevice)(void *, REFIID, void **);

static void *composition(void) {
    static CreateDevice create;
    void *dc = 0;
    if (!create)
        create = (CreateDevice)(INT_PTR)GetProcAddress(LoadLibraryA("dcomp.dll"),
                                                       "DCompositionCreateDevice");
    is("dcomp.dll", create != 0, 1);
    if (create) hr("DCompositionCreateDevice", create(0, &IID_DCompDevice, &dc), 0);
    if (dc) hr("another interface", create(0, &IID_IDXGIFactory2, (void **)&(void *){0}),
               0x80004002);
    return dc;
}

static void trees(void) {
    void *dc = composition(), *t = 0, *t2 = 0, *v = 0, *v2 = 0;
    IDXGISwapChain1 *s = 0;
    if (!dc) return;
    chain(16, 16, 87, 2, 0, 3, 1, &s);
    HWND w = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 64, 64, 0, 0, 0, 0);
    hr("target of no window", target(dc, 0, TRUE, &t), 0x80070057);
    hr("target of a bad window", target(dc, (HWND)0x7ff4, TRUE, &t), 0x80070057);
    hr("target of the desktop", target(dc, GetDesktopWindow(), TRUE, &t), 0x80070057);
    hr("target, no output", target(dc, w, TRUE, 0), 0x80070057);
    hr("target", target(dc, w, TRUE, &t), 0);
    hr("target again", target(dc, w, TRUE, &t2), 0x88980800);
    hr("target below", target(dc, w, FALSE, &t2), 0);
    hr("CreateVisual", call1(dc, VISUAL, &v), 0);
    hr("CreateVisual 2", call1(dc, VISUAL, &v2), 0);
    if (!t || !t2 || !v || !v2) return;
    hr("SetRoot", call1(t, ROOT, v), 0);
    hr("SetRoot again", call1(t, ROOT, v), 0);
    hr("one root of two", call1(t2, ROOT, v), 0x80070057);
    hr("SetRoot(NULL)", call1(t2, ROOT, 0), 0);
    hr("SetContent", call1(v, CONTENT, s), 0);
    hr("SetContent(NULL)", call1(v, CONTENT, 0), 0);
    hr("SetContent(device)", call1(v, CONTENT, dev), 0x80070057);
    hr("SetContent back", call1(v, CONTENT, s), 0);
    hr("AddVisual", add(v, v2, TRUE, 0), 0);
    hr("AddVisual again", add(v, v2, TRUE, 0), 0x80070057);
    hr("SetOffsetX", place(v, X, 3), 0);
    hr("SetOffsetY", place(v, Y, 3), 0);
    hr("RemoveVisual", call1(v, REMOVE, v2), 0);
    hr("RemoveVisual again", call1(v, REMOVE, v2), 0x80070057);
    hr("Commit", call0(dc, COMMIT), 0);
    hr("WaitForCommitCompletion", call0(dc, WAIT), 0);
    BOOL ok = 5;
    hr("CheckDeviceState", call1(dc, STATE, &ok), 0);
    is("a good device", ok, 1);
    fill(s, 0xff111111, 0);
    hr("Present, composed", IDXGISwapChain1_Present(s, 0, 0), 0);
    DestroyWindow(w);
    hr("target of a gone window", target(dc, w, TRUE, &v2), 0x80070057);
    hr("Commit, window gone", call0(dc, COMMIT), 0);
    IUnknown_Release((IUnknown *)t);
    IUnknown_Release((IUnknown *)t2);
    IUnknown_Release((IUnknown *)v);
    IUnknown_Release((IUnknown *)dc);
    IDXGISwapChain1_Release(s);
}

/* ---- The two processes ---- */

static HWND top, own, child, popup; /* the browser's two, the GPU process' two */
static char said[256];              /* the messages `child` got */
static int wait_key;

enum { HELLO = WM_APP, GPU_STEP, KEY };
enum { ADOPTED, RESIZED, PARENT_MOVED, MOVED, HIDDEN, BACK, DESTROYED, SHOW, PAINT_PART, QUIT };

static void rect_is(const char *what, HWND w, int x, int y, int cx, int cy) {
    RECT r = {0};
    is(what, GetWindowRect(w, &r), 1);
    is(what, r.left, x);
    is(what, r.top, y);
    is(what, r.right - r.left, cx);
    is(what, r.bottom - r.top, cy);
}

static void got(const char *what, const char *want) {
    checks++;
    if (strcmp(said, want)) {
        differ++;
        printf(NAME ": %s: messages%s, Windows%s\n", what, said, want);
        fflush(stdout);
    }
    said[0] = 0;
}

#define GPU_RESIZE \
    (SWP_NOACTIVATE | SWP_NOCOPYBITS | SWP_NOMOVE | SWP_NOOWNERZORDER | SWP_NOREDRAW | \
     SWP_NOSENDCHANGING | SWP_NOZORDER)

static IDXGISwapChain1 *shown;

static void fill_part(DWORD colour, int x, int y, int w, int h) {
    ID3D11Texture2D *b = 0;
    D3D11_BOX box = {x, y, 0, x + w, y + h, 1};
    DWORD *px = HeapAlloc(GetProcessHeap(), 0, w * h * 4);
    for (int i = 0; i < w * h; i++) px[i] = colour;
    IDXGISwapChain1_GetBuffer(shown, 0, &IID_ID3D11Texture2D, (void **)&b);
    ID3D11DeviceContext_UpdateSubresource(ctx, RES(b), 0, &box, px, w * 4, 0);
    ID3D11Texture2D_Release(b);
    HeapFree(GetProcessHeap(), 0, px);
}

/* A step of the GPU process: how many checks differ there so far. */
static int gpu(int step, HWND parent) {
    POINT p = {0, 0};
    RECT c;
    ClientToScreen(parent, &p);
    switch (step) {
    case ADOPTED:
        got("adopted", " 18:0 46 22 47 3 18:1");
        is("the parent is theirs", GetParent(child) == parent, 1);
        is("the root is theirs", GetAncestor(child, GA_ROOT) == parent, 1);
        is("IsChild", IsChild(parent, child), 1);
        is("the style", (DWORD)GetWindowLongW(child, GWL_STYLE), 0x58000000);
        is("the extended style", (DWORD)GetWindowLongW(child, GWL_EXSTYLE), 0x280024);
        rect_is("in its new parent", child, p.x, p.y, 1, 1);
        break;
    case RESIZED:
        said[0] = 0;
        is("resized", SetWindowPos(child, 0, 0, 0, 200, 100, GPU_RESIZE), 1);
        rect_is("the new size", child, p.x, p.y, 200, 100);
        is("GetClientRect", GetClientRect(child, &c), 1);
        is("client width", c.right, 200);
        said[0] = 0;
        break;
    case PARENT_MOVED:
        got("the parent moved", "");
        rect_is("moved along", child, p.x, p.y, 200, 100);
        break;
    case MOVED:
        rect_is("moved by its parent", child, p.x + 5, p.y + 6, 200, 100);
        said[0] = 0;
        break;
    case HIDDEN:
        is("hidden", (GetWindowLongW(child, GWL_STYLE) & WS_VISIBLE) != 0, 0);
        said[0] = 0;
        break;
    case BACK:
        got("back, hidden", " 46 22 47 3");
        is("the parent is ours", GetParent(child) == popup, 1);
        break;
    case DESTROYED:
        is("gone with its parent", IsWindow(child), 0);
        is("ours is there", IsWindow(popup), 1);
        is("destroyed", strstr(said, " 2 82") != 0, 1);
        is("SetWindowPos of a gone window", SetWindowPos(child, 0, 0, 0, 9, 9, GPU_RESIZE), 0);
        break;
    case SHOW: { /* the picture: left half red, right half red that half shows through */
        void *dc = composition(), *t = 0, *v = 0;
        if (!dc) break;
        SetWindowPos(child, 0, 0, 0, 200, 100, GPU_RESIZE);
        hr("shown: target", target(dc, child, TRUE, &t), 0);
        hr("shown: visual", call1(dc, VISUAL, &v), 0);
        hr("shown: chain", chain(200, 100, 87, 2, 0, 3, 1, &shown), 0);
        call1(t, ROOT, v);
        call1(v, CONTENT, shown);
        hr("shown: commit", call0(dc, COMMIT), 0);
        fill_part(0xffff0000, 0, 0, 100, 100);
        fill_part(0x80800000, 100, 0, 100, 100);
        hr("shown: present", IDXGISwapChain1_Present(shown, 0, 0), 0);
        break;
    }
    case PAINT_PART: {
        RECT r = {10, 10, 50, 50};
        DXGI_PRESENT_PARAMETERS part = {1, &r, 0, 0};
        fill_part(0xff00ff00, 10, 10, 40, 40);
        hr("shown: part", IDXGISwapChain1_Present1(shown, 0, 0, &part), 0);
        break;
    }
    case QUIT:
        PostQuitMessage(0);
        break;
    }
    fflush(stdout);
    return differ;
}

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == GPU_STEP) return gpu((int)w, (HWND)l);
    if (m == HELLO) {
        child = (HWND)w;
        popup = (HWND)l;
        return 1;
    }
    if (m == WM_KEYDOWN) wait_key = 0;
#ifdef SCREEN
    if (m == WM_LBUTTONDOWN && h == top) {
        printf(NAME ": clicked what is behind\n");
        fflush(stdout);
    }
#endif
    if (m == WM_PAINT && h == top) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        HBRUSH b = CreateSolidBrush(RGB(0, 0, 255));
        FillRect(dc, &ps.rcPaint, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    if (h == child && popup && m < WM_APP && m != WM_GETICON && m != WM_NCHITTEST) {
        size_t n = strlen(said);
        if (m == WM_SHOWWINDOW) snprintf(said + n, sizeof said - n, " %x:%d", m, (int)w);
        else snprintf(said + n, sizeof said - n, " %x", m);
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump(void) {
    MSG m;
    while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}

static int gpu_process(HWND browser) {
    device();
    if (!dev || !ctx) return 1;
    textures();
    chains();
    trees();
    popup = CreateWindowExW(WS_EX_TOOLWINDOW, L"dcomp", L"", WS_POPUP, 0, 0, 0, 0, 0, 0, 0, 0);
    EnableWindow(popup, FALSE);
    child = CreateWindowExW(
        WS_EX_NOPARENTNOTIFY | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOREDIRECTIONBITMAP,
        L"dcomp", L"", WS_CHILD | WS_DISABLED | WS_VISIBLE, 0, 0, 1, 1, popup, 0, 0, 0);
    is("a layered child", child != 0, 1);
    said[0] = 0;
    SendMessageW(browser, HELLO, (WPARAM)child, (LPARAM)popup);
    MSG m;
    while (GetMessageW(&m, 0, 0, 0) > 0) DispatchMessageW(&m);
    printf(NAME ": GPU process: %d checks, %d differ\n", checks, differ);
    fflush(stdout);
    return differ != 0;
}

static void step(int n) {
    /* What was posted or sent to the other thread is done first. */
    SendMessageW(popup, WM_NULL, 0, 0);
    SendMessageW(popup, GPU_STEP, n, (LPARAM)top);
    pump();
}

static void adopt(void) {
    HWND was = GetParent(child);
    is("the child's parent", was == popup, 1);
    is("SetParent", SetParent(child, top) == was, 1);
    is("a child of ours", GetParent(child) == top, 1);
    is("on top", GetWindow(top, GW_CHILD) == child, 1);
    is("then our own", GetWindow(child, GW_HWNDNEXT) == own, 1);
    step(ADOPTED);
    is("to the bottom",
       SetWindowPos(child, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), 1);
    is("ours on top", GetWindow(top, GW_CHILD) == own, 1);
    is("theirs below", GetWindow(own, GW_HWNDNEXT) == child, 1);
}

#ifndef SCREEN
static void windows(void) {
    POINT p = {0, 0};
    adopt();
    step(RESIZED);
    SetWindowPos(top, 0, 200, 150, 500, 400, SWP_NOZORDER | SWP_NOACTIVATE);
    step(PARENT_MOVED);
    is("moving theirs", SetWindowPos(child, 0, 5, 6, 0, 0,
                                     SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE), 1);
    step(MOVED);
    ClientToScreen(top, &p);
    rect_is("seen by us", child, p.x + 5, p.y + 6, 200, 100);
    POINT q = {0, 0};
    MapWindowPoints(child, top, &q, 1);
    is("MapWindowPoints x", q.x, 5);
    is("MapWindowPoints y", q.y, 6);
    is("hiding theirs", ShowWindow(child, SW_HIDE) != 0, 1);
    step(HIDDEN);
    is("SetParent back", SetParent(child, popup) == top, 1);
    step(BACK);
    is("into a child", SetParent(child, own) == popup, 1);
    is("its root", GetAncestor(child, GA_ROOT) == top, 1);
    is("destroying theirs", DestroyWindow(child), 0);
    is("destroying ours", DestroyWindow(top), 1);
    is("theirs with it", IsWindow(child), 0);
    step(DESTROYED);
}
#else
/* ---- Windows something shows through, over `top` (blue) ---- */

static LRESULT CALLBACK lying_over(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_PAINT) { /* the left half in the colour that is the key below */
        PAINTSTRUCT ps;
        RECT r = {0, 0, 50, 100};
        HDC dc = BeginPaint(h, &ps);
        HBRUSH b = CreateSolidBrush(RGB(255, 0, 255));
        FillRect(dc, &r, b);
        DeleteObject(b);
        r.left = 50, r.right = 100;
        FillRect(dc, &r, GetStockObject(WHITE_BRUSH));
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_LBUTTONDOWN) {
        printf(NAME ": clicked the picture\n");
        fflush(stdout);
    }
    return DefWindowProcW(h, m, w, l);
}

static HWND over(DWORD ex, int x) {
    HWND h = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | ex, L"over", L"", WS_POPUP, x,
                             160, 100, 100, 0, 0, 0, 0);
    is("a window to see through", h != 0, 1);
    return h;
}

/* A menu as Chromium's: no picture of its own, whatever it paints, and a
 * DirectComposition tree: left half red, the right half's upper half see-through,
 * its lower not there. */
static void composed(void) {
    HWND h = over(WS_EX_NOREDIRECTIONBITMAP, 310);
    void *dc, *t = 0, *v = 0;
    device();
    if (!dev || !ctx || !(dc = composition())) return;
    hr("over: target", target(dc, h, TRUE, &t), 0);
    hr("over: visual", call1(dc, VISUAL, &v), 0);
    hr("over: chain", chain(100, 100, 87, 2, 0, 3, 1, &shown), 0);
    call1(t, ROOT, v);
    call1(v, CONTENT, shown);
    hr("over: commit", call0(dc, COMMIT), 0);
    fill_part(0, 0, 0, 100, 100);
    fill_part(0xffff0000, 0, 0, 50, 100);
    fill_part(0x80800000, 50, 0, 50, 50);
    hr("over: present", IDXGISwapChain1_Present(shown, 0, 0), 0);
    ShowWindow(h, SW_SHOWNOACTIVATE);
    UpdateWindow(h);
}

/* UpdateLayeredWindow's picture: left half yellow, the right half's upper half
 * see-through green, its lower not there. */
static void layered(void) {
    HWND h = over(WS_EX_LAYERED, 420);
    BITMAPINFO bi = {{sizeof(BITMAPINFOHEADER), 100, -100, 1, 32, BI_RGB, 0, 0, 0, 0, 0}, {{0}}};
    DWORD *px = 0;
    HDC dc = CreateCompatibleDC(0);
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, 0, 0);
    SelectObject(dc, b);
    for (int i = 0; i < 100 * 100; i++)
        px[i] = i % 100 < 50 ? 0xffffff00 : i < 50 * 100 ? 0x80008000 : 0;
    SIZE s = {100, 100};
    POINT p = {0, 0};
    BLENDFUNCTION f = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    is("UpdateLayeredWindow", UpdateLayeredWindow(h, 0, 0, &s, dc, &p, 0, &f, ULW_ALPHA), 1);
    ShowWindow(h, SW_SHOWNOACTIVATE);
}

/* A painted window, half faded, without its left half. */
static HWND faded(void) {
    HWND h = over(WS_EX_LAYERED, 530);
    is("SetLayeredWindowAttributes",
       SetLayeredWindowAttributes(h, RGB(255, 0, 255), 128, LWA_ALPHA | LWA_COLORKEY), 1);
    ShowWindow(h, SW_SHOWNOACTIVATE);
    UpdateWindow(h);
    return h;
}

/* Says that `what` is on the screen and waits for a key. */
static void look(const char *what) {
    MSG m;
    printf(NAME ": shown: %s\n", what);
    fflush(stdout);
    for (wait_key = 1; wait_key && GetMessageW(&m, 0, 0, 0) > 0;) DispatchMessageW(&m);
}

static void screen(void) {
    ShowWindow(top, SW_SHOW);
    SetForegroundWindow(top);
    SetWindowPos(top, 0, 200, 150, 400, 300, SWP_NOZORDER);
    UpdateWindow(top);
    adopt();
    SetWindowPos(child, 0, 20, 30, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    SendMessageW(popup, GPU_STEP, SHOW, (LPARAM)top);
    look("a picture");
    SendMessageW(popup, GPU_STEP, PAINT_PART, (LPARAM)top);
    look("a part");
    SetWindowPos(top, 0, 300, 150, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    InvalidateRect(top, 0, FALSE);
    UpdateWindow(top);
    look("moved and painted under");
    ShowWindow(child, SW_HIDE);
    look("hidden");
    ShowWindow(child, SW_SHOWNA);
    look("again");
}
#endif

int main(int argc, char **argv) {
    WNDCLASSW c = {0};
    c.style = CS_OWNDC;
    c.lpfnWndProc = proc;
    c.hInstance = GetModuleHandleW(0);
    c.lpszClassName = L"dcomp";
    RegisterClassW(&c);
    if (argc > 1) return gpu_process((HWND)(INT_PTR)atoi(argv[1]));

    top = CreateWindowExW(0, L"dcomp", L"",
#ifdef SCREEN
                          WS_POPUP,
#else
                          WS_OVERLAPPEDWINDOW,
#endif
                          100, 100, 500, 400, 0, 0, 0, 0);
    own = CreateWindowExW(0, L"dcomp", L"", WS_CHILD | WS_VISIBLE, 300, 200, 50, 50, top, 0, 0, 0);
    char me[MAX_PATH], line[MAX_PATH + 32];
    GetModuleFileNameA(0, me, sizeof me);
    snprintf(line, sizeof line, "\"%s\" %d", me, (int)(INT_PTR)top);
    STARTUPINFOA si = {0};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi = {0};
    is("CreateProcess", CreateProcessA(0, line, 0, 0, TRUE, 0, 0, 0, &si, &pi), 1);
    while (!child && MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, INFINITE, QS_ALLINPUT) == 1)
        pump();
    DWORD code = 9;
    if (child) {
#ifdef SCREEN
        screen();
#else
        windows();
#endif
        SendMessageW(popup, GPU_STEP, QUIT, 0);
        WaitForSingleObject(pi.hProcess, INFINITE);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    is("the GPU process", code, 0);
#ifdef SCREEN
    /* What it showed goes with it. */
    look("alone");
    WNDCLASSW o = c;
    o.lpfnWndProc = lying_over;
    o.lpszClassName = L"over";
    RegisterClassW(&o);
    composed();
    layered();
    HWND fading = faded();
    look("see-through");
    /* Above `top`, which the click may have raised. */
    SetWindowPos(fading, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    is("faded in", SetLayeredWindowAttributes(fading, 0, 255, LWA_ALPHA), 1);
    UpdateWindow(fading);
    look("faded in");
#endif
    if (differ) {
        printf(NAME ": %d of %d checks differ\n", differ, checks);
        return 1;
    }
    printf(NAME ": ok (%d checks)\n", checks);
    return 0;
}
