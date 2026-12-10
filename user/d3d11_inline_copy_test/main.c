/*
 * d3d11_inline_copy_test: a copy out of the bound render target while a
 * render pass is still open, which is the shape Word's drawing takes.
 *
 * Three cases, all of which real Windows answers with the colour the
 * pixel shader wrote:
 *
 * - open:   bind a render target, draw, then CopySubresourceRegion from
 *           it into another texture without unbinding. A D3D11 runtime
 *           on Vulkan may serve this inside the pass, reading the source
 *           as an input attachment and writing the destination as a
 *           storage image, which needs usage neither texture was created
 *           with -- so this is the case that exercises widening.
 * - closed: the same copy with no render target bound, which can only be
 *           an ordinary image copy. The control.
 * - shared: the same copy as "open", but the render target is a texture
 *           created on one device, shared with a keyed mutex, and opened
 *           on a second one -- what a program that draws with two
 *           devices does, and what Word does. A runtime that cannot open
 *           the shared resource properly may substitute a texture whose
 *           usage differs from the original's, which the first two cases
 *           cannot show.
 *
 * No vertex buffer and no input layout: the triangle comes from
 * SV_VertexID (shaders.hlsl, compiled into shaders.h).
 */

#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <stdio.h>

#include "shaders.h"

#define WIDTH  256
#define HEIGHT 64

/* What ps_main writes, as B8G8R8A8_UNORM lands in memory. */
#define WANT_B 192
#define WANT_G 128
#define WANT_R 64
#define WANT_A 255

#define HR(call)                                                          \
    do {                                                                  \
        HRESULT _hr = (call);                                             \
        if (FAILED(_hr)) {                                                \
            printf("d3d11_inline_copy_test: %s failed 0x%08lx\n", #call,  \
                   (unsigned long)_hr);                                   \
            return 1;                                                     \
        }                                                                 \
    } while (0)

typedef HRESULT(WINAPI *PFN_CREATE_DEVICE)(IDXGIAdapter *, D3D_DRIVER_TYPE,
                                           HMODULE, UINT,
                                           const D3D_FEATURE_LEVEL *, UINT,
                                           UINT, ID3D11Device **,
                                           D3D_FEATURE_LEVEL *,
                                           ID3D11DeviceContext **);

static const D3D_FEATURE_LEVEL LEVELS[] = {
    D3D_FEATURE_LEVEL_11_0,
    D3D_FEATURE_LEVEL_10_1,
};

/* Reads one pixel of a texture through a staging copy. */
static int read_pixel(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                      ID3D11Texture2D *tex, UINT x, UINT y,
                      unsigned char out[4])
{
    D3D11_TEXTURE2D_DESC td;
    ID3D11Texture2D *staging = NULL;
    D3D11_MAPPED_SUBRESOURCE map;
    const unsigned char *row;

    ID3D11Texture2D_GetDesc(tex, &td);
    td.Usage = D3D11_USAGE_STAGING;
    td.BindFlags = 0;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    td.MiscFlags = 0;

    if (FAILED(ID3D11Device_CreateTexture2D(dev, &td, NULL, &staging))) {
        printf("d3d11_inline_copy_test: no staging texture\n");
        return 1;
    }

    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging,
                                     (ID3D11Resource *)tex);

    if (FAILED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0,
                                       D3D11_MAP_READ, 0, &map))) {
        printf("d3d11_inline_copy_test: map failed\n");
        ID3D11Texture2D_Release(staging);
        return 1;
    }

    row = (const unsigned char *)map.pData + (size_t)y * map.RowPitch;
    out[0] = row[x * 4 + 0];
    out[1] = row[x * 4 + 1];
    out[2] = row[x * 4 + 2];
    out[3] = row[x * 4 + 3];

    ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    ID3D11Texture2D_Release(staging);
    return 0;
}

static int check(const char *which, const unsigned char px[4])
{
    printf("d3d11_inline_copy_test: %s copy gives bgra %u %u %u %u\n", which,
           px[0], px[1], px[2], px[3]);

    if (px[0] == WANT_B && px[1] == WANT_G && px[2] == WANT_R
        && px[3] == WANT_A)
        return 0;

    printf("d3d11_inline_copy_test: %s copy wanted bgra %u %u %u %u\n", which,
           WANT_B, WANT_G, WANT_R, WANT_A);
    return 1;
}

/* A plain B8G8R8A8 render target and shader resource, with no
 * unordered-access binding: the point of the test is a copy whose
 * destination was never asked to be writable from a shader. */
static void describe(D3D11_TEXTURE2D_DESC *td, UINT misc)
{
    ZeroMemory(td, sizeof(*td));
    td->Width = WIDTH;
    td->Height = HEIGHT;
    td->MipLevels = 1;
    td->ArraySize = 1;
    td->Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    td->SampleDesc.Count = 1;
    td->Usage = D3D11_USAGE_DEFAULT;
    td->BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    td->MiscFlags = misc;
}

/* Binds target as the render target, draws the triangle, and copies out
 * of it into dst -- with the render pass left open when open is set. */
static int draw_then_copy(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                          ID3D11Texture2D *target, ID3D11Texture2D *dst,
                          int open)
{
    ID3D11RenderTargetView *rtv = NULL, *none = NULL;
    ID3D11VertexShader *vs = NULL;
    ID3D11PixelShader *ps = NULL;
    D3D11_VIEWPORT vp;

    HR(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)target,
                                           NULL, &rtv));
    HR(ID3D11Device_CreateVertexShader(dev, g_vs_main, sizeof(g_vs_main),
                                       NULL, &vs));
    HR(ID3D11Device_CreatePixelShader(dev, g_ps_main, sizeof(g_ps_main),
                                      NULL, &ps));

    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);

    ZeroMemory(&vp, sizeof(vp));
    vp.Width = (FLOAT)WIDTH;
    vp.Height = (FLOAT)HEIGHT;
    vp.MaxDepth = 1.0f;
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);

    ID3D11DeviceContext_IASetPrimitiveTopology(
        ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
    ID3D11DeviceContext_Draw(ctx, 3, 0);

    /* Unbinding first is what makes the copy an ordinary one. */
    if (!open)
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &none, NULL);

    ID3D11DeviceContext_CopySubresourceRegion(ctx, (ID3D11Resource *)dst, 0,
                                              0, 0, 0,
                                              (ID3D11Resource *)target, 0,
                                              NULL);

    if (open)
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &none, NULL);

    ID3D11PixelShader_Release(ps);
    ID3D11VertexShader_Release(vs);
    ID3D11RenderTargetView_Release(rtv);
    return 0;
}

/* The "shared" case: a keyed-mutex texture made on one device, opened on
 * a second, drawn into there and copied out of inside the pass. */
static int shared_case(PFN_CREATE_DEVICE create, ID3D11Device *dev,
                       int *ran)
{
    ID3D11Device *dev2 = NULL;
    ID3D11DeviceContext *ctx2 = NULL;
    D3D_FEATURE_LEVEL level = 0;
    ID3D11Texture2D *orig = NULL, *opened = NULL, *dst = NULL;
    IDXGIResource *res = NULL;
    IDXGIKeyedMutex *mutex = NULL;
    D3D11_TEXTURE2D_DESC td;
    HANDLE handle = NULL;
    unsigned char px[4];
    HRESULT hr;
    int bad, i;

    *ran = 0;

    describe(&td, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX);

    hr = ID3D11Device_CreateTexture2D(dev, &td, NULL, &orig);
    if (FAILED(hr)) {
        printf("d3d11_inline_copy_test: no keyed-mutex texture 0x%08lx\n",
               (unsigned long)hr);
        return 1;
    }

    HR(ID3D11Texture2D_QueryInterface(orig, &IID_IDXGIResource,
                                      (void **)&res));
    HR(IDXGIResource_GetSharedHandle(res, &handle));
    printf("d3d11_inline_copy_test: shared handle class 0x%x\n",
           (unsigned)((uintptr_t)handle >> 28));

    HR(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, LEVELS,
              (UINT)(sizeof(LEVELS) / sizeof(LEVELS[0])), D3D11_SDK_VERSION,
              &dev2, &level, &ctx2));

    hr = ID3D11Device_OpenSharedResource(dev2, handle, &IID_ID3D11Texture2D,
                                         (void **)&opened);
    if (FAILED(hr)) {
        printf("d3d11_inline_copy_test: OpenSharedResource failed 0x%08lx\n",
               (unsigned long)hr);
        return 1;
    }
    printf("d3d11_inline_copy_test: opened the shared texture\n");

    describe(&td, 0);
    HR(ID3D11Device_CreateTexture2D(dev2, &td, NULL, &dst));

    /* Hold the mutex across the drawing, as a sharing program does. */
    if (SUCCEEDED(ID3D11Texture2D_QueryInterface(opened, &IID_IDXGIKeyedMutex,
                                                 (void **)&mutex)))
        IDXGIKeyedMutex_AcquireSync(mutex, 0, INFINITE);

    /* Four times over, like the plain case: the first copy of a pair
     * widens the destination and so ends the render pass, and only a
     * later one runs inline. This is the shape Word's drawing has --
     * a keyed-mutex texture shared between two devices, drawn into and
     * copied out of inside the pass, every frame. */
    for (i = 0; i < 4; i++) {
        if (draw_then_copy(dev2, ctx2, opened, dst, 1))
            return 1;
    }

    if (mutex)
        IDXGIKeyedMutex_ReleaseSync(mutex, 0);

    *ran = 1;

    if (read_pixel(dev2, ctx2, dst, WIDTH / 2, HEIGHT / 2, px))
        return 1;
    bad = check("shared", px);

    if (mutex)
        IDXGIKeyedMutex_Release(mutex);
    ID3D11Texture2D_Release(dst);
    ID3D11Texture2D_Release(opened);
    IDXGIResource_Release(res);
    ID3D11Texture2D_Release(orig);
    ID3D11DeviceContext_Release(ctx2);
    ID3D11Device_Release(dev2);
    return bad;
}

int main(void)
{
    HMODULE d3d11;
    PFN_CREATE_DEVICE create;
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    D3D_FEATURE_LEVEL level = 0;
    ID3D11Texture2D *src = NULL, *dst_open = NULL, *dst_closed = NULL;
    ID3D11Texture2D *dst_again = NULL;
    int i;
    D3D11_TEXTURE2D_DESC td;
    unsigned char px[4];
    int bad = 0, ran = 0;

    d3d11 = LoadLibraryA("d3d11.dll");
    if (!d3d11) {
        printf("d3d11_inline_copy_test: skipped (no d3d11.dll)\n");
        return 0;
    }

    create = (PFN_CREATE_DEVICE)(void *)GetProcAddress(d3d11,
                                                       "D3D11CreateDevice");
    if (!create) {
        printf("d3d11_inline_copy_test: skipped (no D3D11CreateDevice)\n");
        return 0;
    }

    HR(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, LEVELS,
              (UINT)(sizeof(LEVELS) / sizeof(LEVELS[0])), D3D11_SDK_VERSION,
              &dev, &level, &ctx));
    printf("d3d11_inline_copy_test: device at feature level 0x%x\n",
           (unsigned)level);

    describe(&td, 0);
    HR(ID3D11Device_CreateTexture2D(dev, &td, NULL, &src));
    HR(ID3D11Device_CreateTexture2D(dev, &td, NULL, &dst_open));
    HR(ID3D11Device_CreateTexture2D(dev, &td, NULL, &dst_closed));
    HR(ID3D11Device_CreateTexture2D(dev, &td, NULL, &dst_again));

    if (draw_then_copy(dev, ctx, src, dst_open, 1))
        return 1;
    printf("d3d11_inline_copy_test: copied with the render pass open\n");

    if (draw_then_copy(dev, ctx, src, dst_closed, 0))
        return 1;
    printf("d3d11_inline_copy_test: copied with the render pass closed\n");

    /* The same copy four times over. The first one widens the
     * destination's usage, and widening ends the render pass, so the
     * first copy of any pair falls back to an ordinary one and only a
     * later copy of the same pair runs inline -- which is the shape a
     * program drawing every frame has, and the only one that reaches
     * the destination's storage view. */
    for (i = 0; i < 4; i++) {
        if (draw_then_copy(dev, ctx, src, dst_again, 1))
            return 1;
    }
    printf("d3d11_inline_copy_test: copied with the render pass open 4 times\n");

    if (read_pixel(dev, ctx, dst_open, WIDTH / 2, HEIGHT / 2, px))
        return 1;
    bad |= check("open", px);

    if (read_pixel(dev, ctx, dst_again, WIDTH / 2, HEIGHT / 2, px))
        return 1;
    bad |= check("repeated", px);

    if (read_pixel(dev, ctx, dst_closed, WIDTH / 2, HEIGHT / 2, px))
        return 1;
    bad |= check("closed", px);

    bad |= shared_case(create, dev, &ran);
    if (!ran)
        printf("d3d11_inline_copy_test: the shared case did not get as far "
               "as the copy\n");

    printf("d3d11_inline_copy_test: %s\n", bad ? "mismatch" : "ok");

    ID3D11Texture2D_Release(dst_again);
    ID3D11Texture2D_Release(dst_closed);
    ID3D11Texture2D_Release(dst_open);
    ID3D11Texture2D_Release(src);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    return bad;
}
