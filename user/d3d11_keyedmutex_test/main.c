/*
 * d3d11_keyedmutex_test: one keyed mutex, seen from both sides of a
 * shared texture, which is the synchronisation Word's compositor runs
 * on every frame.
 *
 * A texture created with D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX and
 * opened on a second device must give both devices a handle on the
 * *same* mutex. Real Windows answers:
 *
 * - exclusion:  while one side holds key 0, the other side's acquire of
 *               key 0 with no timeout returns WAIT_TIMEOUT. A runtime
 *               that gave the second device no mutex at all, or its own
 *               separate one, answers S_OK here instead.
 * - hand-over:  the holder releases with key 1, and only then does the
 *               other side's acquire of key 1 succeed, seeing the bytes
 *               written under the lock.
 * - round trip: the second side releases with key 0 and the first side
 *               acquires key 0 again. This is the wait a compositor
 *               makes once per frame, and the one that never returns
 *               when the two sides are not on the same mutex.
 *
 * Every acquire that is meant to succeed is given a bounded timeout, so
 * a runtime that cannot do this fails the test instead of hanging.
 */

#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <stdio.h>

#define WIDTH  64
#define HEIGHT 16

/* What the producer writes under the lock, as B8G8R8A8_UNORM lands in
 * memory, and a different value to fill the texture with first so a
 * reader cannot pass by seeing uninitialised zeroes. */
#define WANT_B 192
#define WANT_G 128
#define WANT_R 64
#define WANT_A 255
#define FIRST_B 1
#define FIRST_G 2
#define FIRST_R 3
#define FIRST_A 255

/* Long enough that a slow machine does not fail it, short enough that a
 * mutex nobody can release ends the test rather than the run. */
#define WAIT_MS 5000

#define HR(call)                                                          \
    do {                                                                  \
        HRESULT _hr = (call);                                             \
        if (FAILED(_hr)) {                                                \
            printf("d3d11_keyedmutex_test: %s failed 0x%08lx\n", #call,   \
                   (unsigned long)_hr);                                   \
            return 1;                                                     \
        }                                                                 \
    } while (0)

static const D3D_FEATURE_LEVEL LEVELS[] = {
    D3D_FEATURE_LEVEL_11_0,
    D3D_FEATURE_LEVEL_10_1,
    D3D_FEATURE_LEVEL_10_0,
};

typedef HRESULT(WINAPI *PFN_CREATE_DEVICE)(IDXGIAdapter *, D3D_DRIVER_TYPE,
                                           HMODULE, UINT,
                                           const D3D_FEATURE_LEVEL *, UINT,
                                           UINT, ID3D11Device **,
                                           D3D_FEATURE_LEVEL *,
                                           ID3D11DeviceContext **);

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
    td->BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
    td->MiscFlags = misc;
}

/* The one pixel at the centre of `tex`, through a staging copy. */
static int read_pixel(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                      ID3D11Texture2D *tex, unsigned char out[4])
{
    D3D11_TEXTURE2D_DESC td;
    D3D11_MAPPED_SUBRESOURCE map;
    ID3D11Texture2D *stage = NULL;
    const unsigned char *row;

    describe(&td, 0);
    td.BindFlags = 0;
    td.Usage = D3D11_USAGE_STAGING;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    HR(ID3D11Device_CreateTexture2D(dev, &td, NULL, &stage));

    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)stage,
                                     (ID3D11Resource *)tex);
    HR(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)stage, 0,
                               D3D11_MAP_READ, 0, &map));
    row = (const unsigned char *)map.pData + (size_t)(HEIGHT / 2) * map.RowPitch;
    row += (size_t)(WIDTH / 2) * 4;
    out[0] = row[0];
    out[1] = row[1];
    out[2] = row[2];
    out[3] = row[3];
    ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)stage, 0);
    ID3D11Texture2D_Release(stage);
    return 0;
}

/* Fill every pixel of `tex` with one colour. */
static void write_colour(ID3D11DeviceContext *ctx, ID3D11Texture2D *tex,
                         unsigned char b, unsigned char g, unsigned char r,
                         unsigned char a)
{
    unsigned char pixels[WIDTH * HEIGHT * 4];
    int i;

    for (i = 0; i < WIDTH * HEIGHT; i++) {
        pixels[i * 4 + 0] = b;
        pixels[i * 4 + 1] = g;
        pixels[i * 4 + 2] = r;
        pixels[i * 4 + 3] = a;
    }
    ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)tex, 0, NULL,
                                          pixels, WIDTH * 4, 0);
}

int main(void)
{
    HMODULE d3d11;
    PFN_CREATE_DEVICE create;
    ID3D11Device *dev1 = NULL, *dev2 = NULL;
    ID3D11DeviceContext *ctx1 = NULL, *ctx2 = NULL;
    ID3D11Texture2D *orig = NULL, *opened = NULL;
    IDXGIResource *res = NULL;
    IDXGIKeyedMutex *mine = NULL, *theirs = NULL;
    D3D_FEATURE_LEVEL level = 0;
    D3D11_TEXTURE2D_DESC td;
    HANDLE handle = NULL;
    unsigned char px[4];
    HRESULT hr;
    int bad = 0;

    d3d11 = LoadLibraryA("d3d11.dll");
    if (!d3d11) {
        printf("d3d11_keyedmutex_test: no d3d11.dll\n");
        return 1;
    }
    create = (PFN_CREATE_DEVICE)(void *)GetProcAddress(d3d11,
                                                       "D3D11CreateDevice");
    if (!create) {
        printf("d3d11_keyedmutex_test: no D3D11CreateDevice\n");
        return 1;
    }

    hr = create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, LEVELS,
                (UINT)(sizeof(LEVELS) / sizeof(LEVELS[0])), D3D11_SDK_VERSION,
                &dev1, &level, &ctx1);
    if (FAILED(hr)) {
        printf("d3d11_keyedmutex_test: skipped (no device, hr 0x%08lx)\n",
               (unsigned long)hr);
        return 0;
    }

    describe(&td, D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX);
    HR(ID3D11Device_CreateTexture2D(dev1, &td, NULL, &orig));
    /* So a reader cannot pass by seeing uninitialised zeroes. */
    write_colour(ctx1, orig, FIRST_B, FIRST_G, FIRST_R, FIRST_A);
    HR(ID3D11Texture2D_QueryInterface(orig, &IID_IDXGIResource,
                                      (void **)&res));
    HR(IDXGIResource_GetSharedHandle(res, &handle));

    HR(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, LEVELS,
              (UINT)(sizeof(LEVELS) / sizeof(LEVELS[0])), D3D11_SDK_VERSION,
              &dev2, &level, &ctx2));
    HR(ID3D11Device_OpenSharedResource(dev2, handle, &IID_ID3D11Texture2D,
                                       (void **)&opened));
    printf("d3d11_keyedmutex_test: opened the shared texture\n");

    /* Both sides must have a mutex at all. The second device's is the
     * one a runtime that cannot open the share properly leaves out. */
    HR(ID3D11Texture2D_QueryInterface(orig, &IID_IDXGIKeyedMutex,
                                      (void **)&mine));
    HR(ID3D11Texture2D_QueryInterface(opened, &IID_IDXGIKeyedMutex,
                                      (void **)&theirs));
    printf("d3d11_keyedmutex_test: both sides have a keyed mutex\n");

    /* exclusion: the first side takes key 0 and the second cannot. */
    hr = IDXGIKeyedMutex_AcquireSync(mine, 0, WAIT_MS);
    if (hr != S_OK) {
        printf("d3d11_keyedmutex_test: first acquire of key 0 gave 0x%08lx\n",
               (unsigned long)hr);
        return 1;
    }
    write_colour(ctx1, orig, WANT_B, WANT_G, WANT_R, WANT_A);
    ID3D11DeviceContext_Flush(ctx1);

    hr = IDXGIKeyedMutex_AcquireSync(theirs, 0, 0);
    if (hr == (HRESULT)WAIT_TIMEOUT) {
        printf("d3d11_keyedmutex_test: held key 0 keeps the other side out\n");
    } else {
        printf("d3d11_keyedmutex_test: the other side took a held key 0, "
               "0x%08lx\n",
               (unsigned long)hr);
        bad = 1;
        if (SUCCEEDED(hr))
            IDXGIKeyedMutex_ReleaseSync(theirs, 0);
    }

    /* hand-over: release with key 1, which is the key the other side
     * waits for, and it sees what was written under the lock. */
    HR(IDXGIKeyedMutex_ReleaseSync(mine, 1));
    hr = IDXGIKeyedMutex_AcquireSync(theirs, 1, WAIT_MS);
    if (hr != S_OK) {
        printf("d3d11_keyedmutex_test: acquire of handed-over key 1 gave "
               "0x%08lx\n",
               (unsigned long)hr);
        return 1;
    }
    printf("d3d11_keyedmutex_test: the other side took key 1\n");

    if (read_pixel(dev2, ctx2, opened, px))
        return 1;
    if (px[0] == WANT_B && px[1] == WANT_G && px[2] == WANT_R &&
        px[3] == WANT_A) {
        printf("d3d11_keyedmutex_test: handed over bgra %u %u %u %u\n",
               px[0], px[1], px[2], px[3]);
    } else {
        printf("d3d11_keyedmutex_test: handed over bgra %u %u %u %u, wanted "
               "%u %u %u %u\n",
               px[0], px[1], px[2], px[3], WANT_B, WANT_G, WANT_R, WANT_A);
        bad = 1;
    }

    /* round trip: back to key 0, which is the wait a compositor makes
     * once a frame and the one that never returns on a mutex the two
     * sides do not share. */
    HR(IDXGIKeyedMutex_ReleaseSync(theirs, 0));
    hr = IDXGIKeyedMutex_AcquireSync(mine, 0, WAIT_MS);
    if (hr != S_OK) {
        printf("d3d11_keyedmutex_test: the round trip back to key 0 gave "
               "0x%08lx\n",
               (unsigned long)hr);
        return 1;
    }
    printf("d3d11_keyedmutex_test: round trip back to key 0\n");
    HR(IDXGIKeyedMutex_ReleaseSync(mine, 0));

    if (bad) {
        printf("d3d11_keyedmutex_test: FAILED\n");
        return 1;
    }
    printf("d3d11_keyedmutex_test: ok\n");
    return 0;
}
