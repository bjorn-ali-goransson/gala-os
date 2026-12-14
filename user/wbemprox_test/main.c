/* WMI's locator (wbemprox.dll) as real Windows serves it: the class
 * object, the interfaces the locator answers, and what ConnectServer
 * answers for a namespace and for the ways of asking wrongly
 * (docs/ROADMAP.md OF). Word's MSO asks CoGetClassObject for
 * CLSID_WbemLocator {4590F811-1D3A-11D0-891F-00AA004B2E24} while it
 * starts up, and an unregistered class ends the process: MSO throws the
 * REGDB_E_CLASSNOTREG and nothing catches it.
 *
 * The answers here were measured on a Windows 11 build by a probe making
 * the same calls. What a machine has in its CIM repository is not
 * something a test can fix, so the namespaces checked here are ones no
 * machine has.
 *
 * What Windows answers, and this checks:
 *
 * - The class is served in-process only: CoGetClassObject for
 *   IClassFactory is S_OK, CLSCTX_LOCAL_SERVER is REGDB_E_CLASSNOTREG.
 *   The factory answers IUnknown and IClassFactory and refuses
 *   IWbemLocator; LockServer either way is S_OK; CreateInstance makes a
 *   locator.
 * - The locator is IWbemLocator and IUnknown and nothing else: IDispatch,
 *   IMarshal, IClassFactory and a GUID that is nobody are E_NOINTERFACE
 *   with the caller's pointer NULL. Each creation is its own object.
 *   Where an interface pointer is handed back, Windows does not check
 *   the output: the factory's CreateInstance and the locator's
 *   QueryInterface both fault on a NULL one, so this test passes none
 *   (gala answers E_POINTER instead of faulting, which no program that
 *   works on Windows can tell apart). ConnectServer does check its
 *   output, below.
 * - ConnectServer wants a namespace: a NULL one, and a NULL output, are
 *   each WBEM_E_INVALID_PARAMETER (0x80041008), and the caller's pointer
 *   is left as it was rather than cleared. A namespace that is not there
 *   -- and the empty string, which names none -- is
 *   WBEM_E_INVALID_NAMESPACE (0x8004100E) with nothing handed back.
 *
 * Measured and not checked here, because what gala answers is not what a
 * machine with a CIM repository answers: on Windows ConnectServer for
 * ROOT\CIMV2 is S_OK and hands back an IWbemServices, in any case and
 * whether or not the name is prefixed with \\.\; gala has no repository
 * at all, so every namespace is one that is not there and every
 * ConnectServer is WBEM_E_INVALID_NAMESPACE, with a row naming what was
 * asked for (ROADMAP OF). A program that needs an object out of WMI will
 * be visible in a log as the namespace it wanted.
 */
#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#define INITGUID
#include <initguid.h>
#include <wbemcli.h>
#include <stdio.h>

static int check;
#define CHECK(cond) do { check++; if (!(cond)) { \
        printf("wbemprox_test: check %d (line %d) failed\n", check, __LINE__); \
        fflush(stdout); ExitProcess(check); } } while (0)

#ifndef REGDB_E_CLASSNOTREG
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#endif

static const GUID gIUnknown = {0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIClassFactory = {0x00000001,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIMarshal = {0x00000003,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIDispatch = {0x00020400,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gBogus = {0x11111111,0x2222,0x3333,{0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55}};

/* The class object: in-process only, a factory and nothing else. */
static void class_object(void)
{
    IClassFactory *fac = NULL;
    IUnknown *p = NULL;
    HRESULT hr;

    hr = CoGetClassObject(&CLSID_WbemLocator, CLSCTX_INPROC_SERVER, NULL, &gIClassFactory,
                          (void **)&fac);
    CHECK(hr == S_OK && fac != NULL);

    CHECK(IClassFactory_QueryInterface(fac, &gIUnknown, (void **)&p) == S_OK && p != NULL);
    IUnknown_Release(p);
    p = NULL;
    CHECK(IClassFactory_QueryInterface(fac, &IID_IWbemLocator, (void **)&p) == E_NOINTERFACE);
    CHECK(p == NULL);

    CHECK(IClassFactory_LockServer(fac, TRUE) == S_OK);
    CHECK(IClassFactory_LockServer(fac, FALSE) == S_OK);

    CHECK(IClassFactory_CreateInstance(fac, NULL, &IID_IWbemLocator, (void **)&p) == S_OK);
    CHECK(p != NULL);
    IUnknown_Release(p);
    IClassFactory_Release(fac);

    fac = NULL;
    hr = CoGetClassObject(&CLSID_WbemLocator, CLSCTX_LOCAL_SERVER, NULL, &gIClassFactory,
                          (void **)&fac);
    CHECK(hr == REGDB_E_CLASSNOTREG && fac == NULL);
}

/* The locator, and the interfaces it does not answer. */
static IWbemLocator *locator(void)
{
    IWbemLocator *loc = NULL, *again = NULL;
    void *p = NULL;

    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator,
                           (void **)&loc) == S_OK);
    CHECK(loc != NULL);
    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator,
                           (void **)&again) == S_OK);
    CHECK(again != NULL && again != loc);
    IWbemLocator_Release(again);

    CHECK(IWbemLocator_QueryInterface(loc, &gIUnknown, &p) == S_OK && p != NULL);
    IUnknown_Release((IUnknown *)p);
    p = NULL;
    CHECK(IWbemLocator_QueryInterface(loc, &gIDispatch, &p) == E_NOINTERFACE && p == NULL);
    CHECK(IWbemLocator_QueryInterface(loc, &gIMarshal, &p) == E_NOINTERFACE && p == NULL);
    CHECK(IWbemLocator_QueryInterface(loc, &gIClassFactory, &p) == E_NOINTERFACE && p == NULL);
    CHECK(IWbemLocator_QueryInterface(loc, &gBogus, &p) == E_NOINTERFACE && p == NULL);
    return loc;
}

/* ConnectServer: what it says when it cannot connect. */
static void connect_server(IWbemLocator *loc)
{
    IWbemServices *svc = (IWbemServices *)(UINT_PTR)0xdead;
    BSTR there = SysAllocString(L"ROOT\\CIMV2");
    BSTR nosuch = SysAllocString(L"ROOT\\NOSUCHNAMESPACE");
    BSTR empty = SysAllocString(L"");

    /* The ways of asking wrongly, which leave the output alone. */
    CHECK(IWbemLocator_ConnectServer(loc, there, NULL, NULL, NULL, 0, NULL, NULL, NULL)
          == WBEM_E_INVALID_PARAMETER);
    CHECK(IWbemLocator_ConnectServer(loc, NULL, NULL, NULL, NULL, 0, NULL, NULL, &svc)
          == WBEM_E_INVALID_PARAMETER);
    CHECK(svc == (IWbemServices *)(UINT_PTR)0xdead);

    /* A namespace no machine has, and the empty string, which names
       none: the same answer, and nothing handed back. */
    svc = NULL;
    CHECK(IWbemLocator_ConnectServer(loc, nosuch, NULL, NULL, NULL, 0, NULL, NULL, &svc)
          == WBEM_E_INVALID_NAMESPACE);
    CHECK(svc == NULL);
    CHECK(IWbemLocator_ConnectServer(loc, empty, NULL, NULL, NULL, 0, NULL, NULL, &svc)
          == WBEM_E_INVALID_NAMESPACE);
    CHECK(svc == NULL);

    SysFreeString(there);
    SysFreeString(nosuch);
    SysFreeString(empty);
}

int main(void)
{
    IWbemLocator *loc;

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);

    class_object();
    loc = locator();
    connect_server(loc);

    CHECK(IWbemLocator_Release(loc) == 0);
    CoUninitialize();
    printf("wbemprox_test: ok\n");
    return 0;
}
