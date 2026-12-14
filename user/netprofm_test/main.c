/* NetworkListManager (netprofm.dll) as real Windows serves it: the class
 * object, the interfaces its object answers, the three connectivity
 * questions and the two enumerators (docs/ROADMAP.md OF). Word's MSO asks
 * CoGetClassObject for CLSID_NetworkListManager
 * {DCB00C01-570F-4A9B-8D69-199FDBA5723B} while it starts up, and an
 * unregistered class ends it: MSO throws the REGDB_E_CLASSNOTREG and
 * nothing catches it, so WINWORD.EXE leaves with 0x80040154 as its exit
 * status.
 *
 * The answers here were measured on a Windows 11 build by a probe making
 * the same calls. Whether this machine has a network is not something a
 * test can fix, so where an answer depends on that -- what the three
 * questions say, what the enumerators hold -- the check is that the
 * answers agree with each other and have the right shape, which holds on
 * a connected machine and a disconnected one alike.
 *
 * What Windows answers, and this checks:
 *
 * - The class is served in-process only: CoGetClassObject for
 *   IClassFactory is S_OK, CLSCTX_LOCAL_SERVER is REGDB_E_CLASSNOTREG.
 *   The factory answers IUnknown and IClassFactory and nothing else
 *   (INetworkListManager and IMarshal are E_NOINTERFACE); LockServer
 *   either way is S_OK; CreateInstance makes an object, a NULL output is
 *   E_POINTER, and two creations are two objects. With a non-NULL outer
 *   it makes one for IUnknown and answers CLASS_E_NOAGGREGATION for any
 *   other interface.
 * - The object is INetworkListManager: IUnknown, IDispatch,
 *   IID_INetworkListManager {DCB00000-...} and IID_INetworkCostManager
 *   {DCB00008-...} all answer S_OK. IMarshal, IClassFactory, the class's
 *   own CLSID used as an IID and a GUID that is nobody are E_NOINTERFACE
 *   with the caller's pointer set to NULL; a NULL output is E_POINTER.
 * - IsConnectedToInternet, IsConnected and GetConnectivity are each
 *   S_OK, and they agree: connectivity bits and IsConnected are both set
 *   or both clear, and a machine on the internet says so in both places.
 *   VARIANT_BOOL comes back as VARIANT_TRUE or VARIANT_FALSE and nothing
 *   else. A NULL output is E_POINTER for all three.
 * - GetNetworks answers an enumerator for every flag value, the ones
 *   netlistmgr.h names and the ones it does not (0 and 4 included), and
 *   GetNetworkConnections answers one too; a NULL output is E_POINTER
 *   for both. An enumerator's Next hands out items or says S_FALSE,
 *   Reset starts it again, and Skip past the end is S_FALSE.
 * - A network or a connection asked for by a GUID that is nobody is not
 *   an error the same way twice: GetNetwork is E_UNEXPECTED, and
 *   GetNetworkConnection is S_FALSE. Both leave the caller's pointer
 *   NULL, and a NULL output is E_POINTER.
 *
 * Measured and not checked here, because gala records what a program
 * asks for instead of answering until the program is seen to need it
 * (ROADMAP OF): Windows' object carries a type library, so
 * GetTypeInfoCount is 1, GetTypeInfo(0) is S_OK, GetTypeInfo(1) is
 * TYPE_E_ELEMENTNOTFOUND and GetIDsOfNames("IsConnected") is DISPID 6;
 * gala has no type library and answers 0 and TYPE_E_ELEMENTNOTFOUND,
 * with a row for the program that asks -- a program that drives this
 * class through IDispatch::Invoke rather than its vtable will show up as
 * one.
 */
#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
/* netprofm's GUIDs are not in an import library: netlistmgr.h's own
   DEFINE_GUIDs are the definitions, which is what INITGUID asks for. */
#define INITGUID
#include <initguid.h>
#include <netlistmgr.h>
#include <stdio.h>

static int check;
#define CHECK(cond) do { check++; if (!(cond)) { \
        printf("netprofm_test: check %d (line %d) failed\n", check, __LINE__); \
        fflush(stdout); ExitProcess(check); } } while (0)

#ifndef REGDB_E_CLASSNOTREG
#define REGDB_E_CLASSNOTREG ((HRESULT)0x80040154L)
#endif

static const GUID gIUnknown = {0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIClassFactory = {0x00000001,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIMarshal = {0x00000003,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gIDispatch = {0x00020400,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID gBogus = {0x11111111,0x2222,0x3333,{0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55}};
/* A GUID no network and no connection has. */
static const GUID gNobody = {0x00000000,0x0000,0x0000,{0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}};

/* The class object: in-process only, a factory and nothing else. */
static void class_object(void)
{
    IClassFactory *fac = NULL;
    IUnknown *p = NULL;
    void *inner = NULL;
    HRESULT hr;

    hr = CoGetClassObject(&CLSID_NetworkListManager, CLSCTX_INPROC_SERVER, NULL, &gIClassFactory,
                          (void **)&fac);
    CHECK(hr == S_OK && fac != NULL);

    CHECK(IClassFactory_QueryInterface(fac, &gIUnknown, (void **)&p) == S_OK && p != NULL);
    IUnknown_Release(p);
    p = NULL;
    CHECK(IClassFactory_QueryInterface(fac, &IID_INetworkListManager, (void **)&p) == E_NOINTERFACE);
    CHECK(p == NULL);
    CHECK(IClassFactory_QueryInterface(fac, &gIMarshal, (void **)&p) == E_NOINTERFACE);
    CHECK(p == NULL);

    CHECK(IClassFactory_LockServer(fac, TRUE) == S_OK);
    CHECK(IClassFactory_LockServer(fac, FALSE) == S_OK);

    CHECK(IClassFactory_CreateInstance(fac, NULL, &gIUnknown, (void **)&p) == S_OK && p != NULL);
    IUnknown_Release(p);
    CHECK(IClassFactory_CreateInstance(fac, NULL, &gIUnknown, NULL) == E_POINTER);

    /* Aggregation: the inner IUnknown is served, any other interface is
       not. The outer is any IUnknown the factory is not asked to call:
       its own. */
    {
        IUnknown *outer = (IUnknown *)fac;
        hr = IClassFactory_CreateInstance(fac, outer, &gIUnknown, &inner);
        CHECK(hr == S_OK && inner != NULL);
        IUnknown_Release((IUnknown *)inner);
        inner = NULL;
        hr = IClassFactory_CreateInstance(fac, outer, &IID_INetworkListManager, &inner);
        CHECK(hr == CLASS_E_NOAGGREGATION && inner == NULL);
    }
    IClassFactory_Release(fac);

    fac = NULL;
    hr = CoGetClassObject(&CLSID_NetworkListManager, CLSCTX_LOCAL_SERVER, NULL, &gIClassFactory,
                          (void **)&fac);
    CHECK(hr == REGDB_E_CLASSNOTREG && fac == NULL);
}

/* The object and the interfaces it answers for. Returns the list
   manager, which the rest of the checks are made on. */
static INetworkListManager *object_and_interfaces(void)
{
    INetworkListManager *nlm = NULL, *again = NULL;
    IUnknown *unk = NULL;
    void *p = NULL;

    CHECK(CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_INPROC_SERVER,
                           &IID_INetworkListManager, (void **)&nlm) == S_OK);
    CHECK(nlm != NULL);
    CHECK(CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_INPROC_SERVER,
                           &IID_INetworkListManager, (void **)&again) == S_OK);
    CHECK(again != NULL && again != nlm);
    INetworkListManager_Release(again);

    CHECK(INetworkListManager_QueryInterface(nlm, &gIUnknown, (void **)&unk) == S_OK && unk != NULL);
    IUnknown_Release(unk);
    CHECK(INetworkListManager_QueryInterface(nlm, &gIDispatch, &p) == S_OK && p != NULL);
    IUnknown_Release((IUnknown *)p);
    p = NULL;
    CHECK(INetworkListManager_QueryInterface(nlm, &IID_INetworkCostManager, &p) == S_OK);
    CHECK(p != NULL);
    IUnknown_Release((IUnknown *)p);

    p = NULL;
    CHECK(INetworkListManager_QueryInterface(nlm, &gIMarshal, &p) == E_NOINTERFACE && p == NULL);
    CHECK(INetworkListManager_QueryInterface(nlm, &gIClassFactory, &p) == E_NOINTERFACE);
    CHECK(p == NULL);
    CHECK(INetworkListManager_QueryInterface(nlm, &CLSID_NetworkListManager, &p) == E_NOINTERFACE);
    CHECK(p == NULL);
    CHECK(INetworkListManager_QueryInterface(nlm, &gBogus, &p) == E_NOINTERFACE && p == NULL);
    CHECK(INetworkListManager_QueryInterface(nlm, &gIUnknown, NULL) == E_POINTER);

    return nlm;
}

/* The three questions, which answer about one machine and so must agree
   with each other. */
static void connectivity(INetworkListManager *nlm)
{
    VARIANT_BOOL internet = 0x7777, connected = 0x7777;
    NLM_CONNECTIVITY bits = (NLM_CONNECTIVITY)0x7fffffff;
    int internet_bits;

    CHECK(INetworkListManager_IsConnectedToInternet(nlm, &internet) == S_OK);
    CHECK(internet == VARIANT_TRUE || internet == VARIANT_FALSE);
    CHECK(INetworkListManager_IsConnected(nlm, &connected) == S_OK);
    CHECK(connected == VARIANT_TRUE || connected == VARIANT_FALSE);
    CHECK(INetworkListManager_GetConnectivity(nlm, &bits) == S_OK);

    /* Connected and connectivity say the same thing. */
    CHECK((bits != NLM_CONNECTIVITY_DISCONNECTED) == (connected == VARIANT_TRUE));
    /* And a machine on the internet has one of the internet bits. */
    internet_bits = (bits & (NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET)) != 0;
    CHECK(internet_bits == (internet == VARIANT_TRUE));
    /* Being on the internet means being connected at all. */
    CHECK(!(internet == VARIANT_TRUE) || connected == VARIANT_TRUE);

    CHECK(INetworkListManager_IsConnectedToInternet(nlm, NULL) == E_POINTER);
    CHECK(INetworkListManager_IsConnected(nlm, NULL) == E_POINTER);
    CHECK(INetworkListManager_GetConnectivity(nlm, NULL) == E_POINTER);
}

/* Walks an enumerator of IUnknowns the way a program does: items until
   S_FALSE, then again from the start. */
static void walk(IUnknown *e, HRESULT (WINAPI *next)(IUnknown *, ULONG, IUnknown **, ULONG *),
                 HRESULT (WINAPI *reset)(IUnknown *), HRESULT (WINAPI *skip)(IUnknown *, ULONG))
{
    IUnknown *item = NULL;
    ULONG got = 0xdeadbeef;
    HRESULT hr;
    int items = 0;

    for (;;) {
        item = NULL;
        got = 0xdeadbeef;
        hr = next(e, 1, &item, &got);
        if (hr == S_FALSE) {
            CHECK(item == NULL);
            break;
        }
        CHECK(hr == S_OK && item != NULL);
        IUnknown_Release(item);
        items++;
        CHECK(items < 64); /* a machine does not have that many */
    }
    CHECK(reset(e) == S_OK);
    /* Skipping everything there was leaves nothing, and one more is
       S_FALSE. */
    CHECK(skip(e, (ULONG)items) == S_OK || items == 0);
    CHECK(skip(e, 1) == S_FALSE);
    CHECK(reset(e) == S_OK);
}

/* The enumerators, and the two lookups by GUID. */
static void enumerators(INetworkListManager *nlm)
{
    IEnumNetworks *nets = NULL;
    IEnumNetworkConnections *conns = NULL;
    INetwork *one = NULL;
    INetworkConnection *conn = NULL;
    int flags;

    /* Every flag value answers an enumerator, named or not. */
    for (flags = 0; flags <= 4; flags++) {
        nets = NULL;
        CHECK(INetworkListManager_GetNetworks(nlm, (NLM_ENUM_NETWORK)flags, &nets) == S_OK);
        CHECK(nets != NULL);
        IEnumNetworks_Release(nets);
    }
    CHECK(INetworkListManager_GetNetworks(nlm, NLM_ENUM_NETWORK_ALL, NULL) == E_POINTER);

    nets = NULL;
    CHECK(INetworkListManager_GetNetworks(nlm, NLM_ENUM_NETWORK_ALL, &nets) == S_OK && nets != NULL);
    walk((IUnknown *)nets,
         (HRESULT (WINAPI *)(IUnknown *, ULONG, IUnknown **, ULONG *))nets->lpVtbl->Next,
         (HRESULT (WINAPI *)(IUnknown *))nets->lpVtbl->Reset,
         (HRESULT (WINAPI *)(IUnknown *, ULONG))nets->lpVtbl->Skip);
    IEnumNetworks_Release(nets);

    CHECK(INetworkListManager_GetNetworkConnections(nlm, &conns) == S_OK && conns != NULL);
    walk((IUnknown *)conns,
         (HRESULT (WINAPI *)(IUnknown *, ULONG, IUnknown **, ULONG *))conns->lpVtbl->Next,
         (HRESULT (WINAPI *)(IUnknown *))conns->lpVtbl->Reset,
         (HRESULT (WINAPI *)(IUnknown *, ULONG))conns->lpVtbl->Skip);
    IEnumNetworkConnections_Release(conns);
    CHECK(INetworkListManager_GetNetworkConnections(nlm, NULL) == E_POINTER);

    /* A GUID that is nobody: not the same answer for the two. */
    CHECK(INetworkListManager_GetNetwork(nlm, gNobody, &one) == E_UNEXPECTED);
    CHECK(one == NULL);
    CHECK(INetworkListManager_GetNetworkConnection(nlm, gNobody, &conn) == S_FALSE);
    CHECK(conn == NULL);
    CHECK(INetworkListManager_GetNetwork(nlm, gNobody, NULL) == E_POINTER);
    CHECK(INetworkListManager_GetNetworkConnection(nlm, gNobody, NULL) == E_POINTER);
}

int main(void)
{
    INetworkListManager *nlm;

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);

    class_object();
    nlm = object_and_interfaces();
    connectivity(nlm);
    enumerators(nlm);

    CHECK(INetworkListManager_Release(nlm) == 0);
    CoUninitialize();
    printf("netprofm_test: ok\n");
    return 0;
}
