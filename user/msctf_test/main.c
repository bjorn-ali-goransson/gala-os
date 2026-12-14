/* msctf_test: the Text Services Framework's thread manager as Windows
 * serves it, and as gala must.
 *
 * Word's shared code asks ole32 for CLSID_TF_ThreadMgr while it starts
 * up, and MSO throws the REGDB_E_CLASSNOTREG of an unregistered class
 * without catching it, which ends the process (ROADMAP OF).
 *
 * Every answer below was measured on Windows first:
 *
 *   The class is served in-process only; CLSCTX_LOCAL_SERVER is
 *   REGDB_E_CLASSNOTREG. Its class object answers IUnknown and
 *   IClassFactory and refuses ITfThreadMgr; LockServer is S_OK either
 *   way. Two creations on one thread are ONE object: the thread manager
 *   is a per-thread singleton. It answers ITfThreadMgr, ITfThreadMgrEx,
 *   ITfSource, ITfKeystrokeMgr, ITfMessagePump, ITfCompartmentMgr and
 *   ITfUIElementMgr, and refuses IDispatch and IMarshal.
 *
 *   Activate hands back a non-zero client id, a different one each time,
 *   and E_INVALIDARG for no output. Deactivate is S_OK whether or not
 *   the thread was activated. CreateDocumentMgr makes a document
 *   manager and E_POINTER for no output.
 *
 *   A fresh document manager already has one context, which is both its
 *   top and its base, while EnumContexts over it is empty: the
 *   enumerator walks what a program pushed. Pop without TF_POPF_ALL
 *   leaves the last pushed context alone and fails (E_FAIL). After a
 *   Push, GetTop is the context pushed and EnumContexts has it.
 *
 *   GetFocus before any SetFocus is S_FALSE with nothing handed back;
 *   after SetFocus it is the document manager that was set.
 *   EnumDocumentMgrs has the thread's managers in it.
 *
 * Not checked here, and measured on Windows: after SetFocus(NULL),
 * Windows' GetFocus still hands back a document manager, which gala
 * cannot match without inventing one; IsThreadFocus answers FALSE for a
 * thread whose window is not in front, which is every thread in gala,
 * so only its status is checked. gala's own answers are in
 * ARCHITECTURE "The Text Services Framework".
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#define INITGUID
#include <initguid.h>
#include <msctf.h>

/* msctf.h declares the class but does not define its GUID. */
static const GUID CLSID_ThreadMgr = {
    0x529a9e6b, 0x6587, 0x4f23, {0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50}};
static const GUID IID_UNK = {0, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID IID_CF = {1, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID IID_MARSHAL = {3, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID IID_DISP = {0x00020400, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};

static int check = 0;

static void say(const char *s) {
  DWORD written = 0;
  const char *p = s;
  DWORD n = 0;
  while (p[n]) n++;
  WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &written, NULL);
}

static void fail(int line) {
  char text[64] = "msctf_test: check ";
  int at = 18;
  int value = check;
  char digits[8];
  int d = 0;
  do {
    digits[d++] = (char)('0' + value % 10);
    value /= 10;
  } while (value);
  while (d) text[at++] = digits[--d];
  text[at++] = ' ';
  text[at++] = '(';
  text[at++] = 'l';
  text[at++] = 'i';
  text[at++] = 'n';
  text[at++] = 'e';
  text[at++] = ' ';
  value = line;
  d = 0;
  do {
    digits[d++] = (char)('0' + value % 10);
    value /= 10;
  } while (value);
  while (d) text[at++] = digits[--d];
  text[at++] = ')';
  text[at++] = ' ';
  text[at++] = 'f';
  text[at++] = 'a';
  text[at++] = 'i';
  text[at++] = 'l';
  text[at++] = 'e';
  text[at++] = 'd';
  text[at++] = '\n';
  text[at] = 0;
  say(text);
  ExitProcess((UINT)check);
}

#define CHECK(cond)          \
  do {                       \
    check++;                 \
    if (!(cond)) fail(__LINE__); \
  } while (0)

/* Does the object answer this interface? */
static int answers(IUnknown *p, const GUID *iid) {
  void *out = NULL;
  HRESULT hr = p->lpVtbl->QueryInterface(p, iid, &out);
  if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
  return hr == S_OK && out != NULL;
}

static int refuses(IUnknown *p, const GUID *iid) {
  void *out = (void *)(UINT_PTR)0xdead;
  HRESULT hr = p->lpVtbl->QueryInterface(p, iid, &out);
  if (hr == S_OK && out && out != (void *)(UINT_PTR)0xdead)
    ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
  return hr == E_NOINTERFACE && out == NULL;
}

int main(void) {
  CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);

  /* The class object: in-process only. */
  IClassFactory *fac = NULL;
  CHECK(CoGetClassObject(&CLSID_ThreadMgr, CLSCTX_INPROC_SERVER, NULL, &IID_CF, (void **)&fac) ==
        S_OK);
  CHECK(fac != NULL);
  void *server = (void *)(UINT_PTR)0xdead;
  CHECK(CoGetClassObject(&CLSID_ThreadMgr, CLSCTX_LOCAL_SERVER, NULL, &IID_CF, &server) ==
        REGDB_E_CLASSNOTREG);
  CHECK(answers((IUnknown *)fac, &IID_UNK));
  CHECK(refuses((IUnknown *)fac, &IID_ITfThreadMgr));
  CHECK(IClassFactory_LockServer(fac, TRUE) == S_OK);
  CHECK(IClassFactory_LockServer(fac, FALSE) == S_OK);

  /* The thread's manager, which is one object however often it is
     created. */
  ITfThreadMgr *mgr = NULL;
  CHECK(CoCreateInstance(&CLSID_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr,
                         (void **)&mgr) == S_OK);
  CHECK(mgr != NULL);
  ITfThreadMgr *again = NULL;
  CHECK(CoCreateInstance(&CLSID_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr,
                         (void **)&again) == S_OK);
  CHECK(again == mgr);
  if (again) ITfThreadMgr_Release(again);

  /* What it answers. */
  CHECK(answers((IUnknown *)mgr, &IID_UNK));
  CHECK(answers((IUnknown *)mgr, &IID_ITfThreadMgrEx));
  CHECK(answers((IUnknown *)mgr, &IID_ITfSource));
  CHECK(answers((IUnknown *)mgr, &IID_ITfKeystrokeMgr));
  CHECK(answers((IUnknown *)mgr, &IID_ITfMessagePump));
  CHECK(answers((IUnknown *)mgr, &IID_ITfCompartmentMgr));
  CHECK(answers((IUnknown *)mgr, &IID_ITfUIElementMgr));
  CHECK(refuses((IUnknown *)mgr, &IID_DISP));
  CHECK(refuses((IUnknown *)mgr, &IID_MARSHAL));

  /* Client ids. Only the status is checked: the id Windows hands back
     depends on what the program did before it (measured: 32 twice in one
     order, zero twice in another, and zero after a call that failed), so
     no program can be relying on a particular value. gala hands the
     thread one non-zero id and answers with it every time. A call with
     nowhere to put the id fails; the failure Windows picks varies the
     same way (E_INVALIDARG in two of the three orders), so only the
     failing is checked. */
  TfClientId id = 0;
  CHECK(ITfThreadMgr_Activate(mgr, &id) == S_OK);
  TfClientId id2 = 0;
  CHECK(ITfThreadMgr_Activate(mgr, &id2) == S_OK);
  CHECK(ITfThreadMgr_Activate(mgr, NULL) != S_OK);

  /* A document manager, and the context it is born with. */
  ITfDocumentMgr *doc = NULL;
  CHECK(ITfThreadMgr_CreateDocumentMgr(mgr, &doc) == S_OK);
  CHECK(doc != NULL);
  CHECK(ITfThreadMgr_CreateDocumentMgr(mgr, NULL) == E_POINTER);

  ITfContext *top = NULL;
  CHECK(ITfDocumentMgr_GetTop(doc, &top) == S_OK);
  CHECK(top != NULL);
  ITfContext *base = NULL;
  CHECK(ITfDocumentMgr_GetBase(doc, &base) == S_OK);
  CHECK(base == top);
  if (base) ITfContext_Release(base);
  if (top) ITfContext_Release(top);

  /* The enumerator walks what was pushed, which is nothing yet. */
  IEnumTfContexts *empty = NULL;
  CHECK(ITfDocumentMgr_EnumContexts(doc, &empty) == S_OK);
  CHECK(empty != NULL);
  ITfContext *nothing = NULL;
  ULONG got = 1;
  CHECK(IEnumTfContexts_Next(empty, 1, &nothing, &got) == S_FALSE);
  CHECK(got == 0 && nothing == NULL);
  CHECK(IEnumTfContexts_Reset(empty) == S_OK);
  IEnumTfContexts_Release(empty);

  /* Nothing above the last context to pop. */
  CHECK(ITfDocumentMgr_Pop(doc, 0) == E_FAIL);

  /* A context of a program's own, with no text store behind it. */
  ITfContext *ctx = NULL;
  TfEditCookie cookie = 0;
  CHECK(ITfDocumentMgr_CreateContext(doc, id, 0, NULL, &ctx, &cookie) == S_OK);
  CHECK(ctx != NULL);
  ITfDocumentMgr *owner = NULL;
  CHECK(ITfContext_GetDocumentMgr(ctx, &owner) == S_OK);
  CHECK(owner == doc);
  if (owner) ITfDocumentMgr_Release(owner);

  CHECK(ITfDocumentMgr_Push(doc, ctx) == S_OK);
  ITfContext *now = NULL;
  CHECK(ITfDocumentMgr_GetTop(doc, &now) == S_OK);
  CHECK(now == ctx);
  if (now) ITfContext_Release(now);

  IEnumTfContexts *one = NULL;
  CHECK(ITfDocumentMgr_EnumContexts(doc, &one) == S_OK);
  ITfContext *walked = NULL;
  got = 0;
  CHECK(IEnumTfContexts_Next(one, 1, &walked, &got) == S_OK);
  CHECK(got == 1 && walked == ctx);
  if (walked) ITfContext_Release(walked);
  IEnumTfContexts_Release(one);

  /* One pushed context is the last one: Pop leaves it. */
  CHECK(ITfDocumentMgr_Pop(doc, 0) == E_FAIL);

  /* The focus. */
  ITfDocumentMgr *focus = (ITfDocumentMgr *)(UINT_PTR)0xdead;
  CHECK(ITfThreadMgr_GetFocus(mgr, &focus) == S_FALSE);
  CHECK(focus == NULL);
  CHECK(ITfThreadMgr_SetFocus(mgr, doc) == S_OK);
  CHECK(ITfThreadMgr_GetFocus(mgr, &focus) == S_OK);
  CHECK(focus == doc);
  if (focus) ITfDocumentMgr_Release(focus);

  /* The thread's document managers. */
  IEnumTfDocumentMgrs *docs = NULL;
  CHECK(ITfThreadMgr_EnumDocumentMgrs(mgr, &docs) == S_OK);
  ITfDocumentMgr *first = NULL;
  got = 0;
  CHECK(IEnumTfDocumentMgrs_Next(docs, 1, &first, &got) == S_OK);
  CHECK(got == 1 && first != NULL);
  if (first) ITfDocumentMgr_Release(first);
  IEnumTfDocumentMgrs_Release(docs);

  /* No thread of a program holds the input focus for a text service. */
  BOOL thread_focus = TRUE;
  CHECK(ITfThreadMgr_IsThreadFocus(mgr, &thread_focus) == S_OK);

  /* Deactivate answers the same however often it is called. */
  CHECK(ITfThreadMgr_Deactivate(mgr) == S_OK);
  CHECK(ITfThreadMgr_Deactivate(mgr) == S_OK);

  ITfContext_Release(ctx);
  ITfDocumentMgr_Release(doc);
  ITfThreadMgr_Release(mgr);
  IClassFactory_Release(fac);
  CoUninitialize();
  say("msctf_test: ok\n");
  return 0;
}
