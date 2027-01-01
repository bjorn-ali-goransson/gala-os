/* App containers: programs that reach only what names their package, or a
 * capability they were given. The expected values are Windows 11's, the same
 * for x64 and x86 programs.
 *
 * - names(): a package's and a capability's SID from its name, and the
 *   user's list of package names.
 * - tokens(): what CreateAppContainerToken and NtCreateLowBoxToken take,
 *   and what the token they make says of itself.
 * - access(): who may do what. A container's program needs the user's own
 *   permission and, beside it, one for its package, for all packages or for
 *   an enabled capability; nothing denies those, and nobody being named (no
 *   list at all) is nobody of them. A label counts for it as if it were of
 *   medium integrity. An ordinary program below medium integrity has no
 *   access at all to what names a package.
 * - programs(): what one started in a container finds: its own token,
 *   folders, named objects, pipes, files and keys, and its own children.
 * - profiles(): a package's folder and key.
 *
 * Prints every check that differs, then "appcontainer_test: ok (N checks)"
 * or how many differ. Started with an argument it is a program inside.
 * build.sh builds it with mingw, for x86 too (wow64_appcontainer_test). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef NAME
#define NAME "appcontainer_test"
#endif

#define SECURITY_CAPABILITIES_ATTRIBUTE 0x20009
#define ALL_PACKAGES_POLICY 0x2000f
#define NOT_APPCONTAINER 4250
#define ALREADY 0x800700b7u
#define INVALID 0x80070057u
#define UNKNOWN 0x80070002u

/* TOKEN_INFORMATION_CLASS */
enum { IS_CONTAINER = 29, CAPABILITIES = 30, PACKAGE = 31, NUMBER = 32, ATTRIBUTES = 39, RESTRICTED = 40, SANDBOXED = 47 };

typedef HRESULT(WINAPI *Derive)(PCWSTR, PSID *);
typedef BOOL(WINAPI *DeriveCapability)(LPCWSTR, PSID **, DWORD *, PSID **, DWORD *);
typedef HRESULT(WINAPI *Register)(PSID, LPCWSTR, LPCWSTR);
typedef HRESULT(WINAPI *Unregister)(PSID);
typedef HRESULT(WINAPI *Lookup)(PSID, LPWSTR *);
typedef void(WINAPI *Free)(void *);
typedef BOOL(WINAPI *MakeToken)(HANDLE, SECURITY_CAPABILITIES *, HANDLE *);
typedef LONG(NTAPI *LowBox)(HANDLE *, HANDLE, ACCESS_MASK, void *, PSID, ULONG, SID_AND_ATTRIBUTES *, ULONG, HANDLE *);
typedef BOOL(WINAPI *ObjectPath)(HANDLE, PSID, ULONG, LPWSTR, ULONG *);
typedef BOOL(WINAPI *Membership)(HANDLE, PSID, DWORD, BOOL *);
typedef BOOL(WINAPI *Capability)(HANDLE, PSID, BOOL *);
typedef HRESULT(WINAPI *CreateProfile)(PCWSTR, PCWSTR, PCWSTR, SID_AND_ATTRIBUTES *, DWORD, PSID *);
typedef HRESULT(WINAPI *DeleteProfile)(PCWSTR);
typedef HRESULT(WINAPI *Folder)(PCWSTR, PWSTR *);
typedef HRESULT(WINAPI *RegistryLocation)(REGSAM, HKEY *);
typedef LONG(NTAPI *QueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);

static Derive derive;
static DeriveCapability derive_capability;
static Register enter;
static Unregister leave;
static Lookup lookup;
static Free free_name;
static MakeToken make;
static LowBox low_box;
static ObjectPath object_path;
static Membership membership;
static Capability capability;
static CreateProfile create_profile;
static DeleteProfile delete_profile;
static Folder folder;
static RegistryLocation registry_location;
static QueryObject query_object;
static NTSTATUS(NTAPI *query_attributes)(OBJECT_ATTRIBUTES *, void *), (NTAPI *query_full)(OBJECT_ATTRIBUTES *, void *);

static int checks, differ;
static BYTE user_buffer[256];
static PSID user;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got == want) return;
    differ++;
    printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
}

/* A call that must succeed (0) or fail with an error. */
#define CALL(what, call, want)                      \
    do {                                            \
        SetLastError(0);                            \
        BOOL it_worked = (call) != 0;               \
        DWORD its_error = GetLastError();           \
        is(what, it_worked ? 0 : its_error, want);  \
    } while (0)

static void text_is(const char *what, const WCHAR *got, const WCHAR *want) {
    checks++;
    if (got && !wcscmp(got, want)) return;
    differ++;
    printf(NAME ": check %d (%s): got \"%ls\", not \"%ls\"\n", checks, what, got ? got : L"(null)", want);
}

static PSID sid(const WCHAR *text) {
    PSID s = NULL;
    if (!ConvertStringSidToSidW(text, &s)) is("a SID", GetLastError(), 0);
    return s;
}

static WCHAR *sid_text(PSID s) {
    LPWSTR t = NULL;
    if (!s || !ConvertSidToStringSidW(s, &t)) return L"(no SID)";
    return t;
}

static PSECURITY_DESCRIPTOR descriptor(const WCHAR *text) {
    PSECURITY_DESCRIPTOR d = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, &d, NULL)) {
        is("a descriptor", GetLastError(), 0);
        printf("  %ls\n", text);
    }
    return d;
}

/* `format` with $U the user's SID, $P the package's, $R registryRead's. */
static const WCHAR *filled(const WCHAR *format, PSID package) {
    static WCHAR out[2000];
    WCHAR *o = out;
    for (; *format; format++) {
        if (*format != L'$') {
            *o++ = *format;
            continue;
        }
        format++;
        const WCHAR *with = *format == L'U' ? sid_text(user) : *format == L'P' ? sid_text(package)
            : L"S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681";
        wcscpy(o, with);
        o += wcslen(with);
    }
    *o = 0;
    return out;
}

/* ---- names ---- */

#define DIGITS L"0123456789012345678901234567890123456789012345678901234567890123"
#define MAPPINGS L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings\\"
#define STORAGE L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Storage\\"

static void names(void) {
    static const struct { const WCHAR *name, *sid; } packages[] = {
        { L"gala.test", L"S-1-15-2-1194969065-780256119-118894853-947416612-499507700-1277658467-3498949638" },
        { L"GALA.Test", L"S-1-15-2-1194969065-780256119-118894853-947416612-499507700-1277658467-3498949638" },
        { L"a", L"S-1-15-2-3937069567-81109666-199193729-4036909440-616594969-3159470276-4124008600" },
        { L"with space", L"S-1-15-2-2445334588-2498235562-1004852974-4191547449-186835846-3564465254-99594804" },
        { L"back\\slash", L"S-1-15-2-3369987405-2658810772-3212019826-1421268160-1314456188-2850524785-3042159248" },
        { L"sl/ash", L"S-1-15-2-2883278451-4274974304-1939703584-639830114-46198251-3928835740-3470189471" },
        { L"trailing.", L"S-1-15-2-1003149924-1068749462-3387328840-1731436875-2190624883-350474139-4287026822" },
        { L"\x00c9T\x00c9", L"S-1-15-2-1972605857-2546976566-2778721976-2161016213-1013326141-630064605-1534118777" },
        { L"\x00e9t\x00e9", L"S-1-15-2-1972605857-2546976566-2778721976-2161016213-1013326141-630064605-1534118777" },
        { DIGITS, L"S-1-15-2-518102816-2958912419-3614872681-2614680433-2288731447-1517348773-822885531" },
    };
    for (size_t i = 0; i < ARRAYSIZE(packages); i++) {
        PSID s = NULL;
        is("a package's name", derive(packages[i].name, &s), 0);
        text_is("a package's SID", sid_text(s), packages[i].sid);
        FreeSid(s);
    }
    const WCHAR *bad[] = { L"", DIGITS L"4", NULL };
    for (int i = 0; i < 3; i++) {
        PSID s = (PSID)0x1234;
        is("no name for a package", (DWORD)derive(bad[i], &s), INVALID);
        is("nothing given then", (ULONG_PTR)s, i == 2 ? (ULONG_PTR)s : 0x1234);
    }
    static const struct { const WCHAR *name, *capability, *hash; } capabilities[] = {
        { L"registryRead", NULL, L"1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681" },
        { L"lpacChromeInstallFiles", NULL, L"2302894289-466761758-1166120688-1039016420-2430351297-4240214049-4028510897-3317428798" },
        { L"LPACCHROMEINSTALLFILES", NULL, L"2302894289-466761758-1166120688-1039016420-2430351297-4240214049-4028510897-3317428798" },
        { L"\x00e9t\x00e9", NULL, L"3475488681-2006447673-684997537-753981693-782383801-1415179598-2449142972-1700117112" },
        { L"internetClient", L"S-1-15-3-1", L"2779705173-1925339129-2667939958-2414465498-3395756507-4015878651-158944808-788332705" },
        { L"INTERNETCLIENT", L"S-1-15-3-1", L"2779705173-1925339129-2667939958-2414465498-3395756507-4015878651-158944808-788332705" },
        { L"internetClientServer", L"S-1-15-3-2", L"309259276-1558928059-2828253251-1567535764-1640198682-3321378364-2265860830-2415090742" },
        { L"privateNetworkClientServer", L"S-1-15-3-3", L"3451683122-3669176405-2623206703-410298525-609685457-245256422-1312352757-4006057415" },
        { L"picturesLibrary", L"S-1-15-3-4", L"1406971207-126784377-3203782471-3962216065-3911221394-2948374907-2464319569-1634326943" },
        { L"videosLibrary", L"S-1-15-3-5", L"3951209665-2909853094-1704132547-2470142594-2985570362-3729008898-3515249751-304697738" },
        { L"musicLibrary", L"S-1-15-3-6", L"3863518393-3626451890-3669443474-1999530499-2406597458-1735372251-1080155281-741764760" },
        { L"documentsLibrary", L"S-1-15-3-7", L"4090599227-2031128978-4197150514-3106696474-3598308373-297001435-2835591233-1745192457" },
        { L"enterpriseAuthentication", L"S-1-15-3-8", L"1254246026-2307176119-3817577965-2076242866-2452291298-4213526789-1884648706-2393659593" },
        { L"sharedUserCertificates", L"S-1-15-3-9", L"2054765966-1632741161-2974110423-2018311271-2881354204-304237130-464421340-1092510287" },
        { L"removableStorage", L"S-1-15-3-10", L"1727008254-3289416835-1480208692-481164861-734055790-346467174-210577168-3440148169" },
        { L"appointments", L"S-1-15-3-11", L"3206565827-2991827804-2894052746-2323054194-1177664632-1286603069-1189849485-1972712703" },
        { L"contacts", L"S-1-15-3-12", L"3940324700-2858494370-2345038474-1357291012-3714428700-1390950899-1148638500-3083056261" },
    };
    for (size_t i = 0; i < ARRAYSIZE(capabilities); i++) {
        PSID *groups = NULL, *own = NULL;
        DWORD group_count = 0, own_count = 0;
        WCHAR want[300];
        CALL("a capability's name", derive_capability(capabilities[i].name, &groups, &group_count, &own, &own_count), 0);
        is("its group", group_count, 1);
        is("its capability", own_count, 1);
        if (group_count != 1 || own_count != 1) continue;
        swprintf(want, 300, L"S-1-5-32-%ls", capabilities[i].hash);
        text_is("a capability's group", sid_text(groups[0]), want);
        swprintf(want, 300, L"S-1-15-3-1024-%ls", capabilities[i].hash);
        text_is("a capability's SID", sid_text(own[0]), capabilities[i].capability ? capabilities[i].capability : want);
        LocalFree(groups[0]);
        LocalFree(own[0]);
        LocalFree(groups);
        LocalFree(own);
    }

    /* The user's list of package names. */
    PSID s = NULL, everyone = sid(L"S-1-1-0");
    WCHAR key[600], value[100];
    DWORD size;
    LPWSTR name = (LPWSTR)0x1234;
    derive(L"gala.test.list", &s);
    swprintf(key, 600, MAPPINGS L"%ls", sid_text(s));
    leave(s);
    is("looking up an unknown one", (DWORD)lookup(s, &name), UNKNOWN);
    is("nothing given then", (ULONG_PTR)name, 0x1234);
    is("taking out an unknown one", (DWORD)leave(s), UNKNOWN);
    is("an empty name", (DWORD)enter(s, L"", L"x"), INVALID);
    is("a new one", (DWORD)enter(s, L"gala.test.list", L"First"), 0);
    size = sizeof value;
    is("its name in the registry", RegGetValueW(HKEY_CURRENT_USER, key, L"Moniker", RRF_RT_REG_SZ, NULL, value, &size), 0);
    text_is("its name", value, L"gala.test.list");
    is("there already", (DWORD)enter(s, L"gala.other", L"Second"), ALREADY);
    size = sizeof value;
    is("its title in the registry", RegGetValueW(HKEY_CURRENT_USER, key, L"DisplayName", RRF_RT_REG_SZ, NULL, value, &size), 0);
    text_is("its new title", value, L"Second");
    is("looking it up", (DWORD)lookup(s, &name), 0);
    text_is("the name it has", name, L"gala.test.list");
    free_name(name);
    is("no package", (DWORD)lookup(everyone, &name), 0x80070000u | NOT_APPCONTAINER);
    is("taking it out", (DWORD)leave(s), 0);
    is("its key is gone", RegGetValueW(HKEY_CURRENT_USER, key, L"Moniker", RRF_RT_REG_SZ, NULL, NULL, NULL), 2);
}

/* ---- tokens ---- */

static BYTE information[65536];

static DWORD query(HANDLE token, int class) {
    DWORD n = 0;
    memset(information, 0, 256);
    SetLastError(0);
    return GetTokenInformation(token, class, information, sizeof information, &n) ? 0 : GetLastError();
}

static DWORD number_of(HANDLE token, int class) {
    is("a number of a token", query(token, class), 0);
    return *(DWORD *)information;
}

/* A token that is restricted says so, but not to a 32-bit program. */
static void restricted_is(const char *what, HANDLE token, DWORD want) {
#ifdef _WIN64
    is(what, number_of(token, RESTRICTED), want);
#else
    (void)want;
    is(what, query(token, RESTRICTED), ERROR_INVALID_PARAMETER);
#endif
}

static ACCESS_MASK access_of(HANDLE h) {
    ULONG basic[14] = { 0 };
    query_object(h, 0, basic, sizeof basic, NULL);
    return basic[1];
}

static HANDLE impersonation(HANDLE token, SECURITY_IMPERSONATION_LEVEL level) {
    HANDLE t = NULL;
    CALL("an impersonation token", DuplicateTokenEx(token, TOKEN_ALL_ACCESS, NULL, level, TokenImpersonation, &t), 0);
    return t;
}

/* A copy of a token at an integrity level. */
static HANDLE at_level(HANDLE token, const WCHAR *level) {
    HANDLE t = NULL;
    TOKEN_MANDATORY_LABEL label = { { sid(level), SE_GROUP_INTEGRITY } };
    CALL("a copy of a token", DuplicateTokenEx(token, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &t), 0);
    CALL("its integrity", SetTokenInformation(t, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(label.Label.Sid)), 0);
    return t;
}

static HANDLE boxed(HANDLE token, PSID package, DWORD count, SID_AND_ATTRIBUTES *capabilities) {
    SECURITY_CAPABILITIES c = { package, capabilities, count, 0 };
    HANDLE t = NULL;
    CALL("a container's token", make(token, &c, &t), 0);
    return t;
}

/* A token's groups as text, without its integrity level. */
static WCHAR *groups_text(HANDLE token, int class) {
    static WCHAR texts[4][8000];
    static int turn;
    WCHAR *text = texts[turn = (turn + 1) % 4];
    *text = 0;
    is("a token's groups", query(token, class), 0);
    TOKEN_GROUPS *g = (TOKEN_GROUPS *)information;
    for (DWORD i = 0; i < g->GroupCount; i++) {
        if (g->Groups[i].Attributes & SE_GROUP_INTEGRITY) continue;
        swprintf(text + wcslen(text), 300, L"%ls/%lx ", sid_text(g->Groups[i].Sid), g->Groups[i].Attributes);
    }
    return text;
}

/* An access control list as text. */
static WCHAR *list_text(PACL list) {
    static WCHAR texts[4][4000];
    static int turn;
    WCHAR *text = texts[turn = (turn + 1) % 4];
    *text = 0;
    if (!list) return wcscpy(text, L"none");
    for (DWORD i = 0; i < list->AceCount; i++) {
        ACCESS_ALLOWED_ACE *a = NULL;
        GetAce(list, i, (void **)&a);
        swprintf(text + wcslen(text), 400, L"(%x;%x;%lx;%ls)", a->Header.AceType, a->Header.AceFlags, a->Mask, sid_text((PSID)&a->SidStart));
    }
    return text;
}

static WCHAR *default_list(HANDLE token) {
    is("a token's default list", query(token, TokenDefaultDacl), 0);
    return list_text(*(PACL *)information);
}

/* What is there of an object's descriptor: its list, or its label. */
static WCHAR *object_list(HANDLE object, SE_OBJECT_TYPE type, SECURITY_INFORMATION what) {
    PACL list = NULL;
    PSECURITY_DESCRIPTOR d = NULL;
    BOOL label = what == LABEL_SECURITY_INFORMATION;
    is("an object's descriptor", GetSecurityInfo(object, type, what, NULL, NULL, label ? NULL : &list, label ? &list : NULL, &d), 0);
    return list_text(list);
}

/* What the source has, with one more entry for the package. */
static WCHAR *with_package(const WCHAR *list, PSID package, ACCESS_MASK mask) {
    static WCHAR text[4000];
    swprintf(text, 4000, L"%ls(0;0;%lx;%ls)", list, mask, sid_text(package));
    return text;
}

static void refused(const char *what, HANDLE token, PSID package, DWORD count, SID_AND_ATTRIBUTES *capabilities, DWORD want) {
    SECURITY_CAPABILITIES c = { package, capabilities, count, 0 };
    HANDLE t = (HANDLE)0x1234;
    CALL(what, make(token, &c, &t), want);
    is("no token then", (ULONG_PTR)t, 0);
}

static void tokens(void) {
    HANDLE own, t, second;
    PSID package = NULL, other = NULL;
    SID_AND_ATTRIBUTES given[2] = { { sid(L"S-1-15-3-1"), 4 }, { sid(L"S-1-15-3-3"), 0 } };
    SID_AND_ATTRIBUTES one[1];
    derive(L"gala.test.token", &package);
    derive(L"gala.test.other", &other);
    is("the process's token", OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own), 1);

    /* What it takes. */
    static const struct { DWORD access, want; } opened[] = {
        { TOKEN_DUPLICATE, 5 }, { TOKEN_QUERY, 5 }, { TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, 5 },
        { TOKEN_DUPLICATE | TOKEN_QUERY, 0 },
    };
    for (size_t i = 0; i < ARRAYSIZE(opened); i++) {
        SECURITY_CAPABILITIES c = { package, NULL, 0, 0 };
        OpenProcessToken(GetCurrentProcess(), opened[i].access, &t);
        second = NULL;
        CALL("a token opened for less", make(t, &c, &second), opened[i].want);
        if (opened[i].want == 0) is("the new handle's access", access_of(second), TOKEN_ALL_ACCESS);
        CloseHandle(second);
        CloseHandle(t);
    }
    refused("no handle", (HANDLE)0x7ff4, package, 0, NULL, ERROR_INVALID_HANDLE);
    static const struct { const WCHAR *package; DWORD want; } packages[] = {
        { L"S-1-1-0", NOT_APPCONTAINER }, { L"S-1-15-2-1", NOT_APPCONTAINER }, { L"S-1-15-2-1-2-3-4-5-6", NOT_APPCONTAINER },
        { L"S-1-15-2-1-2-3-4-5-6-7-8", NOT_APPCONTAINER }, { L"S-1-15-3-1", NOT_APPCONTAINER },
    };
    for (size_t i = 0; i < ARRAYSIZE(packages); i++) refused("no package's SID", own, sid(packages[i].package), 0, NULL, packages[i].want);
    static const WCHAR *no_capabilities[] = { L"S-1-1-0", L"S-1-5-32-1-2-3-4-5-6-7-8", L"S-1-15-2-1" };
    for (size_t i = 0; i < ARRAYSIZE(no_capabilities); i++) {
        one[0] = (SID_AND_ATTRIBUTES){ sid(no_capabilities[i]), 4 };
        refused("no capability's SID", own, package, 1, one, ERROR_INVALID_PARAMETER);
    }
    SID_AND_ATTRIBUTES twice[2] = { given[0], { given[0].Sid, 0 } };
    refused("a capability twice", own, package, 2, twice, ERROR_INVALID_PARAMETER);
    for (int level = SecurityAnonymous; level <= SecurityDelegation; level++) {
        SECURITY_CAPABILITIES c = { package, given, 2, 0 };
        t = impersonation(own, level);
        second = NULL;
        CALL("of an impersonation token", make(t, &c, &second), level < SecurityImpersonation ? ERROR_BAD_IMPERSONATION_LEVEL : 0);
        if (second) is("is a primary one", number_of(second, TokenType), TokenPrimary);
        CloseHandle(second);
        CloseHandle(t);
    }

    /* What it makes. */
    t = boxed(own, package, 2, given);
    is("a container's", number_of(t, IS_CONTAINER), 1);
    is("the source is none", number_of(own, IS_CONTAINER), 0);
    is("sandboxed", number_of(t, SANDBOXED), 1);
    is("the source is not", number_of(own, SANDBOXED), 0);
    restricted_is("not restricted", t, 0);
    is("a primary one", number_of(t, TokenType), TokenPrimary);
    is("has restrictions", number_of(t, TokenHasRestrictions) & 0xff, 1);
    is("the policy for labels", number_of(t, TokenMandatoryPolicy), TOKEN_MANDATORY_POLICY_NO_WRITE_UP);
    is("the elevation type", number_of(t, TokenElevationType), number_of(own, TokenElevationType));
    is("the session", number_of(t, TokenSessionId), number_of(own, TokenSessionId));
    is("the integrity", query(t, TokenIntegrityLevel), 0);
    text_is("low", sid_text(((TOKEN_MANDATORY_LABEL *)information)->Label.Sid), L"S-1-16-4096");
    is("its attributes", ((TOKEN_MANDATORY_LABEL *)information)->Label.Attributes, SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED);
    is("the package", query(t, PACKAGE), 0);
    is("the package's SID", EqualSid(*(PSID *)information, package), 1);
    is("the source's", query(own, PACKAGE), 0);
    is("none", (ULONG_PTR) * (PSID *)information, 0);
    text_is("the capabilities", groups_text(t, CAPABILITIES), L"S-1-15-3-1/4 S-1-15-3-3/0 ");
    text_is("the source's", groups_text(own, CAPABILITIES), L"");
    text_is("the groups", groups_text(t, TokenGroups), groups_text(own, TokenGroups));
    text_is("the default list", default_list(t), with_package(default_list(own), package, GENERIC_ALL));
    is("the privileges", query(t, TokenPrivileges), 0);
    TOKEN_PRIVILEGES *held = (TOKEN_PRIVILEGES *)information;
    int others = 0, notify = 0;
    for (DWORD i = 0; i < held->PrivilegeCount; i++) {
        if (held->Privileges[i].Luid.LowPart == 23) notify = held->Privileges[i].Attributes;
        else if (held->Privileges[i].Luid.LowPart != 33) others++;
    }
    is("SeChangeNotifyPrivilege", notify, 3);
    is("and no others but SeIncreaseWorkingSetPrivilege", others, 0);
    text_is("the token's own list", object_list(t, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION),
            with_package(object_list(own, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), package, TOKEN_ALL_ACCESS));

    /* One number for each package. */
    DWORD number = number_of(t, NUMBER);
    is("a number", number != 0, 1);
    is("the source has none", number_of(own, NUMBER), 0);
    second = boxed(own, package, 0, NULL);
    is("the same package's", number_of(second, NUMBER), number);
    CloseHandle(second);
    second = boxed(own, other, 0, NULL);
    is("another package's", number_of(second, NUMBER) != number, 1);
    CloseHandle(second);

    /* Of a container's: only the same again, which makes nothing. */
    SID_AND_ATTRIBUTES turned[2] = { given[1], given[0] }, enabled[2] = { given[0], { given[1].Sid, 4 } };
    SECURITY_CAPABILITIES same = { package, turned, 2, 0 };
    second = (HANDLE)0x1234;
    CALL("of the same container's", make(t, &same, &second), 0);
    is("nothing is made: it is one already", (ULONG_PTR)second, 0);
    refused("the same package without its capabilities", t, package, 0, NULL, ERROR_INVALID_PARAMETER);
    refused("the same package with one capability", t, package, 1, given, ERROR_INVALID_PARAMETER);
    refused("the same package with another enabled", t, package, 2, enabled, ERROR_INVALID_PARAMETER);
    refused("of another container's", t, other, 2, given, ERROR_INVALID_PARAMETER);
    /* Of a restricted one, and copies. */
    HANDLE copy = NULL;
    CALL("a copy", DuplicateTokenEx(t, 0, NULL, SecurityIdentification, TokenImpersonation, &copy), 0);
    is("is a container's too", number_of(copy, IS_CONTAINER), 1);
    text_is("with its capabilities", groups_text(copy, CAPABILITIES), L"S-1-15-3-1/4 S-1-15-3-3/0 ");
    CloseHandle(copy);
    CALL("a restricted copy", CreateRestrictedToken(t, 0, 0, NULL, 0, NULL, 0, NULL, &copy), 0);
    is("is a container's too", number_of(copy, NUMBER), number);
    CloseHandle(copy);
    SID_AND_ATTRIBUTES restricting[1] = { { sid(L"S-1-1-0"), 0 } };
    HANDLE limited = NULL;
    CALL("a restricted token", CreateRestrictedToken(own, 0, 0, NULL, 0, NULL, 1, restricting, &limited), 0);
    second = boxed(limited, package, 0, NULL);
    restricted_is("of a restricted one", second, 1);
    text_is("restricted alike", groups_text(second, TokenRestrictedSids), L"S-1-1-0/7 ");
    CloseHandle(second);
    HANDLE untrusted = at_level(own, L"S-1-16-0");
    second = boxed(untrusted, package, 0, NULL);
    query(second, TokenIntegrityLevel);
    text_is("low even of an untrusted one", sid_text(((TOKEN_MANDATORY_LABEL *)information)->Label.Sid), L"S-1-16-4096");
    CloseHandle(second);

    /* The service itself. (A 32-bit program's handle is always written.) */
#ifdef _WIN64
    const ULONG_PTR untouched = 0x1234;
#else
    const ULONG_PTR untouched = 0;
#endif
    HANDLE for_query = NULL, made;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &for_query);
#define LOW(what, want, ...)                                          \
    do {                                                              \
        made = (HANDLE)0x1234;                                        \
        is(what, (DWORD)low_box(&made, __VA_ARGS__), (DWORD)(want));  \
        if (want) is("nothing given then", (ULONG_PTR)made, untouched); \
    } while (0)
    LOW("a handle without TOKEN_DUPLICATE", 0xc0000022, for_query, TOKEN_ALL_ACCESS, NULL, package, 0, NULL, 0, NULL);
    LOW("no token", 0xc0000008, NULL, TOKEN_ALL_ACCESS, NULL, package, 0, NULL, 0, NULL);
    LOW("no package", 0xc000000d, own, TOKEN_ALL_ACCESS, NULL, NULL, 0, NULL, 0, NULL);
    /* Not on Windows: build 26100 goes down with this call, the whole
     * machine (later builds answer as here). */
    if (GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "GalaConsoleCreate"))
        LOW("a count without capabilities", 0xc0000030, own, TOKEN_ALL_ACCESS, NULL, package, 1, NULL, 0, NULL);
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL), none = (HANDLE)0x7ff4;
    LOW("a handle that is no directory's", 0xc000000d, own, TOKEN_ALL_ACCESS, NULL, package, 0, NULL, 1, &event);
    LOW("no handle", 0xc0000008, own, TOKEN_ALL_ACCESS, NULL, package, 0, NULL, 1, &none);
    LOW("a container's token", 0xc0000022, t, TOKEN_ALL_ACCESS, NULL, package, 2, given, 0, NULL);
    LOW("a container's token for another", 0xc0000022, t, TOKEN_ALL_ACCESS, NULL, other, 0, NULL, 0, NULL);
    static const struct { DWORD asked, got; } access[] = {
        { 0, TOKEN_ALL_ACCESS }, { TOKEN_QUERY, TOKEN_QUERY }, { MAXIMUM_ALLOWED, TOKEN_ALL_ACCESS },
    };
    for (size_t i = 0; i < ARRAYSIZE(access); i++) {
        LOW("a token", 0, own, access[i].asked, NULL, package, 0, NULL, 0, NULL);
        is("the access asked for", access_of(made), access[i].got);
        CloseHandle(made);
    }
    CloseHandle(t);
}

/* ---- access ---- */

#define A FILE_ALL_ACCESS
#define R FILE_GENERIC_READ
#define W FILE_GENERIC_WRITE
#define RX (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
#define OWNER (READ_CONTROL | WRITE_DAC)
#define NO_W 0xd00e9 /* everything but what writing needs */

/* What `token` may do with `text`'s object: as much as it can get is
 * `want`, so each request within it is granted and every other refused. */
static void may(const char *who, HANDLE token, const WCHAR *text, DWORD want) {
    static const DWORD requests[] = { MAXIMUM_ALLOWED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ALL_ACCESS, OWNER };
    GENERIC_MAPPING mapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    PSECURITY_DESCRIPTOR d = descriptor(text);
    for (size_t i = 0; i < ARRAYSIZE(requests); i++) {
        PRIVILEGE_SET set[4];
        DWORD size = sizeof set, granted = 0, expected = i == 0 ? want : (want & requests[i]) == requests[i] ? requests[i] : 0;
        BOOL yes = FALSE;
        SetLastError(0);
        BOOL worked = AccessCheck(d, token, requests[i], &mapping, set, &size, &granted, &yes);
        DWORD error = GetLastError();
        checks++;
        if (worked && !!yes == !!expected && granted == expected && (yes || error == ERROR_ACCESS_DENIED)) continue;
        differ++;
        printf(NAME ": check %d: %s asking %ls for %lx: %d %d %lx %lu, not %lx\n", checks, who, text, requests[i], worked, yes, granted, error, expected);
    }
    LocalFree(d);
}

/* AccessCheck itself: what it takes, and how it answers. An answer is the
 * call's worth, the last error, the length, the access and the decision;
 * the last two stay as they were when the call fails. */
static void one_check(const char *who, PSECURITY_DESCRIPTOR d, HANDLE token, DWORD wanted, DWORD room, const WCHAR *want) {
    GENERIC_MAPPING mapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    DWORD set[20], length = room, granted = 0x77;
    BOOL yes = 0x55;
    memset(set, 0xcc, sizeof set);
    SetLastError(0);
    BOOL worked = AccessCheck(d, token, wanted, &mapping, (PRIVILEGE_SET *)set, &length, &granted, &yes);
    DWORD error = GetLastError();
    WCHAR got[80];
    swprintf(got, 80, L"%d %lu %lu %lx %x %lx", worked, error, length, granted, yes, set[0]);
    text_is(who, got, want);
}

static void the_check(void) {
#define ALL_OF_IT L"O:SYG:SYD:(A;;FA;;;WD)"
#define READING L"O:SYG:SYD:(A;;FR;;;WD)"
    HANDLE own, at[4], mute;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own);
    for (int i = 0; i < 4; i++) DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, i, TokenImpersonation, &at[i]);
    HANDLE t = at[SecurityImpersonation];
    DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &mute, TOKEN_IMPERSONATE, FALSE, 0);
    PSECURITY_DESCRIPTOR all = descriptor(ALL_OF_IT), reading = descriptor(READING);
    one_check("a primary token", all, own, 1, 80, L"0 1309 80 77 55 0");
    one_check("an anonymous level", all, at[0], 1, 80, L"0 1346 80 77 55 0");
    one_check("identification", all, at[1], 1, 80, L"1 0 80 1 1 0");
    one_check("delegation", all, at[3], 1, 80, L"1 0 80 1 1 0");
    one_check("a token not to be asked", all, mute, 1, 80, L"0 5 80 77 55 0");
    one_check("no token", all, NULL, 1, 80, L"0 6 80 77 55 0");
    one_check("a generic right", all, t, GENERIC_READ, 80, L"0 1360 80 77 55 0");
    one_check("nothing", all, t, 0, 80, L"1 5 80 0 0 0");
    one_check("a part of it", reading, t, 3, 80, L"1 5 80 0 0 0");
    one_check("the most, and too much", reading, t, MAXIMUM_ALLOWED | 2, 80, L"1 5 80 0 0 0");
    one_check("the most, and some of it", reading, t, MAXIMUM_ALLOWED | 1, 80, L"1 0 80 120089 1 0");
    one_check("auditing", all, t, ACCESS_SYSTEM_SECURITY, 80, L"1 1314 80 0 0 0");
    one_check("a bit nobody gave", all, t, 0x800, 80, L"1 5 80 0 0 0");
    one_check("room for nothing", all, t, 1, 0, L"0 122 20 77 55 cccccccc");
    one_check("almost room", reading, t, 2, 19, L"0 122 20 77 55 cccccccc");
    one_check("just room", all, t, 1, 20, L"1 0 20 1 1 0");
    one_check("no descriptor", NULL, t, 1, 80, L"0 1338 80 77 55 0");
    BYTE odd[40] = { 9 };
    one_check("another revision", odd, t, 1, 80, L"0 1305 80 77 55 0");
    static const struct { const WCHAR *text; DWORD wanted; const WCHAR *want; } more[] = {
        { L"G:SYD:(A;;FA;;;WD)", 1, L"0 1338 80 77 55 0" }, { L"O:SYD:(A;;FA;;;WD)", 1, L"0 1338 80 77 55 0" },
        /* Generic rights in the list stay what they are. */
        { L"O:SYG:SYD:(A;;GA;;;WD)", 1, L"1 5 80 0 0 0" }, { L"O:SYG:SYD:(A;;GR;;;WD)", MAXIMUM_ALLOWED, L"1 0 80 80000000 1 0" },
        { L"O:WDG:SYD:", MAXIMUM_ALLOWED, L"1 0 80 60000 1 0" }, { L"O:SYG:SYD:", MAXIMUM_ALLOWED, L"1 5 80 0 0 0" },
        { L"O:SYG:SY", MAXIMUM_ALLOWED, L"1 0 80 1f01ff 1 0" }, { L"O:SYG:SY", DELETE, L"1 0 80 10000 1 0" },
    };
    for (size_t i = 0; i < ARRAYSIZE(more); i++) {
        PSECURITY_DESCRIPTOR d = descriptor(more[i].text);
        one_check("another descriptor", d, t, more[i].wanted, 80, more[i].want);
        LocalFree(d);
    }
    LocalFree(all);
    LocalFree(reading);
    CloseHandle(mute);
    for (int i = 0; i < 4; i++) CloseHandle(at[i]);
    CloseHandle(own);
}

static void access_rules(void) {
    PSID package = NULL, other = NULL;
    HANDLE own, base = NULL, limited = NULL, without = NULL;
    derive(L"gala.test.access", &package);
    derive(L"gala.test.other", &other);
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own);
    /* Medium, without privileges, whoever runs the test. */
    CALL("a token without privileges", CreateRestrictedToken(at_level(own, L"S-1-16-8192"), DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &base), 0);
    SID_AND_ATTRIBUTES both[2] = { { sid(L"S-1-15-3-1"), SE_GROUP_ENABLED }, { sid(filled(L"$R", NULL)), SE_GROUP_ENABLED } };
    SID_AND_ATTRIBUTES off[1] = { { both[0].Sid, 0 } }, deny[1] = { { both[0].Sid, SE_GROUP_USE_FOR_DENY_ONLY } };
    SID_AND_ATTRIBUTES mine[2] = { { user, 0 }, { sid(L"S-1-1-0"), 0 } };
    CALL("a restricted token", CreateRestrictedToken(base, 0, 0, NULL, 0, NULL, 2, mine, &limited), 0);
    CALL("a token whose user is for denying only", CreateRestrictedToken(base, 0, 1, mine, 0, NULL, 0, NULL, &without), 0);
#define BOX(token, count, capabilities) impersonation(boxed(token, package, count, capabilities), SecurityImpersonation)
    struct { const char *name; HANDLE token; } who[] = {
        { "an ordinary program", impersonation(base, SecurityImpersonation) }, { "a container's", BOX(base, 0, NULL) }, { "one with capabilities", BOX(base, 2, both) },
        { "one with a disabled capability", BOX(base, 1, off) }, { "one with a capability for denying", BOX(base, 1, deny) },
        { "another container's", impersonation(boxed(base, other, 0, NULL), SecurityImpersonation) }, { "a restricted one", BOX(limited, 0, NULL) },
        { "one without its user", BOX(without, 0, NULL) },
    };
#define ALL(x) { x, x, x, x, x, x, x, x }
#define ORDINARY(x) { x, 0, 0, 0, 0, 0, 0, 0 }
#define BY_PACKAGE(x, y) { x, y, y, y, y, 0, y, 0 }
    static const struct { const WCHAR *text; DWORD want[8]; } rules[] = {
        /* the user's permission and the package's */
        { L"O:SYG:SYD:(A;;FA;;;WD)", ORDINARY(A) },
        { L"O:SYG:SYD:(A;;FA;;;$U)", ORDINARY(A) },
        { L"O:SYG:SYD:(A;;FA;;;$P)", ALL(0) },
        { L"O:SYG:SYD:(A;;FA;;;AC)", ALL(0) },
        { L"O:SYG:SYD:(A;;FA;;;S-1-15-2-2)", ALL(0) },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FA;;;$P)", BY_PACKAGE(A, A) },
        { L"O:SYG:SYD:(A;;FA;;;$P)(A;;FA;;;$U)", BY_PACKAGE(A, A) },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FR;;;$P)", BY_PACKAGE(A, R) },
        { L"O:SYG:SYD:(A;;FR;;;$U)(A;;FA;;;$P)", BY_PACKAGE(R, R) },
        { L"O:SYG:SYD:(A;;0x2;;;$U)(A;;0x4;;;$P)", ORDINARY(2) },
        { L"O:SYG:SYD:(A;;0x6;;;$U)(A;;0x4;;;$P)", BY_PACKAGE(6, 4) },
        /* all packages, and all of them the less privileged ones too */
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FR;;;AC)", { A, R, R, R, R, R, R, R } },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FR;;;S-1-15-2-2)", { A, R, R, R, R, R, R, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FR;;;AC)(A;;FW;;;$P)", { A, R | W, R | W, R | W, R | W, R, R | W, 0 } },
        /* capabilities, when enabled */
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FR;;;S-1-15-3-1)", { A, 0, R, 0, 0, 0, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FR;;;$R)", { A, 0, R, 0, 0, 0, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;$U)(A;;FA;;;S-1-15-3-1)S:(ML;;NW;;;ME)", { A, 0, A, 0, 0, 0, 0, 0 } },
        /* nothing denies them */
        { L"O:SYG:SYD:(D;;FW;;;$P)(A;;FA;;;$U)(A;;FA;;;AC)", { A, A, A, A, A, A, A, 0 } },
        { L"O:SYG:SYD:(D;;FW;;;AC)(A;;FA;;;$U)(A;;FA;;;$P)", BY_PACKAGE(A, A) },
        { L"O:SYG:SYD:(D;;FW;;;S-1-15-3-1)(A;;FA;;;$U)(A;;FA;;;$P)", BY_PACKAGE(A, A) },
        { L"O:SYG:SYD:(A;;FA;;;$U)(D;;FW;;;AC)(A;;FA;;;AC)", { A, A, A, A, A, A, A, 0 } },
        /* but the user can be denied */
        { L"O:SYG:SYD:(D;;FW;;;WD)(A;;FA;;;$U)(A;;FA;;;$P)", BY_PACKAGE(NO_W, NO_W) },
        { L"O:SYG:SYD:(D;;FW;;;$U)(A;;FA;;;WD)(A;;FA;;;$P)", { NO_W, NO_W, NO_W, NO_W, NO_W, 0, NO_W, NO_W } },
        /* a list for all, an empty one, none */
        { L"O:SYG:SYD:NO_ACCESS_CONTROL", ORDINARY(A) },
        { L"O:SYG:SY", ORDINARY(A) },
        { L"O:SYG:SYD:", ALL(0) },
        /* the owner's rights are the user's half */
        { L"O:$UG:SYD:", ORDINARY(OWNER) },
        { L"O:$UG:SYD:NO_ACCESS_CONTROL", ORDINARY(A) },
        { L"O:$UG:SYD:(A;;FR;;;$P)", BY_PACKAGE(OWNER, READ_CONTROL) },
        { L"O:$UG:SYD:(A;;FR;;;AC)", { OWNER, READ_CONTROL, READ_CONTROL, READ_CONTROL, READ_CONTROL, READ_CONTROL, READ_CONTROL, 0 } },
        { L"O:$UG:SYD:(A;;FR;;;OW)", ORDINARY(R) },
        { L"O:$UG:SYD:(A;;FA;;;$P)(A;;FR;;;OW)", BY_PACKAGE(R, R) },
        { L"O:$PG:SYD:(A;;FR;;;$U)", ORDINARY(R) },
        /* a restricted one needs all three */
        { L"O:SYG:SYD:(A;;FA;;;AU)(A;;FA;;;$P)", { A, A, A, A, A, 0, 0, A } },
        { L"O:SYG:SYD:(A;;FA;;;RC)(A;;FA;;;$P)", ALL(0) },
    };
    for (size_t i = 0; i < ARRAYSIZE(rules); i++) {
        for (int j = 0; j < 8; j++) may(who[j].name, who[j].token, filled(rules[i].text, package), rules[i].want[j]);
    }

    /* Labels: a container's program is as good as medium for them, and an
     * ordinary one below medium has nothing of what names a package. */
    HANDLE box = boxed(base, package, 0, NULL);
    struct { const char *name; HANDLE token; } levels[] = {
        { "a medium one", impersonation(base, SecurityImpersonation) }, { "a low one", impersonation(at_level(base, L"S-1-16-4096"), SecurityImpersonation) },
        { "an untrusted one", impersonation(at_level(base, L"S-1-16-0"), SecurityImpersonation) }, { "a container's", impersonation(box, SecurityImpersonation) },
        { "an untrusted container's", impersonation(at_level(box, L"S-1-16-0"), SecurityImpersonation) },
    };
    static const struct { const WCHAR *text; DWORD want[5]; } labels[] = {
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NW;;;S-1-16-0)", { A, 0, 0, A, A } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NW;;;LW)", { A, 0, 0, A, A } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NW;;;ME)", { A, 0, 0, A, A } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NWNRNX;;;ME)", { A, 0, 0, A, A } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)", { A, 0, 0, A, A } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NW;;;S-1-16-8193)", { RX, 0, 0, RX, RX } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NW;;;HI)", { RX, 0, 0, RX, RX } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NR;;;HI)", { 0x100020, 0, 0, 0x100020, 0x100020 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NX;;;HI)", { R, 0, 0, R, R } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;$P)S:(ML;;NWNRNX;;;SI)", { 0, 0, 0, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FR;;;AC)S:(ML;;NW;;;ME)", { A, RX, RX, R, R } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FW;;;AC)S:(ML;;NW;;;ME)", { A, RX, RX, W, W } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;FA;;;S-1-15-2-2)S:(ML;;NW;;;HI)", { RX, RX, RX, RX, RX } },
        { L"O:SYG:SYD:(A;;FA;;;WD)S:(ML;;NW;;;ME)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)S:(ML;;NW;;;LW)", { A, A, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)S:(ML;;NW;;;S-1-16-0)", { A, A, A, 0, 0 } },
        { L"O:SYG:SYD:NO_ACCESS_CONTROLS:(ML;;NW;;;LW)", { A, A, RX, 0, 0 } },
        /* what names a package: one entry that allows it, whatever little */
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;$P)", { A, 0, 0, 1, 1 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0;;;$P)", { A, 0, 0, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;OICI;0x1;;;$P)", { A, 0, 0, 1, 1 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;IO;0x1;;;$P)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(D;;0x1;;;$P)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-2-1-2-3-4-5-6-7-8-9-10-11)", { A, 0, 0, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-2-1-2-3)", { A, 0, 0, 0, 0 } },
        /* what does not */
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;AC)", { A, RX, RX, 1, 1 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-2-2)", { A, RX, RX, 1, 1 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-2-3)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-2)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-3-1)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;$R)", { A, RX, RX, 0, 0 } },
        { L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;S-1-15-4-1-2-3-4-5-6-7)", { A, RX, RX, 0, 0 } },
    };
    for (size_t i = 0; i < ARRAYSIZE(labels); i++) {
        for (int j = 0; j < 5; j++) may(levels[j].name, levels[j].token, filled(labels[i].text, package), labels[i].want[j]);
    }
    static const struct { const WCHAR *level; DWORD want; } between[] = { { L"S-1-16-4097", 0 }, { L"S-1-16-8191", 0 }, { L"S-1-16-8192", A } };
    for (size_t i = 0; i < ARRAYSIZE(between); i++) {
        may("one of a level between", impersonation(at_level(base, between[i].level), SecurityImpersonation),
            filled(L"O:SYG:SYD:(A;;FA;;;WD)(A;;0x1;;;$P)S:(ML;;NW;;;LW)", package), between[i].want);
    }

    /* Whose member it is, and what it is capable of. */
    static const struct { const WCHAR *sid; int plain, with, capable, error; } members[] = {
        { L"S-1-1-0", 0, 1, 0, ERROR_INVALID_PARAMETER }, { L"S-1-15-2-1", 0, 0, 0, ERROR_INVALID_PARAMETER },
        { L"S-1-15-3-1", 0, 0, 1, 0 }, { L"S-1-15-3-3", 0, 0, 0, 0 },
    };
    for (size_t i = 0; i < ARRAYSIZE(members); i++) {
        BOOL yes = 9;
        CALL("CheckTokenMembership", CheckTokenMembership(who[2].token, sid(members[i].sid), &yes), 0);
        is("a member", yes, members[i].plain);
        CALL("CheckTokenMembershipEx", membership(who[2].token, sid(members[i].sid), 1, &yes), 0);
        is("a member, containers included", yes, members[i].with);
        yes = 0;
        CALL("CheckTokenCapability", capability(who[2].token, sid(members[i].sid), &yes), members[i].error);
        is("capable", yes, members[i].capable);
    }
    BOOL yes = 0;
    CALL("an ordinary program's capability", capability(NULL, both[0].Sid, &yes), 0);
    is("it has every one", yes, 1);
}

/* ---- inside ---- */

static WCHAR *object_name(HANDLE h) {
    static BYTE buffer[2000];
    memset(buffer, 0, sizeof buffer);
    query_object(h, 1, buffer, sizeof buffer - 2, NULL);
    UNICODE_STRING *name = (UNICODE_STRING *)buffer;
    return name->Buffer ? name->Buffer : L"(none)";
}

static DWORD opens(const WCHAR *path, DWORD access);

/* Acting for nobody. */
static HANDLE own_token(void);
static void nobody(const char *who, PSID package) {
    BOOL container = package != NULL;
    HANDLE t = NULL, thread = NULL;
    const LUID *session;
    CALL(who, ImpersonateAnonymousToken(GetCurrentThread()), 0);
    BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | READ_CONTROL, TRUE, &t);
    is("a file for nobody", opens(L"C:\\Windows\\System32\\kernel32.dll", GENERIC_READ), ERROR_ACCESS_DENIED);
    RevertToSelf();
    is(who, opened, 1);
    if (!opened) return;
    is("its level", number_of(t, TokenImpersonationLevel), SecurityImpersonation);
    is("its session", number_of(t, TokenSessionId), container ? number_of(own_token(), TokenSessionId) : 0);
    is("a container's", number_of(t, IS_CONTAINER), container);
    if (container) {
        HANDLE own = own_token();
        is("its container", number_of(t, NUMBER), number_of(own, NUMBER));
        text_is("its capabilities", groups_text(t, CAPABILITIES), groups_text(own, CAPABILITIES));
        is("its package", query(t, TokenAppContainerSid), 0);
        text_is("its package", sid_text(((TOKEN_APPCONTAINER_INFORMATION *)information)->TokenAppContainer), sid_text(package));
    }
    is("its user", query(t, TokenUser), 0);
    text_is("its user", sid_text(((TOKEN_USER *)information)->User.Sid), L"S-1-5-7");
    text_is("its groups", groups_text(t, TokenGroups), L"");
    is("its integrity", query(t, TokenIntegrityLevel), 0);
    text_is("its integrity", sid_text(((TOKEN_MANDATORY_LABEL *)information)->Label.Sid), L"S-1-16-0");
    is("its privileges", query(t, TokenPrivileges), 0);
    is("its privileges", ((TOKEN_PRIVILEGES *)information)->PrivilegeCount, 0);
    text_is("its default list", default_list(t), L"(0;0;f01ff;S-1-1-0)(0;0;f01ff;S-1-5-7)");
    is("its logon", query(t, TokenStatistics), 0);
    session = &((TOKEN_STATISTICS *)information)->AuthenticationId;
    is("its logon", session->LowPart, 0x3e6);
    CloseHandle(t);
    if (container) return;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &thread, THREAD_ALL_ACCESS & ~THREAD_IMPERSONATE, FALSE, 0);
    CALL("a thread not to impersonate", ImpersonateAnonymousToken(thread), ERROR_ACCESS_DENIED);
    CloseHandle(thread);
    CALL("no thread", ImpersonateAnonymousToken(NULL), ERROR_INVALID_HANDLE);
}

/* What may be said of a file without opening it: both services. */
static void attributes(const WCHAR *path, DWORD want) {
    WCHAR full[600];
    ULONGLONG info[7];
    swprintf(full, 600, L"\\??\\%ls", path);
    UNICODE_STRING name = { (USHORT)(2 * wcslen(full)), sizeof full, full };
    OBJECT_ATTRIBUTES o;
    InitializeObjectAttributes(&o, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    DWORD basic = query_attributes(&o, info), more = query_full(&o, info);
    if (basic != want || more != want) printf("  %ls\n", path);
    is("a file's attributes", basic, want);
    is("all of a file's attributes", more, want);
}

static void files_by_name(void) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    ULONGLONG info[7] = { 0 };
    UNICODE_STRING name = { 0, 200, L"\\??\\C:\\Windows\\System32\\kernel32.dll" };
    name.Length = (USHORT)(2 * wcslen(name.Buffer));
    OBJECT_ATTRIBUTES o;
    InitializeObjectAttributes(&o, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    is("a file described", (DWORD)query_full(&o, info), 0);
    GetFileAttributesExW(L"C:\\Windows\\System32\\kernel32.dll", GetFileExInfoStandard, &d);
    is("its creation", memcmp(&info[0], &d.ftCreationTime, 8), 0);
    is("its last change", memcmp(&info[2], &d.ftLastWriteTime, 8), 0);
    is("its size", info[5], d.nFileSizeLow);
    is("room for it", info[4] >= info[5], 1);
    is("its attributes", info[6], d.dwFileAttributes);
    is("nowhere to put it", (DWORD)query_full(&o, NULL), 0xc0000005);
    attributes(L"C:\\Windows", 0);
    attributes(L"C:\\nope", 0xc0000034);
    attributes(L"C:\\nope\\x", 0xc000003a);
}

static void pipe_names(void) {
    HANDLE server = CreateNamedPipeW(L"\\\\.\\pipe\\gala_ac_named", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    HANDLE client = CreateFileW(L"\\\\.\\pipe\\GALA_ac_named", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    text_is("a pipe's name", object_name(server), L"\\Device\\NamedPipe\\gala_ac_named");
    text_is("its client's", object_name(client), L"\\Device\\NamedPipe\\gala_ac_named");
    CloseHandle(client);
    CloseHandle(server);
}

/* `path` ends in AppContainerNamedObjects\<the package's SID>\<rest>. */
static void in_container(const char *what, HANDLE object, PSID package, const WCHAR *rest) {
    WCHAR want[400];
    const WCHAR *name = object_name(object), *from = wcsstr(name, L"\\AppContainerNamedObjects\\");
    swprintf(want, 400, L"\\AppContainerNamedObjects\\%ls\\%ls", sid_text(package), rest);
    text_is(what, from ? from : name, want);
}

static WCHAR *variable(const WCHAR *name) {
    static WCHAR value[1000];
    if (!GetEnvironmentVariableW(name, value, 1000)) wcscpy(value, L"(none)");
    return value;
}

static DWORD opens(const WCHAR *path, DWORD access) {
    SetLastError(0);
    HANDLE h = CreateFileW(path, access, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD error = GetLastError();
    if (h == INVALID_HANDLE_VALUE) return error;
    CloseHandle(h);
    return 0;
}

static DWORD opens_key(HKEY root, const WCHAR *path, REGSAM access) {
    HKEY k = NULL;
    LONG error = RegOpenKeyExW(root, path, 0, access, &k);
    if (!error) RegCloseKey(k);
    return error;
}

static HANDLE handle_of(const WCHAR *text) {
    return (HANDLE)(ULONG_PTR)wcstoull(text, NULL, 16);
}

/* The level a thread impersonates at with an inherited token, 99 where its
 * token may not even be opened to look. */
static DWORD level_with(HANDLE token) {
    HANDLE t = NULL;
    DWORD level = 99, n;
    CALL("impersonating", SetThreadToken(NULL, token), 0);
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) GetTokenInformation(t, TokenImpersonationLevel, &level, 4, &n);
    RevertToSelf();
    if (t) CloseHandle(t);
    return level;
}

static DWORD wait_for(PROCESS_INFORMATION *p) {
    DWORD code = 0xffff;
    if (WaitForSingleObject(p->hProcess, 60000) != WAIT_OBJECT_0) {
        is("a program ends", 0, 1);
        TerminateProcess(p->hProcess, 1);
        WaitForSingleObject(p->hProcess, 5000);
    }
    GetExitCodeProcess(p->hProcess, &code);
    CloseHandle(p->hThread);
    CloseHandle(p->hProcess);
    return code;
}

/* How a program inside says what it found: its number of checks, or how
 * many differ, with a bit above. */
#define DIFFER 0x40000000

static void inside_was_right(const char *what, DWORD code) {
    if (code < 10000) checks += code;
    else is(what, code, 0);
}

static HANDLE own_token(void) {
    HANDLE t = NULL;
    CALL("its own token", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | READ_CONTROL, &t), 0);
    return t;
}

static BOOL has_attribute(HANDLE token, const WCHAR *name) {
    struct Attribute { UNICODE_STRING name; USHORT type, reserved; ULONG flags, count; ULONGLONG *values; };
    if (query(token, ATTRIBUTES)) return FALSE;
    ULONG count = *(ULONG *)(information + 4);
    struct Attribute *a = *(struct Attribute **)(information + 8);
    for (ULONG i = 0; i < count; i++) {
        if (a[i].name.Length == 2 * wcslen(name) && !memcmp(a[i].name.Buffer, name, a[i].name.Length)) {
            is("an attribute's type", a[i].type, 2);
            is("an attribute's values", a[i].count, 1);
            is("an attribute's value", a[i].values[0], 1);
            return TRUE;
        }
    }
    return FALSE;
}

/* Arguments: inside <ready> <go> <base folder> <own ordinary token> <the
 * package's> <another package's>. */
static void inside(WCHAR **argv, PSID package) {
    HANDLE t = own_token(), h;
    WCHAR path[600], want[600];
    is("a container's token", number_of(t, IS_CONTAINER), 1);
    is("a number", number_of(t, NUMBER) != 0, 1);
    query(t, PACKAGE);
    is("the package's SID", EqualSid(*(PSID *)information, package), 1);
    text_is("the capabilities", groups_text(t, CAPABILITIES), L"S-1-15-3-1/4 S-1-15-3-3/4 ");
    is("it is an ordinary container", has_attribute(t, L"WIN://NOALLAPPPKG"), 0);
    text_is("its process's label", object_list(GetCurrentProcess(), SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION), L"(11;0;3;S-1-16-4096)");
    is("its process", OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId()) != NULL, 1);
    CALL("the program that started it", OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, _wtoi(variable(L"GALA_PARENT"))), ERROR_ACCESS_DENIED);

    /* Its folders. */
    swprintf(want, 600, L"%ls\\Packages\\gala.test.inside\\AC", argv[4]);
    text_is("LOCALAPPDATA", variable(L"LOCALAPPDATA"), want);
    wcscat(want, L"\\Temp");
    text_is("TEMP", variable(L"TEMP"), want);
    text_is("TMP", variable(L"TMP"), want);
    swprintf(path, 600, L"%ls\\its.txt", want);
    h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    is("a file there", h != INVALID_HANDLE_VALUE, 1);
    if (h != INVALID_HANDLE_VALUE) {
        text_is("the file's label", object_list(h, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION), L"(11;10;1;S-1-16-4096)");
        CloseHandle(h);
    }
    is("the folder above its own", opens(argv[4], GENERIC_READ), ERROR_ACCESS_DENIED);

    /* The system's. */
    static const struct { const WCHAR *path; DWORD access, want; } files[] = {
        { L"C:\\Windows\\System32\\kernel32.dll", GENERIC_READ | GENERIC_EXECUTE, 0 }, { L"C:\\Windows\\System32\\kernel32.dll", GENERIC_WRITE, ERROR_ACCESS_DENIED },
        { L"C:\\Windows", GENERIC_READ, 0 }, { L"C:\\Windows\\System32", GENERIC_READ, 0 }, { L"C:\\Program Files", GENERIC_READ, 0 },
        { L"C:\\", GENERIC_READ, ERROR_ACCESS_DENIED }, { L"C:\\Users", GENERIC_READ, ERROR_ACCESS_DENIED }, { L"C:\\ProgramData", GENERIC_READ, ERROR_ACCESS_DENIED },
        { L"C:\\Windows\\Temp", GENERIC_READ, ERROR_ACCESS_DENIED }, { L"C:\\Windows\\SysWOW64", GENERIC_READ, 0 },
        { L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE, 0 },
    };
    for (size_t i = 0; i < ARRAYSIZE(files); i++) {
        DWORD error = opens(files[i].path, files[i].access);
        is("opening a file", error, files[i].want);
        if (error != files[i].want) printf("  %ls\n", files[i].path);
    }
    static const struct { HKEY root; const WCHAR *path; REGSAM access; DWORD want; } keys[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", KEY_READ, 0 }, { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", KEY_READ, 0 },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE", KEY_WRITE, ERROR_ACCESS_DENIED }, { HKEY_CURRENT_USER, L"Software", KEY_READ, 0 }, { HKEY_CURRENT_USER, L"Software\\Microsoft", KEY_READ, 0 },
        { HKEY_CURRENT_USER, L"Software", KEY_WRITE, ERROR_ACCESS_DENIED }, { HKEY_CLASSES_ROOT, L"CLSID", KEY_READ, 0 },
    };
    for (size_t i = 0; i < ARRAYSIZE(keys); i++) {
        DWORD error = opens_key(keys[i].root, keys[i].path, keys[i].access);
        is("opening a key", error, keys[i].want);
        if (error != keys[i].want) printf("  %ls\n", keys[i].path);
    }

    /* Named objects: made in its own directory, found outside it too. */
    ULONG n = 0;
    swprintf(want, 600, L"AppContainerNamedObjects\\%ls", sid_text(package));
    CALL("its directory, no room", object_path(NULL, NULL, 0, NULL, &n), ERROR_INSUFFICIENT_BUFFER);
    is("the room it takes", n, wcslen(want) + 1);
    CALL("its directory", object_path(NULL, NULL, 600, path, &n), 0);
    text_is("its directory's path", path, want);
    static const struct { const WCHAR *name, *rest; } made[] = {
        { L"gala_ac_made", L"gala_ac_made" }, { L"Local\\gala_ac_local", L"gala_ac_local" }, { L"Global\\gala_ac_global", L"Global\\gala_ac_global" },
        { L"gala_ac_open", L"gala_ac_open" },
    };
    for (size_t i = 0; i < ARRAYSIZE(made); i++) {
        if (i < 3) CALL("not there yet", OpenEventW(SYNCHRONIZE, FALSE, made[i].name), ERROR_FILE_NOT_FOUND);
        else CALL("one of the outside by its name", OpenEventW(SYNCHRONIZE, FALSE, made[i].name), 0);
        SetLastError(0);
        h = CreateEventW(NULL, TRUE, FALSE, made[i].name);
        is("a named event", h ? 0 : GetLastError(), 0);
        is("a new one", GetLastError(), 0);
        in_container("where it is", h, package, made[i].rest);
    }
    CALL("one of the outside for nobody", OpenEventW(SYNCHRONIZE, FALSE, L"gala_ac_closed"), ERROR_ACCESS_DENIED);
    CALL("one of the outside, Local", OpenEventW(SYNCHRONIZE, FALSE, L"Local\\gala_ac_open"), 0);

    /* Pipes: its own have LOCAL before their name. */
    h = CreateNamedPipeW(L"\\\\.\\pipe\\gala_ac_pipe", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    is("a pipe anyone's name", h == INVALID_HANDLE_VALUE ? GetLastError() : 0, ERROR_ACCESS_DENIED);
    h = CreateNamedPipeW(L"\\\\.\\pipe\\LOCAL\\gala_ac_pipe", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    is("a pipe of its own", h == INVALID_HANDLE_VALUE ? GetLastError() : 0, 0);
    in_container("where the pipe is", h, package, L"gala_ac_pipe");
    is("opened by the same name", opens(L"\\\\.\\pipe\\LOCAL\\gala_ac_pipe", GENERIC_READ | GENERIC_WRITE), 0);
    is("a pipe of the outside", opens(L"\\\\.\\pipe\\gala_ac_open", GENERIC_READ | GENERIC_WRITE), 0);
    is("a pipe of the outside for nobody", opens(L"\\\\.\\pipe\\gala_ac_closed", GENERIC_READ | GENERIC_WRITE), ERROR_ACCESS_DENIED);
    HANDLE from, to;
    CALL("an unnamed pipe", CreatePipe(&from, &to, NULL, 0), 0);

    /* Whom it can act for: its own package, others only by name. */
    is("an ordinary token", level_with(handle_of(argv[5])), SecurityIdentification);
    is("one of its package, which it may not look at", level_with(handle_of(argv[6])), 99);
    is("another package's", level_with(handle_of(argv[7])), SecurityIdentification);

    nobody("a container's for nobody", package);
    attributes(L"C:\\Windows\\System32\\kernel32.dll", 0);
    attributes(L"C:\\Users", 0xc0000022);
    attributes(L"C:\\Windows\\Temp", 0);
    attributes(L"C:\\Windows\\Temp\\nope", 0xc0000034);

    /* What is loaded there. */
    CALL("user32.dll", LoadLibraryW(L"user32.dll"), 0);

    /* Its own children are inside too. */
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION p;
    WCHAR line[600];
    swprintf(line, 600, L"\"%ls\" child %lx", argv[0], number_of(t, NUMBER));
    CALL("a child", CreateProcessW(argv[0], line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &p), 0);
    inside_was_right("what a child found", wait_for(&p));

    /* Lower still, it keeps what its package has, but what it makes would
     * inherit a label above its own. */
    TOKEN_MANDATORY_LABEL label = { { sid(L"S-1-16-0"), SE_GROUP_INTEGRITY } };
    HANDLE lower = NULL;
    CALL("its token to change", OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &lower), 0);
    CALL("untrusted", SetTokenInformation(lower, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(label.Label.Sid)), 0);
    is("still opens a file", opens(L"C:\\Windows\\System32\\kernel32.dll", GENERIC_READ), 0);
    swprintf(path, 600, L"%ls\\lower.txt", variable(L"TEMP"));
    h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    is("makes none in its folder", h == INVALID_HANDLE_VALUE ? GetLastError() : 0, ERROR_PRIVILEGE_NOT_HELD);

    SetEvent(handle_of(argv[2]));
    is("the outside had its look", WaitForSingleObject(handle_of(argv[3]), 20000), WAIT_OBJECT_0);
}

/* A less privileged container: what is for all packages is not for it. */
static void less(PSID package) {
    HANDLE t = own_token(), i = NULL;
    is("a container's token", number_of(t, IS_CONTAINER), 1);
    is("a less privileged one's", has_attribute(t, L"WIN://NOALLAPPPKG"), 1);
    CALL("to check with", DuplicateTokenEx(t, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityImpersonation, TokenImpersonation, &i), 0);
    may("a less privileged one", i, L"O:SYG:SYD:(A;;FA;;;WD)(A;;FR;;;AC)", 0);
    may("a less privileged one", i, L"O:SYG:SYD:(A;;FA;;;WD)(A;;FR;;;S-1-15-2-2)", R);
    may("a less privileged one", i, filled(L"O:SYG:SYD:(A;;FA;;;WD)(A;;FR;;;$P)", package), R);
    may("a less privileged one", i, L"O:SYG:SYD:NO_ACCESS_CONTROL", 0);
    is("opening a file", opens(L"C:\\Windows\\System32\\kernel32.dll", GENERIC_READ), 0);
    is("opening a key", opens_key(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", KEY_READ), ERROR_ACCESS_DENIED);
}

/* ---- programs ---- */

static WCHAR self[MAX_PATH], place[MAX_PATH], program[MAX_PATH], closed[MAX_PATH];

struct Start {
    HANDLE token;
    SECURITY_CAPABILITIES *container;
    BOOL less;
    const WCHAR *file, *arguments, *environment;
    DWORD flags;
};

static DWORD start(struct Start s, PROCESS_INFORMATION *p) {
    STARTUPINFOEXW si = { { sizeof si }, NULL };
    SIZE_T size = 0;
    DWORD policy = 1, error = 0;
    WCHAR line[1500];
    InitializeProcThreadAttributeList(NULL, 2, 0, &size);
    si.lpAttributeList = malloc(size);
    InitializeProcThreadAttributeList(si.lpAttributeList, 2, 0, &size);
    if (s.container) {
        SetLastError(0);
        if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, SECURITY_CAPABILITIES_ATTRIBUTE, s.container, sizeof *s.container, NULL, NULL)) return 0x10000 | GetLastError();
    }
    if (s.less) UpdateProcThreadAttribute(si.lpAttributeList, 0, ALL_PACKAGES_POLICY, &policy, sizeof policy, NULL, NULL);
    const WCHAR *file = s.file ? s.file : program;
    swprintf(line, 1500, L"\"%ls\" %ls", file, s.arguments ? s.arguments : L"nothing");
    DWORD flags = EXTENDED_STARTUPINFO_PRESENT | s.flags | (s.environment ? CREATE_UNICODE_ENVIRONMENT : 0);
    SetLastError(0);
    BOOL ok = s.token ? CreateProcessAsUserW(s.token, file, line, NULL, NULL, TRUE, flags, (void *)s.environment, NULL, &si.StartupInfo, p)
                      : CreateProcessW(file, line, NULL, NULL, TRUE, flags, (void *)s.environment, NULL, &si.StartupInfo, p);
    if (!ok) error = GetLastError();
    DeleteProcThreadAttributeList(si.lpAttributeList);
    free(si.lpAttributeList);
    return error;
}

/* Sets a file's or folder's list, and nothing inherited beside it. */
static void only(const WCHAR *path, const WCHAR *text, BOOL label) {
    BOOL present, defaulted;
    PACL list = NULL, labels = NULL;
    PSECURITY_DESCRIPTOR d = descriptor(text);
    GetSecurityDescriptorDacl(d, &present, &list, &defaulted);
    if (label) GetSecurityDescriptorSacl(d, &present, &labels, &defaulted);
    is("a folder's list", SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | (label ? LABEL_SECURITY_INFORMATION : 0), NULL, NULL, list, labels), 0);
}

static HANDLE inherited(HANDLE h) {
    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    return h;
}

static void programs(void) {
    PSID package = NULL, other = NULL;
    SID_AND_ATTRIBUTES given[2] = { { sid(L"S-1-15-3-1"), 4 }, { sid(L"S-1-15-3-3"), 4 } };
    PROCESS_INFORMATION p;
    WCHAR local[MAX_PATH], folder_of[MAX_PATH], path[MAX_PATH], arguments[800];
    HANDLE own, t;
    derive(L"gala.test.inside", &package);
    derive(L"gala.test.other", &other);
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own);
    SECURITY_CAPABILITIES in = { package, given, 2, 0 }, bad = in;
    leave(package);
    leave(other);

    /* A folder both can use, and a program the container may not read. */
    GetTempPathW(MAX_PATH, place);
    swprintf(place + wcslen(place), 40, L"gala_ac_%lu", GetCurrentProcessId());
    CreateDirectoryW(place, NULL);
    only(place, L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;WD)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)", FALSE);
    swprintf(program, MAX_PATH, L"%ls\\inside.exe", place);
    swprintf(closed, MAX_PATH, L"%ls\\closed.exe", place);
    CALL("the program", CopyFileW(self, program, FALSE), 0);
    CALL("the program again", CopyFileW(self, closed, FALSE), 0);
    only(closed, L"D:(A;;FA;;;WD)", FALSE);

    /* What it takes: the package's name is known to the user. */
    is("an unknown package", start((struct Start){ .container = &in }, &p), ERROR_FILE_NOT_FOUND);
    is("its name", (DWORD)enter(package, L"gala.test.inside", L"Inside"), 0);
    static const WCHAR *no_packages[] = { L"S-1-1-0", L"S-1-15-2-1", L"S-1-15-2-1-2-3-4-5-6-7-8" };
    for (size_t i = 0; i < ARRAYSIZE(no_packages); i++) {
        bad.AppContainerSid = sid(no_packages[i]);
        is("no package's SID", start((struct Start){ .container = &bad }, &p), NOT_APPCONTAINER);
    }
    bad.AppContainerSid = NULL;
    is("no package", start((struct Start){ .container = &bad }, &p), ERROR_INVALID_PARAMETER);
    bad = in;
    bad.Capabilities = NULL;
    is("a count without capabilities", start((struct Start){ .container = &bad }, &p), ERROR_INVALID_PARAMETER);
    SID_AND_ATTRIBUTES wrong[2] = { { sid(L"S-1-1-0"), 4 }, given[0] }, twice[2] = { given[0], given[0] };
    bad.Capabilities = wrong;
    is("no capability's SID", start((struct Start){ .container = &bad }, &p), ERROR_INVALID_PARAMETER);
    bad.Capabilities = twice;
    is("a capability twice", start((struct Start){ .container = &bad }, &p), ERROR_INVALID_PARAMETER);
    bad = in;
    bad.Reserved = 1;
    is("the reserved field", start((struct Start){ .container = &bad }, &p), 0x10000 | ERROR_INVALID_PARAMETER);
    is("an environment without LOCALAPPDATA", start((struct Start){ .container = &in, .environment = L"TEMP=C:\\y\0SystemRoot=C:\\Windows\0" }, &p), ERROR_ENVVAR_NOT_FOUND);

    /* Its folders, as a profile has them. */
    wcscpy(local, variable(L"LOCALAPPDATA"));
    swprintf(folder_of, MAX_PATH, L"%ls\\Packages", local);
    CreateDirectoryW(folder_of, NULL);
    wcscat(folder_of, L"\\gala.test.inside");
    CreateDirectoryW(folder_of, NULL);
    swprintf(path, MAX_PATH, L"%ls\\AC", folder_of);
    CreateDirectoryW(path, NULL);
    only(path, filled(L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$U)(A;OICI;FA;;;$P)S:(ML;OICI;NW;;;LW)", package), TRUE);
    swprintf(path, MAX_PATH, L"%ls\\AC\\Temp", folder_of);
    CreateDirectoryW(path, NULL);

    /* A program inside, with things of the outside to look for. */
    SECURITY_ATTRIBUTES open = { sizeof open, descriptor(L"D:(A;;GA;;;WD)(A;;GA;;;AC)"), FALSE };
    HANDLE ready = inherited(CreateEventW(NULL, TRUE, FALSE, NULL)), go = inherited(CreateEventW(NULL, TRUE, FALSE, NULL));
    CreateEventW(&open, TRUE, FALSE, L"gala_ac_open");
    CreateEventW(NULL, TRUE, FALSE, L"gala_ac_closed");
    CreateNamedPipeW(L"\\\\.\\pipe\\gala_ac_open", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, &open);
    CreateNamedPipeW(L"\\\\.\\pipe\\gala_ac_closed", PIPE_ACCESS_DUPLEX, 0, 2, 0, 0, 0, NULL);
    swprintf(arguments, 40, L"%lu", GetCurrentProcessId());
    SetEnvironmentVariableW(L"GALA_PARENT", arguments);
#define NUMBERED(h) (unsigned long long)(ULONG_PTR)inherited(h)
    swprintf(arguments, 800, L"inside %llx %llx \"%ls\" %llx %llx %llx", NUMBERED(ready), NUMBERED(go), local, NUMBERED(impersonation(own, SecurityImpersonation)),
             NUMBERED(impersonation(boxed(own, package, 0, NULL), SecurityImpersonation)), NUMBERED(impersonation(boxed(own, other, 0, NULL), SecurityImpersonation)));
    DWORD error = start((struct Start){ .container = &in, .arguments = arguments }, &p);
    is("a program inside", error, 0);
    if (!error) {
        HANDLE either[2] = { ready, p.hProcess };
        if (WaitForMultipleObjects(2, either, FALSE, 60000) == WAIT_OBJECT_0) {
            /* What it made can be reached from outside by its directory. */
            swprintf(path, MAX_PATH, L"AppContainerNamedObjects\\%ls\\gala_ac_made", sid_text(package));
            CALL("its event from outside", OpenEventW(EVENT_ALL_ACCESS, FALSE, path), 0);
            CALL("not by its name alone", OpenEventW(SYNCHRONIZE, FALSE, L"gala_ac_made"), ERROR_FILE_NOT_FOUND);
        } else {
            is("a program inside gets ready", 0, 1);
        }
        SetEvent(go);
        inside_was_right("what a program inside found", wait_for(&p));
    }
#ifdef _WIN64 /* no 32-bit one starts on Windows: STATUS_DLL_NOT_FOUND */
    error = start((struct Start){ .container = &in, .less = TRUE, .arguments = L"less" }, &p);
    is("a less privileged one", error, 0);
    if (!error) inside_was_right("what a less privileged one found", wait_for(&p));
#endif
    error = start((struct Start){ .container = &in, .file = closed, .arguments = L"closed" }, &p);
    is("a program it may not read", error, 0);
    if (!error) inside_was_right("what that one found", wait_for(&p));
    error = start((struct Start){ .less = TRUE, .arguments = L"ordinary" }, &p);
    is("the policy for packages without a container", error, 0);
    if (!error) inside_was_right("what an ordinary one found", wait_for(&p));
    error = start((struct Start){ .container = &in, .arguments = L"environment", .environment = L"LOCALAPPDATA=C:\\x\0OWN=1\0SystemRoot=C:\\Windows\0" }, &p);
    is("one with an environment of its own", error, 0);
    if (!error) inside_was_right("what it found", wait_for(&p));

    /* With other tokens. */
    HANDLE lockdown = NULL, box = boxed(own, package, 2, given);
    SID_AND_ATTRIBUTES nobody[1] = { { sid(L"S-1-0-0"), 0 } }, mine[1] = { { user, 0 } };
    CALL("a locked down token", CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 1, mine, 0, NULL, 1, nobody, &lockdown), 0);
    is("an ordinary program", start((struct Start){ .token = own, .flags = CREATE_SUSPENDED }, &p), 0);
    const WCHAR *ordinary = object_list(p.hProcess, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION);
    TerminateProcess(p.hProcess, 0);
    wait_for(&p);
    error = start((struct Start){ .token = lockdown, .container = &in, .flags = CREATE_SUSPENDED }, &p);
    is("a locked down one", error, 0);
    if (!error) {
        CALL("its token", OpenProcessToken(p.hProcess, TOKEN_QUERY | READ_CONTROL, &t), 0);
        is("is a container's", number_of(t, IS_CONTAINER), 1);
        restricted_is("and restricted", t, 1);
        text_is("by nobody", groups_text(t, TokenRestrictedSids), L"S-1-0-0/7 ");
        text_is("the token's label", object_list(t, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION), L"(11;0;1;S-1-16-4096)");
        text_is("the process's label", object_list(p.hProcess, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION), L"(11;0;3;S-1-16-4096)");
        text_is("the process's list", object_list(p.hProcess, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION),
                with_package(ordinary, package, PROCESS_ALL_ACCESS));
        TerminateProcess(p.hProcess, 0);
        wait_for(&p);
    }
    error = start((struct Start){ .token = box, .flags = CREATE_SUSPENDED }, &p);
    is("one with a container's token", error, 0);
    if (!error) {
        CALL("its token", OpenProcessToken(p.hProcess, TOKEN_QUERY, &t), 0);
        text_is("has the capabilities", groups_text(t, CAPABILITIES), L"S-1-15-3-1/4 S-1-15-3-3/4 ");
        TerminateProcess(p.hProcess, 0);
        wait_for(&p);
    }
    error = start((struct Start){ .token = box, .container = &in, .flags = CREATE_SUSPENDED }, &p);
    is("the same container's and the attribute", error, 0);
    if (!error) {
        TerminateProcess(p.hProcess, 0);
        wait_for(&p);
    }
    SECURITY_CAPABILITIES elsewhere = { other, NULL, 0, 0 };
    enter(other, L"gala.test.other", L"Other");
    is("another container's and the attribute", start((struct Start){ .token = box, .container = &elsewhere, .flags = CREATE_SUSPENDED }, &p), ERROR_INVALID_PARAMETER);
    leave(other);
    leave(package);

    /* Paths from outside. */
    ULONG n = 0;
    CALL("no container's directory", object_path(NULL, NULL, MAX_PATH, path, &n), NOT_APPCONTAINER);
    CALL("a token's", object_path(box, NULL, MAX_PATH, path, &n), 0);
    swprintf(arguments, 800, L"AppContainerNamedObjects\\%ls", sid_text(package));
    text_is("its path", path, arguments);
    CALL("a package's", object_path(NULL, package, MAX_PATH, path, &n), 0);
    text_is("its path", path, arguments);
    CALL("Everyone's", object_path(NULL, sid(L"S-1-1-0"), MAX_PATH, path, &n), NOT_APPCONTAINER);
    CALL("both a token's and a package's", object_path(box, other, MAX_PATH, path, &n), ERROR_INVALID_PARAMETER);

    swprintf(path, MAX_PATH, L"%ls\\AC\\Temp", folder_of);
    RemoveDirectoryW(path);
    swprintf(path, MAX_PATH, L"%ls\\AC", folder_of);
    RemoveDirectoryW(path);
    CALL("its folder is empty in the end", RemoveDirectoryW(folder_of), 0);
}

/* ---- profiles ---- */

static void a_folder(const WCHAR *path, const WCHAR *list, const WCHAR *label) {
    HANDLE h = CreateFileW(path, READ_CONTROL, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    is("a profile's folder", h == INVALID_HANDLE_VALUE ? GetLastError() : 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        printf("  %ls\n", path);
        return;
    }
    WCHAR *got = object_list(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION);
    checks++;
    if (wcsncmp(got, list, wcslen(list))) {
        differ++;
        printf(NAME ": check %d: %ls has %ls, not %ls first\n", checks, path, got, list);
    }
    text_is("the folder's label", object_list(h, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION), label);
    CloseHandle(h);
}

static void profiles(void) {
    PSID package = NULL, made = NULL;
    SID_AND_ATTRIBUTES given[1] = { { sid(L"S-1-15-3-1"), 4 } };
    WCHAR path[MAX_PATH], key[600], want[300];
    PWSTR where = NULL;
    HKEY k = NULL;
    delete_profile(L"gala.test.profile");
    derive(L"gala.test.profile", &package);
    WCHAR *text = sid_text(package);
    is("no such profile", (DWORD)folder(text, &where), UNKNOWN);
    is("a profile", (DWORD)create_profile(L"gala.test.profile", L"Gala's test", L"A test", given, 1, &made), 0);
    is("its SID", made && EqualSid(made, package), 1);
    is("the same again", (DWORD)create_profile(L"gala.test.profile", L"Gala", L"A test", NULL, 0, &made), ALREADY);
    is("its folder", (DWORD)folder(text, &where), 0);
    swprintf(path, MAX_PATH, L"%ls\\Packages\\gala.test.profile\\AC", variable(L"LOCALAPPDATA"));
    text_is("its folder's path", where, path);
    CoTaskMemFree(where);
    is("no package's folder", (DWORD)folder(L"S-1-15-2-1", &where), 0x80070000u | NOT_APPCONTAINER);
    is("no SID's folder", (DWORD)folder(L"x", &where), 0x80070539);
    swprintf(want, 300, L"(0;23;1f01ff;%ls)", text);
    a_folder(path, want, L"(11;3;1;S-1-16-4096)");
    static const WCHAR *folders[] = { L"INetCache", L"INetCookies", L"INetHistory", L"Temp" };
    size_t end = wcslen(path);
    swprintf(want, 300, L"(0;33;1f01ff;%ls)", text);
    for (int i = 0; i < 4; i++) {
        swprintf(path + end, 40, L"\\%ls", folders[i]);
        a_folder(path, want, L"(11;13;1;S-1-16-4096)");
    }
    swprintf(key, 600, STORAGE L"gala.test.profile");
    is("its key", opens_key(HKEY_CURRENT_USER, key, KEY_READ), 0);
    is("no container's key", (DWORD)registry_location(KEY_READ, &k), 0x8000ffff);
    SECURITY_CAPABILITIES in = { package, NULL, 0, 0 };
    PROCESS_INFORMATION p;
    DWORD error = start((struct Start){ .container = &in, .arguments = L"profile" }, &p);
    is("a program with the profile", error, 0);
    if (!error) inside_was_right("what it found", wait_for(&p));
    is("away with it", (DWORD)delete_profile(L"gala.test.profile"), 0);
    path[end] = 0;
    is("its folder is gone", opens(path, GENERIC_READ), ERROR_PATH_NOT_FOUND);
    is("its key is gone", opens_key(HKEY_CURRENT_USER, key, KEY_READ), ERROR_FILE_NOT_FOUND);
    is("its name is gone", (DWORD)lookup(package, &where), UNKNOWN);
    is("away with what is not there", (DWORD)delete_profile(L"gala.test.profile"), 0);
    static const struct { const WCHAR *name, *title, *description; DWORD want; } refused_ones[] = {
        { L"", L"x", L"y", INVALID }, { L"a\\b", L"x", L"y", 0x80070003 }, { L"a/b", L"x", L"y", 0x80070003 }, { DIGITS L"4", L"x", L"y", INVALID },
        { L"gala.test.no", NULL, L"y", INVALID }, { L"gala.test.no", L"", L"y", INVALID }, { L"gala.test.no", L"x", NULL, INVALID }, { L"gala.test.no", L"x", L"", INVALID },
    };
    for (size_t i = 0; i < ARRAYSIZE(refused_ones); i++) {
        made = NULL;
        is("no profile", (DWORD)create_profile(refused_ones[i].name, refused_ones[i].title, refused_ones[i].description, NULL, 0, &made), refused_ones[i].want);
        is("no SID then", (ULONG_PTR)made, 0);
        if (made) delete_profile(refused_ones[i].name);
    }
}

/* ---- */

static int found(void) {
    return differ ? DIFFER | differ : checks;
}

static int as_child(int argc, WCHAR **argv) {
    PSID package = NULL;
    derive(L"gala.test.inside", &package);
    if (argc > 7 && !wcscmp(argv[1], L"inside")) inside(argv, package);
    else if (!wcscmp(argv[1], L"less")) less(package);
    else if (!wcscmp(argv[1], L"child")) {
        HANDLE t = own_token();
        is("a container's child", number_of(t, NUMBER), wcstoul(argv[2], NULL, 16));
        text_is("its capabilities", groups_text(t, CAPABILITIES), L"S-1-15-3-1/4 S-1-15-3-3/4 ");
        is("its folder", wcsstr(variable(L"TEMP"), L"\\Packages\\gala.test.inside\\AC\\Temp") != NULL, 1);
        is("one folder within the other once", wcsstr(wcsstr(variable(L"TEMP"), L"\\Packages\\") + 1, L"\\Packages\\") != NULL, 0);
    } else if (!wcscmp(argv[1], L"closed")) {
        is("its own file", opens(argv[0], GENERIC_READ), ERROR_ACCESS_DENIED);
        is("a container's token", number_of(own_token(), IS_CONTAINER), 1);
    } else if (!wcscmp(argv[1], L"ordinary")) {
        is("no container's token", number_of(own_token(), IS_CONTAINER), 0);
        is("no mark either", has_attribute(own_token(), L"WIN://NOALLAPPPKG"), 0);
    } else if (!wcscmp(argv[1], L"environment")) {
        text_is("LOCALAPPDATA", variable(L"LOCALAPPDATA"), L"C:\\x\\Packages\\gala.test.inside\\AC");
        text_is("TEMP", variable(L"TEMP"), L"C:\\x\\Packages\\gala.test.inside\\AC\\Temp");
        text_is("TMP", variable(L"TMP"), L"C:\\x\\Packages\\gala.test.inside\\AC\\Temp");
        text_is("the rest", variable(L"OWN"), L"1");
        text_is("and nothing more", variable(L"USERPROFILE"), L"(none)");
    } else if (!wcscmp(argv[1], L"profile")) {
        HKEY k = NULL;
        is("its key", (DWORD)registry_location(KEY_READ | KEY_WRITE, &k), 0);
        is("a value there", RegSetValueExW(k, L"x", 0, REG_SZ, (const BYTE *)L"y", 4), 0);
        CALL("no user's key", RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\gala_ac_test", &k) == ERROR_ACCESS_DENIED, 0);
    }
    return found();
}

int wmain(int argc, WCHAR **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE userenv = LoadLibraryW(L"userenv.dll"), base = GetModuleHandleW(L"kernelbase.dll"), kernel = GetModuleHandleW(L"kernel32.dll"), ntdll = GetModuleHandleW(L"ntdll.dll");
    int missing = 0;
#define GET(variable, module, name)                                         \
    do {                                                                    \
        variable = (__typeof__(variable))(void *)GetProcAddress(module, name); \
        if (!variable) {                                                    \
            missing++;                                                      \
            printf(NAME ": no %s\n", name);                                 \
        }                                                                   \
    } while (0)
    GET(derive, userenv, "DeriveAppContainerSidFromAppContainerName");
    GET(create_profile, userenv, "CreateAppContainerProfile");
    GET(delete_profile, userenv, "DeleteAppContainerProfile");
    GET(folder, userenv, "GetAppContainerFolderPath");
    GET(registry_location, userenv, "GetAppContainerRegistryLocation");
    GET(derive_capability, base, "DeriveCapabilitySidsFromName");
    GET(enter, base, "AppContainerRegisterSid");
    GET(leave, base, "AppContainerUnregisterSid");
    GET(lookup, base, "AppContainerLookupMoniker");
    GET(free_name, base, "AppContainerFreeMemory");
    GET(make, base, "CreateAppContainerToken");
    GET(object_path, kernel, "GetAppContainerNamedObjectPath");
    GET(membership, kernel, "CheckTokenMembershipEx");
    GET(capability, kernel, "CheckTokenCapability");
    GET(low_box, ntdll, "NtCreateLowBoxToken");
    GET(query_object, ntdll, "NtQueryObject");
    GET(query_attributes, ntdll, "NtQueryAttributesFile");
    GET(query_full, ntdll, "NtQueryFullAttributesFile");
    if (missing) return 1;
    HANDLE t;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    DWORD n;
    GetTokenInformation(t, TokenUser, user_buffer, sizeof user_buffer, &n);
    user = ((TOKEN_USER *)user_buffer)->User.Sid;
    if (argc > 1) return as_child(argc, argv);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    names();
    tokens();
    the_check();
    pipe_names();
    nobody("an ordinary program for nobody", NULL);
    files_by_name();
    access_rules();
    programs();
    profiles();
    DeleteFileW(program);
    DeleteFileW(closed);
    RemoveDirectoryW(place);
    if (differ) printf(NAME ": %d of %d checks differ\n", differ, checks);
    else printf(NAME ": ok (%d checks)\n", checks);
    return differ != 0;
}
