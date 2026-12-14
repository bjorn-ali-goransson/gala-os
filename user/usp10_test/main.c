/* Uniscribe (usp10.dll, usp10.h) as real Windows behaves, for the
 * fourteen functions Word's wwlib.dll delay-loads -- the OpenType
 * shaping API, which is how a program turns characters into the glyphs
 * it draws:
 *
 * - The script table: ScriptGetProperties gives a table of script
 *   properties and how many there are; both out parameters are
 *   optional. Every eScript an itemizing hands back indexes it.
 * - Itemizing: ScriptItemizeOpenType splits text into runs of one
 *   script and direction, writing cItems items *and* a terminator whose
 *   iCharPos is the length -- so the item array needs a slot more than
 *   there are runs, and cMaxItems equal to the run count is
 *   E_INVALIDARG. Latin text is one run, left to right, tagged 'latn'.
 *   No characters is E_INVALIDARG.
 * - Shaping: ScriptShapeOpenType fills glyphs, a cluster index per
 *   character and a property per glyph, and makes the cache. For Latin
 *   text it is one glyph per character, each the glyph ScriptGetCMap
 *   gives, each the start of its own cluster, with clust[i] == i. Too
 *   few glyphs asked for is E_OUTOFMEMORY, and no device context with a
 *   cold cache is E_PENDING (the caller is to try again with one).
 * - Placing: ScriptPlaceOpenType gives each glyph's advance, its offset
 *   (zero, with nothing to shift) and the run's ABC widths, which add up
 *   to the advances, which add up to GetTextExtentPoint32W's extent for
 *   the same text.
 * - Drawing: ScriptTextOut draws those glyphs with those advances --
 *   the same picture ExtTextOutW draws for the text, pixel for pixel. A
 *   NULL device context is E_INVALIDARG.
 * - The font: ScriptGetFontProperties names the blank, default and
 *   invalid glyphs (the blank is the glyph for a space) and wants
 *   cBytes set. ScriptGetCMap gives glyphs for characters, S_FALSE with
 *   a glyph of 0 where the font has none. ScriptGetFontScriptTags,
 *   ScriptGetFontLanguageTags and ScriptGetFontFeatureTags report what
 *   OpenType tables the face carries (a face with none says so with
 *   zero tags). ScriptSubstituteSingleGlyph hands back the glyph
 *   unchanged where the feature substitutes nothing.
 * - Direction: text that changes direction is a run apiece, a
 *   right-to-left run carrying fRTL, fLayoutRTL and an odd bidi level,
 *   and shaping hands such a run back in visual order -- its glyphs
 *   backwards, each character's cluster counted from the visual start.
 * - Breaking: ScriptBreak marks every character a caret stop, a space
 *   as white space, and the character after white space a word stop and
 *   a soft break. No characters is E_FAIL.
 * - Reordering: ScriptLayout turns bidi levels into a visual order (an
 *   odd-level run reversed) and its inverse; either map alone is
 *   enough, neither is E_INVALIDARG.
 * - The cache: ScriptFreeCache frees it and sets it to NULL, twice over
 *   without complaint; a NULL pointer to it is E_INVALIDARG.
 *
 * Only relations are asserted, never a glyph id, an advance or a tag
 * count of a particular face: those are the face's business, and gala
 * realizes Windows' families with its own. */
#include <windows.h>
#include <usp10.h>
#include <stdio.h>

static int check = 0;

#define CHECK(cond) do { check++; if (!(cond)) { \
    printf("usp10_test: check %d (line %d) failed\n", check, __LINE__); \
    fflush(stdout); ExitProcess(1); } } while (0)

#define COUNT 16
/* 'latn' as an OPENTYPE_TAG: the four bytes in memory order. */
#define TAG_LATN 0x6e74616c

static const WCHAR TEXT[] = L"Hello world";
#define TEXT_LEN 11

static HDC make_dc(HBITMAP *bitmap, HFONT *font) {
    HDC dc = CreateCompatibleDC(NULL);
    LOGFONTW lf;
    HDC screen = GetDC(NULL);
    memset(&lf, 0, sizeof lf);
    lf.lfHeight = -16;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfOutPrecision = OUT_OUTLINE_PRECIS;
    wcscpy(lf.lfFaceName, L"Segoe UI");
    *bitmap = CreateCompatibleBitmap(screen, 200, 40);
    ReleaseDC(NULL, screen);
    SelectObject(dc, *bitmap);
    *font = CreateFontIndirectW(&lf);
    SelectObject(dc, *font);
    SetTextColor(dc, RGB(255, 255, 255));
    SetBkColor(dc, RGB(0, 0, 0));
    SetBkMode(dc, TRANSPARENT);
    return dc;
}

/* The script table, and the itemizing every other call starts from. */
static void itemizing(SCRIPT_ITEM *items, int *count) {
    const SCRIPT_PROPERTIES **props = NULL;
    int scripts = 0;
    OPENTYPE_TAG tags[COUNT];
    SCRIPT_ITEM two[2];
    int n = 0;

    CHECK(ScriptGetProperties(&props, &scripts) == S_OK);
    CHECK(scripts > 0);
    CHECK(props != NULL);
    CHECK(props[0] != NULL);
    /* Either answer alone is enough. */
    CHECK(ScriptGetProperties(NULL, &n) == S_OK && n == scripts);
    CHECK(ScriptGetProperties(&props, NULL) == S_OK);

    memset(items, 0xee, COUNT * sizeof(SCRIPT_ITEM));
    memset(tags, 0xee, sizeof tags);
    CHECK(ScriptItemizeOpenType(TEXT, TEXT_LEN, COUNT, NULL, NULL, items, tags, count) == S_OK);
    CHECK(*count == 1); /* Latin text, one run */
    CHECK(items[0].iCharPos == 0);
    CHECK(items[0].a.fRTL == 0 && items[0].a.fLayoutRTL == 0);
    CHECK(items[0].a.s.uBidiLevel == 0);
    CHECK(items[0].a.eScript < (WORD)scripts);
    CHECK(tags[0] == TAG_LATN);
    /* The terminator past the last run: where the text ends. */
    CHECK(items[*count].iCharPos == TEXT_LEN);

    /* No room for the terminator, and nothing to itemize. */
    CHECK(ScriptItemizeOpenType(TEXT, TEXT_LEN, 1, NULL, NULL, two, tags, &n) == E_INVALIDARG);
    CHECK(ScriptItemizeOpenType(TEXT, 0, COUNT, NULL, NULL, items, tags, &n) == E_INVALIDARG);
}

/* Shaping, placing and drawing, which the cache carries between them. */
static void shaping(HDC dc, SCRIPT_ITEM *items) {
    SCRIPT_CACHE cache = NULL;
    WORD glyphs[COUNT], from_cmap[COUNT], clust[COUNT];
    SCRIPT_GLYPHPROP glyph_props[COUNT];
    SCRIPT_CHARPROP char_props[COUNT];
    int advances[COUNT], justify[COUNT];
    GOFFSET offsets[COUNT];
    ABC abc;
    SIZE extent;
    int glyph_count = 0, i, total = 0;
    int drawn = 0, shaped = 0, x, y;
    HRESULT hr;

    memset(glyphs, 0xee, sizeof glyphs);
    memset(clust, 0xee, sizeof clust);
    memset(glyph_props, 0xee, sizeof glyph_props);
    memset(char_props, 0xee, sizeof char_props);
    hr = ScriptShapeOpenType(dc, &cache, &items[0].a, TAG_LATN, 0, NULL, NULL, 0, TEXT, TEXT_LEN,
                             COUNT, clust, char_props, glyphs, glyph_props, &glyph_count);
    CHECK(hr == S_OK);
    CHECK(glyph_count == TEXT_LEN); /* Latin: a glyph for a character */
    CHECK(cache != NULL);
    /* The glyphs are the font's own, the same the character map gives. */
    memset(from_cmap, 0xee, sizeof from_cmap);
    CHECK(ScriptGetCMap(dc, &cache, TEXT, TEXT_LEN, 0, from_cmap) == S_OK);
    for (i = 0; i < glyph_count; i++) {
        CHECK(glyphs[i] == from_cmap[i]);
        CHECK(clust[i] == i);
        CHECK(glyph_props[i].sva.fClusterStart == 1);
        CHECK(glyph_props[i].sva.fDiacritic == 0);
    }
    CHECK(char_props[0].fCanGlyphAlone == 0);

    /* Placing: the advances add up to the ABC widths, and to the extent
     * GDI measures for the same text. */
    memset(advances, 0xee, sizeof advances);
    memset(offsets, 0xee, sizeof offsets);
    memset(&abc, 0xee, sizeof abc);
    hr = ScriptPlaceOpenType(dc, &cache, &items[0].a, TAG_LATN, 0, NULL, NULL, 0, TEXT, clust,
                             char_props, TEXT_LEN, glyphs, glyph_props, glyph_count, advances,
                             offsets, &abc);
    CHECK(hr == S_OK);
    for (i = 0; i < glyph_count; i++) {
        CHECK(advances[i] >= 0);
        CHECK(offsets[i].du == 0 && offsets[i].dv == 0);
        total += advances[i];
        justify[i] = advances[i];
    }
    CHECK(total > 0);
    CHECK(abc.abcA + (int)abc.abcB + abc.abcC == total);
    CHECK(GetTextExtentPoint32W(dc, TEXT, TEXT_LEN, &extent));
    CHECK(extent.cx == total);

    /* Drawing those glyphs draws the text. */
    PatBlt(dc, 0, 0, 200, 40, BLACKNESS);
    CHECK(ExtTextOutW(dc, 0, 0, 0, NULL, TEXT, TEXT_LEN, NULL));
    for (y = 0; y < 30; y++)
        for (x = 0; x < 120; x++)
            if (GetPixel(dc, x, y) != 0) drawn++;
    PatBlt(dc, 0, 0, 200, 40, BLACKNESS);
    hr = ScriptTextOut(dc, &cache, 0, 0, 0, NULL, &items[0].a, NULL, 0, glyphs, glyph_count,
                       advances, justify, offsets);
    CHECK(hr == S_OK);
    for (y = 0; y < 30; y++)
        for (x = 0; x < 120; x++)
            if (GetPixel(dc, x, y) != 0) shaped++;
    CHECK(drawn > 0);
    CHECK(shaped == drawn);
    CHECK(ScriptTextOut(NULL, &cache, 0, 0, 0, NULL, &items[0].a, NULL, 0, glyphs, glyph_count,
                        advances, justify, offsets) == E_INVALIDARG);

    /* The font's own glyph numbers, and a character it has not got. */
    {
        SCRIPT_FONTPROPERTIES fp;
        WORD blank = 0, missing = 0xeeee;
        const WCHAR space[2] = {' ', 0};
        /* U+0590 is unassigned: no font has a glyph for it. */
        const WCHAR lacking[2] = {0x0590, 0};
        memset(&fp, 0xee, sizeof fp);
        fp.cBytes = sizeof fp;
        CHECK(ScriptGetFontProperties(dc, &cache, &fp) == S_OK);
        CHECK(ScriptGetCMap(dc, &cache, space, 1, 0, &blank) == S_OK);
        CHECK(fp.wgBlank == blank);
        CHECK(fp.wgDefault == 0);
        memset(&fp, 0xee, sizeof fp);
        fp.cBytes = 0;
        CHECK(ScriptGetFontProperties(dc, &cache, &fp) == E_INVALIDARG);
        CHECK(ScriptGetCMap(dc, &cache, lacking, 1, 0, &missing) == S_FALSE);
        CHECK(missing == 0);
    }

    /* What OpenType tables the face carries. A face with none answers
     * with no tags, which is an answer and not a refusal. */
    {
        OPENTYPE_TAG tags[32];
        int n = -1;
        CHECK(ScriptGetFontScriptTags(dc, &cache, &items[0].a, 32, tags, &n) == S_OK);
        CHECK(n >= 0 && n <= 32);
        n = -1;
        CHECK(ScriptGetFontLanguageTags(dc, &cache, &items[0].a, TAG_LATN, 32, tags, &n) == S_OK);
        CHECK(n >= 0 && n <= 32);
        n = -1;
        CHECK(ScriptGetFontFeatureTags(dc, &cache, &items[0].a, TAG_LATN, 0, 32, tags, &n)
              == S_OK);
        CHECK(n >= 0 && n <= 32);
    }

    /* A single-glyph substitution that substitutes nothing leaves the
     * glyph as it was. */
    {
        WORD out = 0xeeee;
        HRESULT sub = ScriptSubstituteSingleGlyph(dc, &cache, &items[0].a, TAG_LATN, 0,
                                                  0x6e696c63 /* 'clin' */, 0, glyphs[0], &out);
        CHECK(sub == S_OK);
        CHECK(out == glyphs[0]);
    }

    /* Too little room for the glyphs, and no context to measure with. */
    {
        SCRIPT_CACHE cold = NULL;
        int n = 0;
        hr = ScriptShapeOpenType(dc, &cache, &items[0].a, TAG_LATN, 0, NULL, NULL, 0, TEXT,
                                 TEXT_LEN, 2, clust, char_props, glyphs, glyph_props, &n);
        CHECK(hr == E_OUTOFMEMORY);
        hr = ScriptShapeOpenType(NULL, &cold, &items[0].a, TAG_LATN, 0, NULL, NULL, 0, TEXT,
                                 TEXT_LEN, COUNT, clust, char_props, glyphs, glyph_props, &n);
        CHECK(hr == E_PENDING);
        CHECK(cold == NULL);
    }

    /* The cache goes back, and goes back only once. */
    CHECK(ScriptFreeCache(&cache) == S_OK);
    CHECK(cache == NULL);
    CHECK(ScriptFreeCache(&cache) == S_OK);
    CHECK(ScriptFreeCache(NULL) == E_INVALIDARG);
}

/* Text that changes direction: a run apiece, and a run that reads right
 * to left is shaped into visual order -- its glyphs backwards, and each
 * character's cluster counted from the visual start. */
static void directions(HDC dc) {
    /* "ab", two Hebrew letters, "cd". */
    const WCHAR mixed[] = {'a', 'b', 0x05d0, 0x05d1, 'c', 'd', 0};
    SCRIPT_ITEM items[COUNT];
    OPENTYPE_TAG tags[COUNT];
    SCRIPT_CACHE cache = NULL;
    WORD glyphs[COUNT], cmap[COUNT], clust[COUNT];
    SCRIPT_GLYPHPROP glyph_props[COUNT];
    SCRIPT_CHARPROP char_props[COUNT];
    int count = 0, glyph_count = 0;

    CHECK(ScriptItemizeOpenType(mixed, 6, COUNT, NULL, NULL, items, tags, &count) == S_OK);
    CHECK(count == 3);
    CHECK(items[0].iCharPos == 0 && items[0].a.fRTL == 0 && items[0].a.s.uBidiLevel == 0);
    CHECK(items[1].iCharPos == 2);
    CHECK(items[1].a.fRTL == 1 && items[1].a.fLayoutRTL == 1);
    CHECK(items[1].a.s.uBidiLevel == 1);
    CHECK(items[2].iCharPos == 4 && items[2].a.fRTL == 0 && items[2].a.s.uBidiLevel == 0);
    CHECK(items[3].iCharPos == 6); /* the terminator, where the text ends */
    CHECK(items[0].a.eScript != items[1].a.eScript);
    CHECK(items[0].a.eScript == items[2].a.eScript);

    memset(glyphs, 0xee, sizeof glyphs);
    memset(clust, 0xee, sizeof clust);
    memset(cmap, 0xee, sizeof cmap);
    CHECK(ScriptShapeOpenType(dc, &cache, &items[1].a, tags[1], 0, NULL, NULL, 0, mixed + 2, 2,
                              COUNT, clust, char_props, glyphs, glyph_props, &glyph_count)
          == S_OK);
    CHECK(glyph_count == 2);
    /* The character map answers in logical order; a face without the
     * letters answers S_FALSE and zeroes, so only the order is asserted. */
    (void)ScriptGetCMap(dc, &cache, mixed + 2, 2, 0, cmap);
    CHECK(glyphs[0] == cmap[1] && glyphs[1] == cmap[0]);
    CHECK(clust[0] == 1 && clust[1] == 0);
    CHECK(glyph_props[0].sva.fClusterStart == 1 && glyph_props[1].sva.fClusterStart == 1);
    CHECK(ScriptFreeCache(&cache) == S_OK);

    /* A line that starts with a space is one run: the space belongs to
     * the run of the text it is in front of, not to one of its own (an
     * indented paragraph is a run, and Word's text is full of them). */
    {
        const WCHAR indented[] = L"  Hi";
        int n = -1;
        CHECK(ScriptItemizeOpenType(indented, 4, COUNT, NULL, NULL, items, tags, &n) == S_OK);
        CHECK(n == 1);
        CHECK(items[0].iCharPos == 0);
        CHECK(items[1].iCharPos == 4);
    }
}

/* Where a line may break, and what order the runs are drawn in. */
static void breaking(SCRIPT_ITEM *items) {
    SCRIPT_LOGATTR attrs[16];
    const WCHAR words[] = L"Hi there";
    const int len = 8;
    BYTE levels[4];
    int visual[4], logical[4];
    int i;

    memset(attrs, 0xee, sizeof attrs);
    CHECK(ScriptBreak(words, len, &items[0].a, attrs) == S_OK);
    for (i = 0; i < len; i++) {
        CHECK(attrs[i].fCharStop == 1);
    }
    CHECK(attrs[0].fWhiteSpace == 0 && attrs[0].fSoftBreak == 0);
    CHECK(attrs[2].fWhiteSpace == 1); /* the space */
    CHECK(attrs[3].fWhiteSpace == 0); /* the word after it */
    CHECK(attrs[3].fSoftBreak == 1 && attrs[3].fWordStop == 1);
    CHECK(attrs[4].fSoftBreak == 0 && attrs[4].fWordStop == 0);
    CHECK(ScriptBreak(words, 0, &items[0].a, attrs) == E_FAIL);

    /* A right-to-left run inside a left-to-right line is reversed. */
    levels[0] = 0;
    levels[1] = 1;
    levels[2] = 1;
    levels[3] = 0;
    memset(visual, 0xee, sizeof visual);
    memset(logical, 0xee, sizeof logical);
    CHECK(ScriptLayout(4, levels, visual, logical) == S_OK);
    CHECK(visual[0] == 0 && visual[1] == 2 && visual[2] == 1 && visual[3] == 3);
    /* The two maps are each other's inverse. */
    for (i = 0; i < 4; i++) {
        CHECK(logical[visual[i]] == i);
    }
    memset(logical, 0xee, sizeof logical);
    CHECK(ScriptLayout(4, levels, NULL, logical) == S_OK);
    CHECK(logical[0] == 0 && logical[1] == 2 && logical[2] == 1 && logical[3] == 3);
    CHECK(ScriptLayout(4, levels, NULL, NULL) == E_INVALIDARG);
    CHECK(ScriptLayout(0, levels, visual, logical) == E_INVALIDARG);
}

int main(void) {
    SCRIPT_ITEM items[COUNT];
    int count = 0;
    HBITMAP bitmap = NULL;
    HFONT font = NULL;
    HDC dc = make_dc(&bitmap, &font);

    CHECK(dc != NULL && bitmap != NULL && font != NULL);
    itemizing(items, &count);
    shaping(dc, items);
    directions(dc);
    breaking(items);
    DeleteDC(dc);
    DeleteObject(bitmap);
    DeleteObject(font);
    printf("usp10_test: ok\n");
    return 0;
}
