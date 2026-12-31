/*
 * gala's AML interpreter's operator tests (kernel/aml/src/tests.rs):
 * each method returns what the ACPI 6.5 specification says it must
 * (a package of results, filled element by element: a package's
 * elements are data or names, not expressions).
 * Compiled with `iasl -p ops ops.asl` (ACPICA's compiler, as a tool).
 */
DefinitionBlock ("ops.aml", "DSDT", 2, "GALA", "OPS", 1)
{
    Name (INT1, 0x1234)
    Name (STR1, "hello")
    Name (BUF1, Buffer (4) { 1, 2, 3, 4 })
    Name (PKG1, Package () { 1, "two", Buffer () { 3 }, Package () { 4, 5 } })
    Name (CNT, 0)

    Method (ARIT, 0) {
        Local7 = Package (7) {}
        Local0 = 7 + 5
        Local7 [0] = Local0          // 12
        Local1 = Local0 * 3
        Local7 [1] = Local1          // 36
        Local2 = Local1 - 6
        Local7 [2] = Local2          // 30
        Local7 [3] = Local2 / 4      // 7
        Divide (Local2, 4, Local4, Local5)
        Local7 [4] = Local4          // 2
        Local7 [5] = Local5          // 7
        Local7 [6] = Local2 % 7      // 2
        Return (Local7)
    }
    Method (BITS, 0) {
        Local7 = Package (11) {}
        Local7 [0] = 0xF0 & 0x3C
        Local7 [1] = 0xF0 | 0x0F
        Local7 [2] = 0xFF ^ 0x0F
        Local7 [3] = 1 << 4
        Local7 [4] = 0x80 >> 3
        Local7 [5] = FindSetLeftBit (0x80)
        Local7 [6] = FindSetRightBit (0x80)
        Local7 [7] = FindSetLeftBit (0)
        Local7 [8] = NAnd (0xFF, 0x0F)
        Local7 [9] = NOr (0, 0)
        Local7 [10] = ~0
        Return (Local7)
    }
    Method (LOGI, 0) {
        Local0 = 0
        If (5 > 3) { Local0 |= 1 }
        If (5 < 3) { Local0 |= 2 } Else { Local0 |= 4 }
        If (5 == 5 && 2 != 3) { Local0 |= 8 }
        If (!(5 >= 6) || 0) { Local0 |= 16 }
        If ("abc" == "abc") { Local0 |= 32 }
        If ("abd" > "abc") { Local0 |= 64 }
        Local1 = Buffer () { 1, 2 }
        If (Local1 == Buffer () { 1, 2 }) { Local0 |= 128 }
        If (5 <= 5) { Local0 |= 256 }
        Return (Local0)
    }
    Method (LOOP, 1) {
        Local0 = 0
        Local1 = 0
        While (Local0 < Arg0) {
            Local0++
            If (Local0 == 3) { Continue }
            If (Local0 == 8) { Break }
            Local1 += Local0
        }
        Return (Local1)
    }
    Method (FACT, 1) {
        If (Arg0 <= 1) { Return (1) }
        Return (Arg0 * FACT (Arg0 - 1))
    }
    Method (CONV, 0) {
        Local7 = Package (15) {}
        Local7 [0] = ToInteger ("123")
        Local7 [1] = ToInteger ("0x1F")
        Local7 [2] = ToBuffer (0x0201)
        Local7 [3] = ToDecimalString (42)
        Local7 [4] = ToHexString (0xAB)
        Local7 [5] = ToString (Buffer () { 0x41, 0x42, 0, 0x43 }, Ones)
        Local7 [6] = Concatenate ("ab", "cd")
        Local7 [7] = Concatenate (Buffer () { 1 }, Buffer () { 2 })
        Local7 [8] = Concatenate (0x01, 0x02)
        Local7 [9] = ToBCD (1234)
        Local7 [10] = FromBCD (0x1234)
        Local7 [11] = Mid ("abcdef", 2, 3)
        Local7 [12] = SizeOf (STR1)
        Local7 [13] = SizeOf (BUF1)
        Local7 [14] = SizeOf (PKG1)
        Return (Local7)
    }
    Method (REFS, 0) {
        Local7 = Package (8) {}
        Local7 [0] = DerefOf (PKG1 [1])                 // "two"
        Local7 [1] = DerefOf (DerefOf (PKG1 [3]) [1])   // 5
        BUF1 [2] = 0x33
        Local7 [2] = DerefOf (BUF1 [2])                 // 0x33
        Local3 = RefOf (INT1)
        Local7 [3] = DerefOf (Local3)                   // 0x1234
        Local5 = 0
        If (CondRefOf (\NOPE)) { Local5 = 1 }
        If (CondRefOf (\INT1, Local6)) { Local5 |= 2 }
        Local7 [4] = Local5                             // 2
        Local7 [5] = ObjectType (INT1)                  // 1
        Local7 [6] = ObjectType (PKG1)                  // 4
        Local7 [7] = ObjectType (\ARIT)                 // 8
        Return (Local7)
    }
    Method (BYRF, 1) { Arg0 = 0x55 }
    Method (STOR, 0) {
        Local7 = Package (5) {}
        BYRF (RefOf (CNT))                // through the reference
        Local7 [0] = CNT                  // 0x55
        INT1 = "77"                       // converted: integer 0x77
        Local7 [1] = INT1
        STR1 = 0x41                       // converted: "0000000000000041"
        Local7 [2] = STR1
        Local1 = Package (3) { 1 }
        Local1 [2] = "x"
        Local7 [3] = SizeOf (Local1)      // 3
        Local7 [4] = DerefOf (Local1 [2]) // "x"
        Return (Local7)
    }
    Method (FLDS, 0) {
        Name (BUFF, Buffer (8) { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 })
        CreateDWordField (BUFF, 0, DW0)
        CreateWordField (BUFF, 4, W2)
        CreateByteField (BUFF, 6, B6)
        CreateBitField (BUFF, 63, BT63)
        CreateField (BUFF, 4, 8, NIB)
        Local7 = Package (4) {}
        Local7 [0] = DW0        // 0x44332211
        W2 = 0xBEEF
        BT63 = 0
        Local7 [1] = B6         // 0x77
        Local7 [2] = NIB        // 0x21
        Local7 [3] = BUFF       // 11 22 33 44 EF BE 77 08
        Return (Local7)
    }
    Method (OSIQ, 0) {
        Local0 = 0
        If (_OSI ("Windows 2009")) { Local0 |= 1 }
        If (_OSI ("Windows 2022")) { Local0 |= 2 }
        If (_OSI ("Linux")) { Local0 |= 4 }
        If (_OSI ("Windows 2099")) { Local0 |= 8 }
        Local7 = Package (3) {}
        Local7 [0] = Local0
        Local7 [1] = \_OS
        Local7 [2] = \_REV
        Return (Local7)
    }
    Method (MTCH, 0) {
        Local0 = Package () { 3, 8, 1, 9 }
        Local7 = Package (3) {}
        Local7 [0] = Match (Local0, MGT, 4, MTR, 0, 0)   // 1
        Local7 [1] = Match (Local0, MEQ, 9, MTR, 0, 0)   // 3
        Local7 [2] = Match (Local0, MLT, 0, MTR, 0, 0)   // Ones
        Return (Local7)
    }
    Mutex (MUT0, 0)
    Event (EVT0)
    Method (SYNC, 0) {
        Local7 = Package (3) {}
        Local7 [0] = Acquire (MUT0, 0xFFFF)     // 0: acquired
        Release (MUT0)
        Signal (EVT0)
        Local7 [1] = Wait (EVT0, 10)            // 0: signalled
        Local7 [2] = Wait (EVT0, 10)            // non-zero: timed out
        Return (Local7)
    }
    Method (SER, 0, Serialized) {
        Name (TMP, 5)
        Return (TMP)
    }
    Method (DBUG, 0) {
        Debug = "debug text"
        Notify (\_SB, 0x80)
        Return (0)
    }
    Method (MOD0, 0) { Local0 = 0
        Return (5 % Local0) }
    Method (ALIS, 0) { Return (INTA) }
    Alias (INT1, INTA)
    Name (PKGN, Package () { \INT1, \_SB, MISS })
    External (MISS, IntObj)
}
