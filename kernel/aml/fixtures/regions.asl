/*
 * Operation regions and their fields (kernel/aml/src/tests.rs): every
 * access the test's platform model sees is checked against what ACPI 6.5
 * 5.5.2.4 and 19.6.48 (Field), 19.6.64 (IndexField), 19.6.7 (BankField)
 * say it must be. Compiled with `iasl -p regions regions.asl`.
 */
DefinitionBlock ("regions.aml", "DSDT", 2, "GALA", "REGIONS", 1)
{
    OperationRegion (IOR, SystemIO, 0x100, 0x10)
    Field (IOR, ByteAcc, NoLock, Preserve) {
        IO0, 8,
        IO1, 8,
        , 4,
        NIB, 4,
        Offset (4),
        DW, 32
    }
    Field (IOR, DWordAcc, NoLock, WriteAsZeros) {
        Offset (8),
        , 4,
        BITS, 8
    }
    Field (IOR, ByteAcc, NoLock, Preserve) {
        Offset (0x0C),
        IDX, 8,
        DAT, 8,
        BNK, 8
    }
    IndexField (IDX, DAT, ByteAcc, NoLock, Preserve) {
        Offset (2),
        IFA, 8,
        IFB, 4
    }
    BankField (IOR, BNK, 1, ByteAcc, NoLock, Preserve) {
        Offset (0x0F),
        BK1, 8
    }
    OperationRegion (MEM, SystemMemory, 0xFED00000, 0x20)
    Field (MEM, QWordAcc, NoLock, Preserve) {
        MQ, 64
    }
    Field (MEM, AnyAcc, NoLock, Preserve) {
        Offset (0x10),
        MBIG, 128
    }
    Name (MLEN, 0x20)
    OperationRegion (MEM2, SystemMemory, 0xFED00000, MLEN)
    Field (MEM2, ByteAcc, NoLock, Preserve) {
        Offset (0x1F),
        LAST, 8,
        OVER, 8
    }
    Scope (\_SB) {
        Device (PCI0) {
            Name (_HID, EisaId ("PNP0A08"))
            Name (_CID, EisaId ("PNP0A03"))
            Name (_BBN, 0)
            Device (LPC) {
                Name (_ADR, 0x001F0000)
                OperationRegion (LPCR, PCI_Config, 0x60, 4)
                Field (LPCR, ByteAcc, NoLock, Preserve) {
                    PRQA, 8,
                    PRQB, 8
                }
            }
        }
    }
    Method (WRIT, 0) {
        IO0 = 0xAA
        IO1 = 0x55
        NIB = 0x0F
        DW = 0x12345678
        BITS = 0xFF
        MQ = 0x1122334455667788
        IFA = 0x77
        IFB = 0x03
        BK1 = 0x99
        \_SB.PCI0.LPC.PRQA = 0x0B
    }
    Method (READ, 0) {
        Local7 = Package (8) {}
        Local7 [0] = IO0
        Local7 [1] = NIB
        Local7 [2] = DW
        Local7 [3] = MQ
        Local7 [4] = IFA
        Local7 [5] = BK1
        Local7 [6] = \_SB.PCI0.LPC.PRQA
        Local7 [7] = MBIG
        Return (Local7)
    }
    Method (PAST, 0) { Return (OVER) }
}
