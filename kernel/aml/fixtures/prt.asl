/*
 * PCI interrupt routing as a PC chipset's firmware writes it (ACPI 6.5,
 * 6.2.13 _PRT, 6.2.12 _PRS, 6.2.16 _SRS, 6.2.2 _CRS): a host bridge whose
 * _PRT sends device 3's INTA to a link device and device 4's to GSI 22,
 * the link's IRQ in the PCI-to-ISA bridge's routing register (0x80:
 * disabled). Compiled with `iasl -p prt prt.asl`.
 */
DefinitionBlock ("prt.aml", "DSDT", 1, "GALA", "PRT", 1)
{
    Name (PICF, 0)
    Method (_PIC, 1) { PICF = Arg0 }
    Scope (\_SB) {
        Device (PCI0) {
            Name (_HID, EisaId ("PNP0A03"))
            Name (_ADR, 0)
            Method (_PRT, 0) {
                If (PICF) {
                    Return (Package () {
                        Package () { 0x0003FFFF, 0, LNKA, 0 },
                        Package () { 0x0004FFFF, 0, 0, 22 },
                        Package () { 0x0005FFFF, 1, \_SB.LNKA, 0 }
                    })
                }
                Return (Package () { Package () { 0x0003FFFF, 0, 0, 9 } })
            }
            Device (ISA) {
                Name (_ADR, 0x00010000)
                OperationRegion (P40C, PCI_Config, 0x60, 0x04)
                Field (P40C, ByteAcc, NoLock, Preserve) {
                    PRQ0, 8
                }
            }
        }
        Device (LNKA) {
            Name (_HID, EisaId ("PNP0C0F"))
            Name (_UID, 1)
            Name (_PRS, ResourceTemplate () {
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared) { 5, 10, 11 }
            })
            Method (_CRS, 0) {
                Local0 = ResourceTemplate () {
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Shared) { 0 }
                }
                CreateDWordField (Local0, 5, IRQV)
                If (!(\_SB.PCI0.ISA.PRQ0 & 0x80)) {
                    IRQV = \_SB.PCI0.ISA.PRQ0
                }
                Return (Local0)
            }
            Method (_SRS, 1) {
                CreateDWordField (Arg0, 5, PRRI)
                \_SB.PCI0.ISA.PRQ0 = PRRI
            }
        }
    }
}
