/*
 * Device initialization order (ACPI 6.5, 6.5.1 _INI): \_SB._INI first,
 * then each device's _STA and, when present, its _INI, depth first; a
 * device neither present nor functioning hides its children, one
 * functioning but not present does not. Each _STA and _INI marks the
 * order it ran in (ORDR). Compiled with `iasl -p devices devices.asl`.
 */
DefinitionBlock ("devices.aml", "DSDT", 2, "GALA", "DEVICES", 1)
{
    Name (ORDR, Buffer (16) {})
    Name (NEXT, 0)
    Method (MARK, 1) {
        ORDR [NEXT] = Arg0
        NEXT++
    }
    Scope (\_SB) {
        Method (_INI) { MARK (1) }
        Device (DEVA) {
            Name (_HID, "GALA0001")
            Method (_STA) {
                MARK (2)
                Return (0x0F)
            }
            Method (_INI) { MARK (3) }
            Device (DEVB) {
                Name (_HID, EisaId ("PNP0C0A"))
                Method (_INI) { MARK (4) }
            }
        }
        Device (GONE) {
            Name (_ADR, 1)
            Method (_STA) { Return (0) }
            Method (_INI) { MARK (9) }
            Device (CHLD) {
                Name (_ADR, 2)
                Method (_INI) { MARK (9) }
            }
        }
        Device (FUNC) {
            Name (_ADR, 3)
            Method (_STA) { Return (0x08) }
            Method (_INI) { MARK (9) }
            Device (KID) {
                Name (_ADR, 4)
                Method (_INI) { MARK (5) }
            }
        }
        Device (BROK) {
            Name (_ADR, 5)
            External (\NOPE, IntObj)
            Method (_INI) { Return (\NOPE) }
        }
    }
}
