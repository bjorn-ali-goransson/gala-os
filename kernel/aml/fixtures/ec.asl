/*
 * gala's own SSDT for a laptop's embedded controller (ACPI 6.5 chapter
 * 12), for the `ec=sim` scenarios (xtask passes it to QEMU with
 * -acpitable, with ecdt.aml): an EC at ports 0x62 (data) and 0x66
 * (command/status) with GPE 0x17, and a battery, an AC adapter and a lid
 * whose state is in the EC's space, as on a laptop. QEMU has no EC: the
 * kernel's `ec=sim` puts gala's model of an EC's firmware behind those
 * two ports (kernel/aml/src/ec.rs, kernel/src/acpi/ec.rs), which keeps
 * the same space.
 *
 * The EC's space (the model fills it):
 *   0x00 ECFL: bit 0 the AC adapter on line, bit 1 a battery present,
 *        bit 2 the lid open
 *   0x01 BSTA: _BST's state (bit 0 discharging, 1 charging, 2 critical)
 *   0x02 BRAT: the present rate, 10 mW a unit (16 bits)
 *   0x04 BREM: the remaining capacity, 10 mWh a unit
 *   0x06 BVOL: the present voltage, mV
 *   0x08 BFCC: the last full charge, 10 mWh a unit
 *   0x0A BDCP: the design capacity, 10 mWh a unit
 *   0x10 BKLV: the panel's brightness, percent (ROADMAP HW step 5 (h))
 * Queries (_Qxx): 0x50 the AC adapter plugged in or out, 0x51 the
 * battery's status, 0x52 the lid, 0x53 and 0x54 the brightness-up and
 * -down keys (Notify 0x86 and 0x87 on the panel, appendix B.7).
 *
 * The panel is a display output device (appendix B) of a graphics
 * adapter of gala's own (GFX0, beside QEMU's PCI tree, which this table
 * does not touch): its brightness levels (_BCL), its level (_BQC), and
 * setting it (_BCM) through the EC.
 *
 * Until the OS says the EC's region works (_REG(3, 1)) the methods do
 * not touch it (ECOK), as laptops' firmware does.
 *
 * Wake devices (ACPI 6.5 7.3.13 _PRW, 7.3.14 _PSW, 7.3.1 _DSW): the lid
 * wakes the machine through the EC's GPE from S3 (_DSW; its power
 * resource WKPR turned on for it), a keyboard through GPE 0x18 from S3
 * (_PSW only, as older firmware has it), a sleep button only from S1,
 * and a device of gala's own that wakes from S4 but is no device whose
 * wake an OS arms unasked. Each records what it was told (WAKE, the
 * last _DSW's or _PSW's enable; DSWS, _DSW's sleep state) for the host
 * tests.
 *
 * Compile: iasl -p ec ec.asl (WORKFLOW "ACPI test tables").
 */
DefinitionBlock ("", "SSDT", 2, "GALA", "EC", 1)
{
    Scope (\_SB)
    {
        Device (EC0)
        {
            Name (_HID, EisaId ("PNP0C09"))
            Name (_UID, One)
            Name (_GPE, 0x17)
            Name (_CRS, ResourceTemplate ()
            {
                IO (Decode16, 0x0062, 0x0062, 0x00, 0x01)
                IO (Decode16, 0x0066, 0x0066, 0x00, 0x01)
            })
            Name (ECOK, Zero)
            Method (_REG, 2, NotSerialized)
            {
                If (Arg0 == 3)
                {
                    ECOK = Arg1
                    Debug = "gala SSDT: EC _REG"
                }
            }

            OperationRegion (ECOR, EmbeddedControl, Zero, 0xFF)
            Field (ECOR, ByteAcc, Lock, Preserve)
            {
                ADP, 1,
                BPRS, 1,
                LIDS, 1,
                Offset (0x01),
                BSTA, 8,
                BRAT, 16,
                BREM, 16,
                BVOL, 16,
                BFCC, 16,
                BDCP, 16,
                Offset (0x10),
                BKLV, 8
            }

            Method (_Q50, 0, NotSerialized)
            {
                Notify (\_SB.ADP1, 0x80)
                Notify (\_SB.BAT0, 0x80)
            }

            Method (_Q51, 0, NotSerialized)
            {
                Notify (\_SB.BAT0, 0x80)
            }

            Method (_Q52, 0, NotSerialized)
            {
                Notify (\_SB.LID0, 0x80)
            }

            Method (_Q53, 0, NotSerialized)
            {
                Notify (\_SB.GFX0.DD1F, 0x86)
            }

            Method (_Q54, 0, NotSerialized)
            {
                Notify (\_SB.GFX0.DD1F, 0x87)
            }
        }

        Device (GFX0)
        {
            Name (_ADR, 0x00020000)
            /* The panel: _ADR's display type 4 (bits 11:8), an internal
             * flat panel (appendix B.3.2). */
            Device (DD1F)
            {
                Name (_ADR, 0x0400)
                /* On full power 80, on battery 40; then the levels, in
                 * no order and one twice, as firmware lists them. */
                Name (_BCL, Package (0x0E)
                {
                    80, 40, 100, 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 50
                })
                Name (LVL, 50)
                Method (_BCM, 1, NotSerialized)
                {
                    LVL = Arg0
                    If (\_SB.EC0.ECOK)
                    {
                        \_SB.EC0.BKLV = Arg0
                    }
                }

                Method (_BQC, 0, NotSerialized)
                {
                    If (\_SB.EC0.ECOK)
                    {
                        Return (\_SB.EC0.BKLV)
                    }
                    Return (LVL)
                }
            }
        }

        Device (ADP1)
        {
            Name (_HID, "ACPI0003")
            Method (_PSR, 0, NotSerialized)
            {
                If (\_SB.EC0.ECOK)
                {
                    Return (\_SB.EC0.ADP)
                }
                Return (One)
            }
        }

        Device (BAT0)
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized)
            {
                If (\_SB.EC0.ECOK)
                {
                    If (\_SB.EC0.BPRS)
                    {
                        Return (0x1F)
                    }
                }
                Return (0x0F)
            }

            /* _BIX from the EC: mWh, the design and last full charge,
             * the rest fixed. */
            Method (_BIX, 0, NotSerialized)
            {
                Local0 = Package (0x15)
                {
                    0x01, Zero, 0xFFFFFFFF, 0xFFFFFFFF, One, 11100, 4000, 2000,
                    12, 95000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
                    100, 100, "gala EC battery", "0002", "LION", "gala", Zero
                }
                If (\_SB.EC0.ECOK)
                {
                    Local0 [0x02] = \_SB.EC0.BDCP * 10
                    Local0 [0x03] = \_SB.EC0.BFCC * 10
                }
                Return (Local0)
            }

            Method (_BST, 0, NotSerialized)
            {
                Local0 = Package (0x04)
                {
                    Zero, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF
                }
                If (\_SB.EC0.ECOK)
                {
                    Local0 [Zero] = \_SB.EC0.BSTA
                    Local0 [One] = \_SB.EC0.BRAT * 10
                    Local0 [0x02] = \_SB.EC0.BREM * 10
                    Local0 [0x03] = \_SB.EC0.BVOL
                }
                Return (Local0)
            }
        }

        PowerResource (WKPR, 0, 0)
        {
            Name (ON, Zero)
            Method (_STA, 0, NotSerialized)
            {
                Return (ON)
            }

            Method (_ON, 0, NotSerialized)
            {
                ON = One
            }

            Method (_OFF, 0, NotSerialized)
            {
                ON = Zero
            }
        }

        Device (KBD1)
        {
            Name (_HID, EisaId ("PNP0303"))
            Name (_PRW, Package (0x02)
            {
                0x18, 0x03
            })
            Name (WAKE, 0xFF)
            Method (_PSW, 1, NotSerialized)
            {
                WAKE = Arg0
            }
        }

        Device (SLPB)
        {
            Name (_HID, EisaId ("PNP0C0E"))
            Name (_PRW, Package (0x02)
            {
                0x19, One
            })
        }

        Device (GWK0)
        {
            Name (_HID, "GALA0001")
            Name (_PRW, Package (0x02)
            {
                0x1A, 0x04
            })
        }

        Device (LID0)
        {
            Name (_HID, EisaId ("PNP0C0D"))
            Name (_PRW, Package (0x03)
            {
                0x17, 0x03, WKPR
            })
            Name (WAKE, 0xFF)
            Name (DSWS, 0xFF)
            Method (_DSW, 3, NotSerialized)
            {
                WAKE = Arg0
                DSWS = Arg1
            }

            Method (_PSW, 1, NotSerialized)
            {
                /* Never called: _DSW is there. */
                WAKE = 0x55
            }

            Method (_LID, 0, NotSerialized)
            {
                If (\_SB.EC0.ECOK)
                {
                    Return (\_SB.EC0.LIDS)
                }
                Return (One)
            }
        }
    }
}
