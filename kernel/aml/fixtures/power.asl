/*
 * gala's own SSDT for the power scenarios (user/power_test; xtask passes
 * it to QEMU with -acpitable): an AC adapter offline, one battery and a
 * lid, written from the ACPI 6.5 specification (chapter 10's Control
 * Method Batteries and AC adapters, chapter 9's Control Method Lid
 * Device), plus \_TTS and \_PTS
 * that say they were called (Debug), which QEMU's own tables lack.
 *
 * The battery: 50000 mWh designed, 40000 at its last full charge, 30000
 * left, discharging at 10000 mW: 75 percent, 3 hours left of 4 at full
 * charge. The lid is closed, said at boot by its _INI (Notify 0x80: the
 * lid's status changed).
 *
 * Compile: iasl -p power power.asl (WORKFLOW "ACPI test tables").
 */
DefinitionBlock ("", "SSDT", 2, "GALA", "POWER", 1)
{
    Method (\_TTS, 1, NotSerialized)
    {
        Debug = "gala SSDT: _TTS"
        Debug = Arg0
    }

    Method (\_PTS, 1, NotSerialized)
    {
        Debug = "gala SSDT: _PTS"
        Debug = Arg0
    }

    Scope (\_SB)
    {
        Device (ADP1)
        {
            Name (_HID, "ACPI0003")
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }

            /* Off line (_PSR 0). */
            Method (_PSR, 0, NotSerialized)
            {
                Return (Zero)
            }
        }

        Device (BAT0)
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, Zero)
            /* Present, enabled, shown, functioning, a battery present. */
            Method (_STA, 0, NotSerialized)
            {
                Return (0x1F)
            }

            /* _BIX: revision 1, mWh, design 50000, last full 40000,
             * rechargeable, 11100 mV, warning 4000, low 2000, 12
             * cycles, 95.000 % accuracy, sampling and averaging
             * intervals unknown, granularities 100, model, serial,
             * type, OEM, no swapping. */
            Method (_BIX, 0, NotSerialized)
            {
                Return (Package (0x15)
                {
                    0x01,
                    Zero,
                    50000,
                    40000,
                    One,
                    11100,
                    4000,
                    2000,
                    12,
                    95000,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    100,
                    100,
                    "gala battery",
                    "0001",
                    "LION",
                    "gala",
                    Zero
                })
            }

            /* _BIF: the same for an OS that reads it. */
            Method (_BIF, 0, NotSerialized)
            {
                Return (Package (0x0D)
                {
                    Zero,
                    50000,
                    40000,
                    One,
                    11100,
                    4000,
                    2000,
                    100,
                    100,
                    "gala battery",
                    "0001",
                    "LION",
                    "gala"
                })
            }

            /* _BST: discharging, 10000 mW, 30000 mWh left, 11100 mV. */
            Method (_BST, 0, NotSerialized)
            {
                Return (Package (0x04)
                {
                    One,
                    10000,
                    30000,
                    11100
                })
            }
        }

        Device (LID0)
        {
            Name (_HID, EisaId ("PNP0C0D"))
            /* Closed (_LID 0). */
            Method (_LID, 0, NotSerialized)
            {
                Return (Zero)
            }

            /* The lid's state said at boot. */
            Method (_INI, 0, NotSerialized)
            {
                Notify (LID0, 0x80)
            }
        }
    }
}
