/*
 * A Generic Event Device (ACPI 6.5 5.6.9), gala's own, in the shape a
 * hardware-reduced machine's firmware gives it: one Interrupt descriptor
 * per event (the power button's, edge-triggered, and a second, level,
 * for a sleep button), and _EVT, which reads the event selector (a
 * SystemMemory register, as a virt machine's GED has) and notifies the
 * device the event is for. Host-tested in kernel/aml/src/tests.rs
 * (`generic_event_device`). Compile: iasl -p ged ged.asl.
 */
DefinitionBlock ("", "SSDT", 2, "GALA", "GED", 1)
{
    Scope (\_SB)
    {
        Device (PWRB)
        {
            Name (_HID, "PNP0C0C")
        }

        Device (SLPB)
        {
            Name (_HID, "PNP0C0E")
        }

        Device (GED0)
        {
            Name (_HID, "ACPI0013")
            Name (_UID, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive) { 41 }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 42 }
            })
            OperationRegion (EREG, SystemMemory, 0x09080000, 4)
            Field (EREG, DWordAcc, NoLock, WriteAsZeros)
            {
                ESEL, 32
            }

            /* Arg0: the interrupt that came. The selector's bit 1 is a
             * power button press. */
            Method (_EVT, 1, Serialized)
            {
                If (Arg0 == 41)
                {
                    Local0 = ESEL
                    If ((Local0 & 2) == 2)
                    {
                        Notify (PWRB, 0x80)
                    }
                }
                If (Arg0 == 42)
                {
                    Notify (SLPB, 0x80)
                }
            }
        }
    }
}
