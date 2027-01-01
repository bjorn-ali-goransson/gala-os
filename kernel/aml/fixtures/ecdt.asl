/*
 * gala's own ECDT (ACPI 6.5 5.2.16, the Embedded Controller Boot
 * Resources Table) for ec.asl's EC: its command/status port 0x66, its
 * data port 0x62, GPE 0x17 and its path \_SB.EC0, so the EC's region
 * works before the namespace is loaded. Passed to QEMU with -acpitable
 * beside ec.aml. Compile: iasl ecdt.asl (a data table; no -p).
 */
[0004]                          Signature : "ECDT"    [Embedded Controller Boot Resources Table]
[0004]                       Table Length : 00000000
[0001]                           Revision : 01
[0001]                           Checksum : 00
[0006]                             Oem ID : "GALA  "
[0008]                       Oem Table ID : "ECDT    "
[0004]                       Oem Revision : 00000001
[0004]                    Asl Compiler ID : "INTL"
[0004]              Asl Compiler Revision : 20100528


[0012]            Command/Status Register : [Generic Address Structure]
[0001]                           Space ID : 01 [SystemIO]
[0001]                          Bit Width : 08
[0001]                         Bit Offset : 00
[0001]               Encoded Access Width : 00 [Undefined/Legacy]
[0008]                            Address : 0000000000000066

[0012]                      Data Register : [Generic Address Structure]
[0001]                           Space ID : 01 [SystemIO]
[0001]                          Bit Width : 08
[0001]                         Bit Offset : 00
[0001]               Encoded Access Width : 00 [Undefined/Legacy]
[0008]                            Address : 0000000000000062

[0004]                                UID : 00000001
[0001]                         GPE Number : 17
[0001]                           Namepath : "\_SB.EC0"
