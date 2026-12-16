//! The communications functions (GetCommState, SetCommTimeouts,
//! WaitCommEvent, ...): each is one or a few IOCTL_SERIAL_* requests of
//! ntddser.h on the port's handle, as Microsoft documents both sides;
//! the kernel's serial driver answers them (nt::serial, ARCHITECTURE
//! "Serial ports").

use super::*;
use crate::files::NtDeviceIoControlFile;

const fn ioctl(function: u32) -> u32 {
    // FILE_DEVICE_SERIAL_PORT, METHOD_BUFFERED, FILE_ANY_ACCESS.
    (0x1b << 16) | (function << 2)
}

const SET_BAUD_RATE: u32 = ioctl(1);
const SET_QUEUE_SIZE: u32 = ioctl(2);
const SET_LINE_CONTROL: u32 = ioctl(3);
const SET_BREAK_ON: u32 = ioctl(4);
const SET_BREAK_OFF: u32 = ioctl(5);
const IMMEDIATE_CHAR: u32 = ioctl(6);
const SET_TIMEOUTS: u32 = ioctl(7);
const GET_TIMEOUTS: u32 = ioctl(8);
const SET_DTR: u32 = ioctl(9);
const CLR_DTR: u32 = ioctl(10);
const RESET_DEVICE: u32 = ioctl(11);
const SET_RTS: u32 = ioctl(12);
const CLR_RTS: u32 = ioctl(13);
const SET_XOFF: u32 = ioctl(14);
const SET_XON: u32 = ioctl(15);
const GET_WAIT_MASK: u32 = ioctl(16);
const SET_WAIT_MASK: u32 = ioctl(17);
const WAIT_ON_MASK: u32 = ioctl(18);
const PURGE: u32 = ioctl(19);
const GET_BAUD_RATE: u32 = ioctl(20);
const GET_LINE_CONTROL: u32 = ioctl(21);
const GET_CHARS: u32 = ioctl(22);
const SET_CHARS: u32 = ioctl(23);
const GET_HANDFLOW: u32 = ioctl(24);
const SET_HANDFLOW: u32 = ioctl(25);
const GET_MODEMSTATUS: u32 = ioctl(26);
const GET_COMMSTATUS: u32 = ioctl(27);
const GET_PROPERTIES: u32 = ioctl(29);

/// SERIAL_HANDFLOW's ControlHandShake and FlowReplace bits.
const DTR_CONTROL: u32 = 0x01;
const DTR_HANDSHAKE: u32 = 0x02;
const CTS_HANDSHAKE: u32 = 0x08;
const DSR_HANDSHAKE: u32 = 0x10;
const DSR_SENSITIVITY: u32 = 0x40;
const ERROR_ABORT: u32 = 0x8000_0000;
const AUTO_TRANSMIT: u32 = 0x01;
const AUTO_RECEIVE: u32 = 0x02;
const ERROR_CHAR: u32 = 0x04;
const NULL_STRIPPING: u32 = 0x08;
const RTS_CONTROL: u32 = 0x40;
const RTS_HANDSHAKE: u32 = 0x80;
const TRANSMIT_TOGGLE: u32 = 0xc0;
const XOFF_CONTINUE: u32 = 0x8000_0000;

/// DCB's bit fields (winbase.h): their first bit and width.
const F_BINARY: (u32, u32) = (0, 1);
const F_PARITY: (u32, u32) = (1, 1);
const F_OUTX_CTS: (u32, u32) = (2, 1);
const F_OUTX_DSR: (u32, u32) = (3, 1);
const F_DTR_CONTROL: (u32, u32) = (4, 2);
const F_DSR_SENSITIVITY: (u32, u32) = (6, 1);
const F_TX_CONTINUE: (u32, u32) = (7, 1);
const F_OUTX: (u32, u32) = (8, 1);
const F_INX: (u32, u32) = (9, 1);
const F_ERROR_CHAR: (u32, u32) = (10, 1);
const F_NULL: (u32, u32) = (11, 1);
const F_RTS_CONTROL: (u32, u32) = (12, 2);
const F_ABORT_ON_ERROR: (u32, u32) = (14, 1);

/// DCB, as bytes: its fields' offsets.
const DCB_LEN: usize = 28;

fn field(flags: u32, (shift, bits): (u32, u32)) -> u32 {
    (flags >> shift) & ((1 << bits) - 1)
}

fn put(flags: &mut u32, (shift, bits): (u32, u32), value: u32) {
    let mask = ((1 << bits) - 1) << shift;
    *flags = (*flags & !mask) | ((value << shift) & mask);
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// One request on the port, done synchronously: the bytes answered, or
/// the NTSTATUS.
fn request(h: Handle, code: u32, input: &[u8], output: &mut [u8]) -> Result<usize, u32> {
    let mut iosb = [0usize; 2];
    let input_ptr = if input.is_empty() { core::ptr::null() } else { input.as_ptr() };
    let output_ptr = if output.is_empty() { core::ptr::null_mut() } else { output.as_mut_ptr() };
    // SAFETY: the buffers are valid for their lengths; a valid
    // IO_STATUS_BLOCK.
    let mut status = unsafe {
        NtDeviceIoControlFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            code,
            input_ptr,
            input.len() as u32,
            output_ptr,
            output.len() as u32,
        )
    };
    if status == STATUS_PENDING {
        // SAFETY: waits on the handle, signaled when the request completes.
        status = unsafe { NtWaitForSingleObject(h, 0, core::ptr::null()) };
        if status == STATUS_SUCCESS {
            status = iosb[0] as u32;
        }
    }
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    Ok(iosb[1])
}

/// A request with no answer: TRUE, or FALSE with the last error set.
fn simple(h: Handle, code: u32, input: &[u8]) -> Bool {
    match request(h, code, input, &mut []) {
        Ok(_) => TRUE,
        Err(status) => fail(status, FALSE),
    }
}

/// A request whose answer is one ULONG, written to `out`.
fn get_u32(h: Handle, code: u32, out: *mut u32) -> Bool {
    if out.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut b = [0u8; 4];
    match request(h, code, &[], &mut b) {
        Ok(_) => {
            // SAFETY: the caller's output pointer.
            unsafe { *out = u32::from_le_bytes(b) };
            TRUE
        }
        Err(status) => fail(status, FALSE),
    }
}

/// The DCB of the port's settings (GET_BAUD_RATE, GET_LINE_CONTROL,
/// GET_CHARS, GET_HANDFLOW).
fn get_state(h: Handle) -> Result<[u8; DCB_LEN], u32> {
    let (mut baud, mut line, mut chars, mut flow) = ([0u8; 4], [0u8; 3], [0u8; 6], [0u8; 16]);
    request(h, GET_BAUD_RATE, &[], &mut baud)?;
    request(h, GET_LINE_CONTROL, &[], &mut line)?;
    request(h, GET_CHARS, &[], &mut chars)?;
    request(h, GET_HANDFLOW, &[], &mut flow)?;
    let (control, replace) = (u32_at(&flow, 0), u32_at(&flow, 4));
    let mut flags = 0;
    put(&mut flags, F_BINARY, 1);
    put(&mut flags, F_PARITY, u32::from(line[1] != 0));
    put(&mut flags, F_OUTX_CTS, u32::from(control & CTS_HANDSHAKE != 0));
    put(&mut flags, F_OUTX_DSR, u32::from(control & DSR_HANDSHAKE != 0));
    let dtr = if control & DTR_HANDSHAKE != 0 { 2 } else { u32::from(control & DTR_CONTROL != 0) };
    put(&mut flags, F_DTR_CONTROL, dtr);
    put(&mut flags, F_DSR_SENSITIVITY, u32::from(control & DSR_SENSITIVITY != 0));
    put(&mut flags, F_TX_CONTINUE, u32::from(replace & XOFF_CONTINUE != 0));
    put(&mut flags, F_OUTX, u32::from(replace & AUTO_TRANSMIT != 0));
    put(&mut flags, F_INX, u32::from(replace & AUTO_RECEIVE != 0));
    put(&mut flags, F_ERROR_CHAR, u32::from(replace & ERROR_CHAR != 0));
    put(&mut flags, F_NULL, u32::from(replace & NULL_STRIPPING != 0));
    let rts = match replace & TRANSMIT_TOGGLE {
        RTS_CONTROL => 1,
        RTS_HANDSHAKE => 2,
        TRANSMIT_TOGGLE => 3,
        _ => 0,
    };
    put(&mut flags, F_RTS_CONTROL, rts);
    put(&mut flags, F_ABORT_ON_ERROR, u32::from(control & ERROR_ABORT != 0));
    let mut dcb = [0u8; DCB_LEN];
    dcb[0..4].copy_from_slice(&(DCB_LEN as u32).to_le_bytes());
    dcb[4..8].copy_from_slice(&baud);
    dcb[8..12].copy_from_slice(&flags.to_le_bytes());
    dcb[14..16].copy_from_slice(&(u32_at(&flow, 8) as u16).to_le_bytes()); // XonLim
    dcb[16..18].copy_from_slice(&(u32_at(&flow, 12) as u16).to_le_bytes()); // XoffLim
    // SERIAL_LINE_CONTROL is StopBits, Parity, WordLength; the DCB has
    // ByteSize, Parity, StopBits.
    dcb[18] = line[2];
    dcb[19] = line[1];
    dcb[20] = line[0];
    // XonChar, XoffChar, ErrorChar, EofChar, EvtChar.
    dcb[21] = chars[4];
    dcb[22] = chars[5];
    dcb[23] = chars[1];
    dcb[24] = chars[0];
    dcb[25] = chars[3];
    Ok(dcb)
}

/// GetCommState(hFile, lpDCB): the port's settings.
#[unsafe(no_mangle)]
pub extern "system" fn GetCommState(h: Handle, dcb: *mut u8) -> Bool {
    if dcb.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    match get_state(h) {
        Ok(state) => {
            // SAFETY: the caller's DCB.
            unsafe { core::ptr::copy_nonoverlapping(state.as_ptr(), dcb, DCB_LEN) };
            TRUE
        }
        Err(status) => fail(status, FALSE),
    }
}

/// SetCommState(hFile, lpDCB): the baud rate, the line control, the
/// special characters and the handshake and flow settings, in that
/// order; the first the port refuses fails it (ERROR_INVALID_PARAMETER
/// for a byte size, parity, stop bits or rate it cannot do, or an
/// XonChar equal to XoffChar).
#[unsafe(no_mangle)]
pub extern "system" fn SetCommState(h: Handle, dcb: *const u8) -> Bool {
    if dcb.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut d = [0u8; DCB_LEN];
    // SAFETY: the caller's DCB.
    unsafe { core::ptr::copy_nonoverlapping(dcb, d.as_mut_ptr(), DCB_LEN) };
    let flags = u32_at(&d, 8);
    let result = (|| {
        request(h, SET_BAUD_RATE, &d[4..8], &mut [])?;
        // SERIAL_LINE_CONTROL: StopBits, Parity, WordLength.
        request(h, SET_LINE_CONTROL, &[d[20], d[19], d[18]], &mut [])?;
        // The break character is not the DCB's: it stays.
        let mut chars = [0u8; 6];
        request(h, GET_CHARS, &[], &mut chars)?;
        chars[0] = d[24]; // EofChar
        chars[1] = d[23]; // ErrorChar
        chars[3] = d[25]; // EventChar
        chars[4] = d[21]; // XonChar
        chars[5] = d[22]; // XoffChar
        request(h, SET_CHARS, &chars, &mut [])?;
        let mut control = 0;
        match field(flags, F_DTR_CONTROL) {
            1 => control |= DTR_CONTROL,
            2 => control |= DTR_HANDSHAKE,
            _ => {}
        }
        for (f, bit) in [
            (F_OUTX_CTS, CTS_HANDSHAKE),
            (F_OUTX_DSR, DSR_HANDSHAKE),
            (F_DSR_SENSITIVITY, DSR_SENSITIVITY),
            (F_ABORT_ON_ERROR, ERROR_ABORT),
        ] {
            if field(flags, f) != 0 {
                control |= bit;
            }
        }
        let mut replace = match field(flags, F_RTS_CONTROL) {
            1 => RTS_CONTROL,
            2 => RTS_HANDSHAKE,
            3 => TRANSMIT_TOGGLE,
            _ => 0,
        };
        for (f, bit) in [
            (F_OUTX, AUTO_TRANSMIT),
            (F_INX, AUTO_RECEIVE),
            (F_ERROR_CHAR, ERROR_CHAR),
            (F_NULL, NULL_STRIPPING),
            (F_TX_CONTINUE, XOFF_CONTINUE),
        ] {
            if field(flags, f) != 0 {
                replace |= bit;
            }
        }
        let xon = u32::from(u16::from_le_bytes([d[14], d[15]]));
        let xoff = u32::from(u16::from_le_bytes([d[16], d[17]]));
        let mut flow = [0u8; 16];
        for (i, v) in [control, replace, xon, xoff].into_iter().enumerate() {
            flow[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        request(h, SET_HANDFLOW, &flow, &mut [])
    })();
    match result {
        Ok(_) => TRUE,
        Err(status) => fail(status, FALSE),
    }
}

/// GetCommTimeouts(hFile, lpCommTimeouts): COMMTIMEOUTS is
/// SERIAL_TIMEOUTS, five ULONGs.
#[unsafe(no_mangle)]
pub extern "system" fn GetCommTimeouts(h: Handle, timeouts: *mut u8) -> Bool {
    if timeouts.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut b = [0u8; 20];
    match request(h, GET_TIMEOUTS, &[], &mut b) {
        Ok(_) => {
            // SAFETY: the caller's COMMTIMEOUTS.
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), timeouts, b.len()) };
            TRUE
        }
        Err(status) => fail(status, FALSE),
    }
}

/// SetCommTimeouts(hFile, lpCommTimeouts).
#[unsafe(no_mangle)]
pub extern "system" fn SetCommTimeouts(h: Handle, timeouts: *const u8) -> Bool {
    if timeouts.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut b = [0u8; 20];
    // SAFETY: the caller's COMMTIMEOUTS.
    unsafe { core::ptr::copy_nonoverlapping(timeouts, b.as_mut_ptr(), b.len()) };
    simple(h, SET_TIMEOUTS, &b)
}

/// SetupComm(hFile, dwInQueue, dwOutQueue): the queue sizes asked for.
#[unsafe(no_mangle)]
pub extern "system" fn SetupComm(h: Handle, in_queue: u32, out_queue: u32) -> Bool {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&in_queue.to_le_bytes());
    b[4..8].copy_from_slice(&out_queue.to_le_bytes());
    simple(h, SET_QUEUE_SIZE, &b)
}

/// PurgeComm(hFile, dwFlags): PURGE_TXABORT, RXABORT, TXCLEAR, RXCLEAR.
#[unsafe(no_mangle)]
pub extern "system" fn PurgeComm(h: Handle, flags: u32) -> Bool {
    simple(h, PURGE, &flags.to_le_bytes())
}

/// ClearCommError(hFile, lpErrors, lpStat): the errors since the last
/// call (CE_*, cleared by it) and the COMSTAT: why sending waits, the
/// bytes in each queue.
#[unsafe(no_mangle)]
pub extern "system" fn ClearCommError(h: Handle, errors: *mut u32, stat: *mut u32) -> Bool {
    // SERIAL_STATUS: Errors, HoldReasons, AmountInInQueue,
    // AmountInOutQueue, EofReceived, WaitForImmediate.
    let mut b = [0u8; 20];
    if let Err(status) = request(h, GET_COMMSTATUS, &[], &mut b) {
        return fail(status, FALSE);
    }
    let serial = u32_at(&b, 0);
    if !errors.is_null() {
        // SERIAL_ERROR_* to CE_*: BREAK, FRAMING, OVERRUN, QUEUEOVERRUN,
        // PARITY.
        let mut ce = 0;
        for (from, to) in [(0x01, 0x10), (0x02, 0x08), (0x04, 0x02), (0x08, 0x01), (0x10, 0x04)] {
            if serial & from != 0 {
                ce |= to;
            }
        }
        // SAFETY: the caller's output pointer.
        unsafe { *errors = ce };
    }
    if !stat.is_null() {
        // COMSTAT's bits: fCtsHold, fDsrHold, fRlsdHold, fXoffHold,
        // fXoffSent (HoldReasons' order), fEof, fTxim.
        let bits = (u32_at(&b, 4) & 0x1f) | u32::from(b[16] != 0) << 5 | u32::from(b[17] != 0) << 6;
        // SAFETY: the caller's COMSTAT (three DWORDs).
        unsafe {
            *stat = bits;
            *stat.add(1) = u32_at(&b, 8);
            *stat.add(2) = u32_at(&b, 12);
        }
    }
    TRUE
}

/// EscapeCommFunction(hFile, dwFunc): SETXOFF 1, SETXON 2, SETRTS 3,
/// CLRRTS 4, SETDTR 5, CLRDTR 6, RESETDEV 7, SETBREAK 8, CLRBREAK 9.
#[unsafe(no_mangle)]
pub extern "system" fn EscapeCommFunction(h: Handle, function: u32) -> Bool {
    let code = match function {
        1 => SET_XOFF,
        2 => SET_XON,
        3 => SET_RTS,
        4 => CLR_RTS,
        5 => SET_DTR,
        6 => CLR_DTR,
        7 => RESET_DEVICE,
        8 => SET_BREAK_ON,
        9 => SET_BREAK_OFF,
        _ => return fail_with(ERROR_INVALID_PARAMETER, FALSE),
    };
    simple(h, code, &[])
}

/// SetCommBreak(hFile): the line held in the break state.
#[unsafe(no_mangle)]
pub extern "system" fn SetCommBreak(h: Handle) -> Bool {
    simple(h, SET_BREAK_ON, &[])
}

/// ClearCommBreak(hFile).
#[unsafe(no_mangle)]
pub extern "system" fn ClearCommBreak(h: Handle) -> Bool {
    simple(h, SET_BREAK_OFF, &[])
}

/// TransmitCommChar(hFile, cChar): the character ahead of what is
/// being written.
#[unsafe(no_mangle)]
pub extern "system" fn TransmitCommChar(h: Handle, c: i8) -> Bool {
    simple(h, IMMEDIATE_CHAR, &[c as u8])
}

/// GetCommModemStatus(hFile, lpModemStat): MS_CTS_ON, MS_DSR_ON,
/// MS_RING_ON, MS_RLSD_ON (the 16550's modem status bits).
#[unsafe(no_mangle)]
pub extern "system" fn GetCommModemStatus(h: Handle, status: *mut u32) -> Bool {
    get_u32(h, GET_MODEMSTATUS, status)
}

/// SetCommMask(hFile, dwEvtMask): the events WaitCommEvent waits for; a
/// wait in progress returns with no event.
#[unsafe(no_mangle)]
pub extern "system" fn SetCommMask(h: Handle, mask: u32) -> Bool {
    simple(h, SET_WAIT_MASK, &mask.to_le_bytes())
}

/// GetCommMask(hFile, lpEvtMask).
#[unsafe(no_mangle)]
pub extern "system" fn GetCommMask(h: Handle, mask: *mut u32) -> Bool {
    get_u32(h, GET_WAIT_MASK, mask)
}

/// WaitCommEvent(hFile, lpEvtMask, lpOverlapped): the events of the mask
/// that came. With an OVERLAPPED the request reports through it (gala's
/// completes in the call; ROADMAP SER).
#[unsafe(no_mangle)]
pub extern "system" fn WaitCommEvent(h: Handle, mask: *mut u32, overlapped: *mut c_void) -> Bool {
    if mask.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    if !overlapped.is_null() {
        return crate::overlapped_request(
            core::ptr::null_mut(),
            overlapped,
            |event, ctx, iosb, _| {
                // SAFETY: the caller's mask and OVERLAPPED, valid until the
                // request completes.
                unsafe {
                    NtDeviceIoControlFile(
                        h,
                        event,
                        0,
                        ctx,
                        iosb,
                        WAIT_ON_MASK,
                        core::ptr::null(),
                        0,
                        mask.cast(),
                        4,
                    )
                }
            },
        );
    }
    get_u32(h, WAIT_ON_MASK, mask)
}

/// GetCommProperties(hFile, lpCommProp): what the port can do (COMMPROP
/// is SERIAL_COMMPROP, 64 bytes).
#[unsafe(no_mangle)]
pub extern "system" fn GetCommProperties(h: Handle, prop: *mut u8) -> Bool {
    if prop.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut b = [0u8; 64];
    match request(h, GET_PROPERTIES, &[], &mut b) {
        Ok(n) => {
            // SAFETY: the caller's COMMPROP.
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), prop, n.min(b.len())) };
            TRUE
        }
        Err(status) => fail(status, FALSE),
    }
}
