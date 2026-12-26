//! TLS, the server side, through Schannel (secur32's AcceptSecurityContext
//! with the server's certificate; ARCHITECTURE "Schannel (TLS)"): the
//! handshake fed with what arrives, then records sealed and opened in
//! place ("Using SSPI with a Windows Sockets Server", EncryptMessage and
//! DecryptMessage (Schannel)).

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use super::ffi::*;
use super::wide;

/// The server's credential: its certificate context, with its key.
pub struct Credential(SecHandle);

impl Credential {
    pub fn new(cert: *const c_void) -> Result<Credential, u32> {
        let certs = [cert];
        let creds = SchannelCred {
            version: SCHANNEL_CRED_VERSION,
            creds: 1,
            cred: certs.as_ptr(),
            root_store: null_mut(),
            mappers: 0,
            mapper: null(),
            algs: 0,
            alg: null(),
            enabled_protocols: SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER,
            min_strength: 0,
            max_strength: 0,
            lifespan: 0,
            flags: 0,
            format: 0,
        };
        let mut h = NO_HANDLE;
        let mut expiry = 0;
        // SAFETY: SSPI with structures of ours.
        let r = unsafe {
            AcquireCredentialsHandleW(
                null(),
                wide("Microsoft Unified Security Protocol Provider").as_ptr(),
                SECPKG_CRED_INBOUND,
                null_mut(),
                (&creds as *const SchannelCred).cast(),
                0,
                0,
                &mut h,
                &mut expiry,
            )
        };
        if r != SEC_E_OK { Err(r) } else { Ok(Credential(h)) }
    }
}

/// What the handshake did with what it was given.
pub enum Step {
    /// More from the client is needed.
    More,
    /// The connection is up.
    Done,
}

pub struct Tls {
    context: SecHandle,
    started: bool,
    /// header, maximum message, trailer.
    sizes: [u32; 3],
    /// SP_PROT_ of the connection (SECPKG_ATTR_CONNECTION_INFO).
    pub protocol: u32,
    /// Whether the client sent its close_notify.
    pub closed: bool,
}

impl Drop for Tls {
    fn drop(&mut self) {
        if self.started {
            // SAFETY: our context.
            unsafe { DeleteSecurityContext(&mut self.context) };
        }
    }
}

impl Tls {
    pub fn new() -> Tls {
        Tls { context: NO_HANDLE, started: false, sizes: [0; 3], protocol: 0, closed: false }
    }

    /// Feeds the handshake from `input` (what is used is taken out of it);
    /// what to send is added to `out`.
    pub fn handshake(
        &mut self,
        cred: &mut Credential,
        input: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> Result<Step, u32> {
        loop {
            if input.is_empty() {
                return Ok(Step::More);
            }
            let mut ib = [
                SecBuffer {
                    size: input.len() as u32,
                    kind: SECBUFFER_TOKEN,
                    data: input.as_mut_ptr(),
                },
                SecBuffer { size: 0, kind: SECBUFFER_EMPTY, data: null_mut() },
            ];
            let mut ob = [SecBuffer { size: 0, kind: SECBUFFER_TOKEN, data: null_mut() }];
            let (mut id, mut od) = (SecBufferDesc::of(&mut ib), SecBufferDesc::of(&mut ob));
            let mut attributes = 0;
            // SAFETY: SSPI with our handles and buffers; the output token
            // is Schannel's, freed below.
            let r = unsafe {
                AcceptSecurityContext(
                    &mut cred.0,
                    if self.started { &mut self.context } else { null_mut() },
                    &mut id,
                    ASC_TLS,
                    0,
                    &mut self.context,
                    &mut od,
                    &mut attributes,
                    null_mut(),
                )
            };
            if r == SEC_E_INCOMPLETE_MESSAGE {
                return Ok(Step::More);
            }
            self.started = true;
            if !ob[0].data.is_null() {
                // SAFETY: Schannel's output token of that size.
                unsafe {
                    out.extend_from_slice(core::slice::from_raw_parts(
                        ob[0].data,
                        ob[0].size as usize,
                    ));
                    FreeContextBuffer(ob[0].data.cast());
                }
            }
            if r != SEC_E_OK && r != SEC_I_CONTINUE_NEEDED {
                return Err(r);
            }
            let extra = if ib[1].kind == SECBUFFER_EXTRA { ib[1].size as usize } else { 0 };
            let used = input.len() - extra;
            input.drain(..used);
            if r == SEC_E_OK {
                let mut sizes = [0u32; 5];
                // SAFETY: SecPkgContext_StreamSizes, five ULONGs.
                let q = unsafe {
                    QueryContextAttributesW(
                        &mut self.context,
                        SECPKG_ATTR_STREAM_SIZES,
                        sizes.as_mut_ptr().cast(),
                    )
                };
                if q != SEC_E_OK {
                    return Err(q);
                }
                self.sizes = [sizes[0], sizes[2], sizes[1]];
                let mut info = [0u32; 7];
                // SAFETY: SecPkgContext_ConnectionInfo, seven ULONGs.
                unsafe {
                    QueryContextAttributesW(
                        &mut self.context,
                        SECPKG_ATTR_CONNECTION_INFO,
                        info.as_mut_ptr().cast(),
                    )
                };
                self.protocol = info[0];
                return Ok(Step::Done);
            }
        }
    }

    /// Seals `data` into records appended to `out`.
    pub fn encrypt(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), u32> {
        let [header, max, trailer] = self.sizes.map(|s| s as usize);
        for chunk in data.chunks(max.max(1)) {
            let at = out.len();
            out.resize(at + header + chunk.len() + trailer, 0);
            out[at + header..at + header + chunk.len()].copy_from_slice(chunk);
            let base = out[at..].as_mut_ptr();
            // SAFETY: the three parts of the record just made room for.
            let mut b = unsafe {
                [
                    SecBuffer { size: header as u32, kind: SECBUFFER_STREAM_HEADER, data: base },
                    SecBuffer {
                        size: chunk.len() as u32,
                        kind: SECBUFFER_DATA,
                        data: base.add(header),
                    },
                    SecBuffer {
                        size: trailer as u32,
                        kind: SECBUFFER_STREAM_TRAILER,
                        data: base.add(header + chunk.len()),
                    },
                    SecBuffer { size: 0, kind: SECBUFFER_EMPTY, data: null_mut() },
                ]
            };
            let mut d = SecBufferDesc::of(&mut b);
            // SAFETY: our context and buffers.
            let r = unsafe { EncryptMessage(&mut self.context, 0, &mut d, 0) };
            if r != SEC_E_OK {
                return Err(r);
            }
            // The trailer may be shorter than its maximum.
            let used = b[0].size as usize + b[1].size as usize + b[2].size as usize;
            out.truncate(at + used);
        }
        Ok(())
    }

    /// Opens the whole records in `raw` (taken out of it) into `plain`.
    pub fn decrypt(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> Result<(), u32> {
        while !raw.is_empty() && !self.closed {
            let mut b = [
                SecBuffer { size: raw.len() as u32, kind: SECBUFFER_DATA, data: raw.as_mut_ptr() },
                SecBuffer { size: 0, kind: SECBUFFER_EMPTY, data: null_mut() },
                SecBuffer { size: 0, kind: SECBUFFER_EMPTY, data: null_mut() },
                SecBuffer { size: 0, kind: SECBUFFER_EMPTY, data: null_mut() },
            ];
            let mut d = SecBufferDesc::of(&mut b);
            // SAFETY: our context; the record is opened in place.
            let r = unsafe { DecryptMessage(&mut self.context, &mut d, 0, null_mut()) };
            if r == SEC_E_INCOMPLETE_MESSAGE {
                return Ok(());
            }
            if r == SEC_I_CONTEXT_EXPIRED {
                self.closed = true;
                raw.clear();
                return Ok(());
            }
            if r != SEC_E_OK {
                return Err(r);
            }
            let mut extra = 0;
            for buf in &b {
                if buf.kind == SECBUFFER_DATA && !buf.data.is_null() {
                    // SAFETY: Schannel's view into `raw`.
                    plain.extend_from_slice(unsafe {
                        core::slice::from_raw_parts(buf.data, buf.size as usize)
                    });
                }
                if buf.kind == SECBUFFER_EXTRA {
                    extra = buf.size as usize;
                }
            }
            let used = raw.len() - extra;
            raw.drain(..used);
        }
        Ok(())
    }
}
