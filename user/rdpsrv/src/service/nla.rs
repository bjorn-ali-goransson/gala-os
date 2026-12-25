//! Network level authentication, the server side of CredSSP ([MS-CSSP]
//! 3.1.5): the client's NTLM messages go to secur32's NTLM package
//! (AcceptSecurityContext, which has the kernel check the response
//! against gala's accounts: GalaLogonNetwork), the public key proofs bind
//! the exchange to this TLS connection, and the delegated password comes
//! back sealed for the logon the session runs under.

use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{null, null_mut};

use rdpsrv::credssp::{self, PasswordCreds, TsRequest};

use super::ffi::*;
use super::wide;

/// STATUS_LOGON_FAILURE, the errorCode for a refused logon.
pub const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Negotiate,
    Authenticate,
    Credentials,
    Done,
}

/// What a TSRequest from the client led to.
pub enum Outcome {
    /// This TSRequest goes back to the client.
    Reply(Vec<u8>),
    /// The client authenticated and delegated its password: the NTLM
    /// identity (DOMAIN\user) and the credentials.
    Authenticated(String, PasswordCreds),
    /// Refused: why (for the log), the status, and the TSRequest saying
    /// so if the client's version has errorCode (3 and later).
    Refused(&'static str, u32, Option<Vec<u8>>),
}

pub struct Nla {
    cred: SecHandle,
    context: SecHandle,
    started: bool,
    state: State,
    version: u32,
    nonce: Option<[u8; 32]>,
    server_key: Vec<u8>,
}

impl Drop for Nla {
    fn drop(&mut self) {
        // SAFETY: our handles.
        unsafe {
            if self.started {
                DeleteSecurityContext(&mut self.context);
            }
            FreeCredentialsHandle(&mut self.cred);
        }
    }
}

impl Nla {
    /// `server_key`: the SubjectPublicKey of the certificate TLS uses.
    pub fn new(server_key: Vec<u8>) -> Result<Nla, u32> {
        let mut cred = NO_HANDLE;
        let mut expiry = 0;
        // SAFETY: SSPI with outputs of ours.
        let r = unsafe {
            AcquireCredentialsHandleW(
                null(),
                wide("NTLM").as_ptr(),
                SECPKG_CRED_INBOUND,
                null_mut(),
                null(),
                0,
                0,
                &mut cred,
                &mut expiry,
            )
        };
        if r != SEC_E_OK {
            return Err(r);
        }
        Ok(Nla {
            cred,
            context: NO_HANDLE,
            started: false,
            state: State::Negotiate,
            version: credssp::VERSION,
            nonce: None,
            server_key,
        })
    }

    /// The client's CredSSP version (after its first TSRequest).
    pub fn version(&self) -> u32 {
        self.version
    }

    fn refuse(&self, why: &'static str, status: u32) -> Outcome {
        let reply = (self.version >= 3).then(|| {
            credssp::encode_request(&TsRequest {
                version: self.version,
                error_code: Some(status),
                ..TsRequest::default()
            })
        });
        Outcome::Refused(why, status, reply)
    }

    fn reply(&self, req: TsRequest) -> Outcome {
        Outcome::Reply(credssp::encode_request(&req))
    }

    /// One AcceptSecurityContext step: its status and output token.
    fn accept(&mut self, token: &mut [u8]) -> (u32, Vec<u8>) {
        let mut ib = [SecBuffer {
            size: token.len() as u32,
            kind: SECBUFFER_TOKEN,
            data: token.as_mut_ptr(),
        }];
        let mut ob = [SecBuffer { size: 0, kind: SECBUFFER_TOKEN, data: null_mut() }];
        let (mut id, mut od) = (SecBufferDesc::of(&mut ib), SecBufferDesc::of(&mut ob));
        let mut attributes = 0;
        // SAFETY: SSPI with our handles and buffers; the output token is
        // the package's, freed below.
        let r = unsafe {
            AcceptSecurityContext(
                &mut self.cred,
                if self.started { &mut self.context } else { null_mut() },
                &mut id,
                ASC_NTLM,
                0,
                &mut self.context,
                &mut od,
                &mut attributes,
                null_mut(),
            )
        };
        self.started = true;
        let mut out = Vec::new();
        if !ob[0].data.is_null() {
            // SAFETY: the package's token of that size.
            unsafe {
                out.extend_from_slice(core::slice::from_raw_parts(ob[0].data, ob[0].size as usize));
                FreeContextBuffer(ob[0].data.cast());
            }
        }
        (r, out)
    }

    /// Unseals NTLM's signature (16 bytes) || sealed data.
    fn unseal(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < 16 {
            return None;
        }
        let mut sig = sealed[..16].to_vec();
        let mut data = sealed[16..].to_vec();
        let mut b = [
            SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
            SecBuffer { size: data.len() as u32, kind: SECBUFFER_DATA, data: data.as_mut_ptr() },
        ];
        let mut d = SecBufferDesc::of(&mut b);
        // SAFETY: our context and buffers, opened in place.
        let r = unsafe { DecryptMessage(&mut self.context, &mut d, 0, null_mut()) };
        (r == SEC_E_OK).then_some(data)
    }

    /// Seals `plain` as signature || sealed data.
    fn seal(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut out = alloc::vec![0u8; 16 + plain.len()];
        out[16..].copy_from_slice(plain);
        let base = out.as_mut_ptr();
        // SAFETY: the two parts of `out`.
        let mut b = unsafe {
            [
                SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: base },
                SecBuffer { size: plain.len() as u32, kind: SECBUFFER_DATA, data: base.add(16) },
            ]
        };
        let mut d = SecBufferDesc::of(&mut b);
        // SAFETY: our context and buffers.
        let r = unsafe { EncryptMessage(&mut self.context, 0, &mut d, 0) };
        (r == SEC_E_OK).then_some(out)
    }

    /// DOMAIN\user of the authenticated client.
    fn identity(&mut self) -> String {
        let mut p: *mut u16 = null_mut();
        // SAFETY: SecPkgContext_NamesW; the name is the package's, freed.
        unsafe {
            if QueryContextAttributesW(&mut self.context, SECPKG_ATTR_NAMES, (&raw mut p).cast())
                != SEC_E_OK
                || p.is_null()
            {
                return String::new();
            }
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(p, n));
            FreeContextBuffer(p.cast());
            s
        }
    }

    pub fn receive(&mut self, req: TsRequest) -> Outcome {
        if req.version == 0 {
            return self.refuse("TSRequest without a version", STATUS_LOGON_FAILURE);
        }
        if self.state == State::Negotiate {
            self.version = req.version.min(credssp::VERSION);
        }
        if let Some(e) = req.error_code {
            let _ = e;
            return Outcome::Refused("the client reported an error (its errorCode)", e, None);
        }
        match self.state {
            State::Negotiate | State::Authenticate => {
                let Some(mut token) = req.nego_token else {
                    return self.refuse("no negoToken where one was due", STATUS_LOGON_FAILURE);
                };
                if !token.starts_with(b"NTLMSSP\0") {
                    // SPNEGO (an InitialContextToken, 0x60, or a
                    // NegTokenResp, 0xa1): what mstsc's Negotiate sends.
                    return self.refuse(
                        "the client's token is SPNEGO, which secur32's Negotiate does not answer yet (only raw NTLM)",
                        STATUS_LOGON_FAILURE,
                    );
                }
                // The nonce comes with pubKeyAuth ([MS-CSSP] 2.2.1:
                // IronRDP's sspi); FreeRDP sends it from its first
                // TSRequest on.
                if req.client_nonce.is_some() {
                    self.nonce = req.client_nonce;
                }
                let (r, out) = self.accept(&mut token);
                match (self.state, r) {
                    (State::Negotiate, SEC_I_CONTINUE_NEEDED) => {
                        self.state = State::Authenticate;
                        self.reply(TsRequest {
                            version: self.version,
                            nego_token: Some(out),
                            ..TsRequest::default()
                        })
                    }
                    (State::Authenticate, SEC_E_OK) => {
                        let Some(proof) = req.pub_key_auth else {
                            return self.refuse(
                                "no pubKeyAuth with the NTLM AUTHENTICATE",
                                STATUS_LOGON_FAILURE,
                            );
                        };
                        let want = credssp::client_binding(
                            self.version,
                            self.nonce.as_ref(),
                            &self.server_key,
                        );
                        match self.unseal(&proof) {
                            Some(got) if got == want => {}
                            Some(_) => {
                                return self.refuse(
                                    "the client's public key proof does not match this server's certificate \
                                     (a TLS proxy between them?)",
                                    STATUS_LOGON_FAILURE,
                                );
                            }
                            None => {
                                return self
                                    .refuse("pubKeyAuth does not unseal", STATUS_LOGON_FAILURE);
                            }
                        }
                        let proof = credssp::server_binding(
                            self.version,
                            self.nonce.as_ref(),
                            &self.server_key,
                        );
                        let Some(sealed) = self.seal(&proof) else {
                            return self
                                .refuse("sealing the server's proof failed", STATUS_LOGON_FAILURE);
                        };
                        self.state = State::Credentials;
                        self.reply(TsRequest {
                            version: self.version,
                            pub_key_auth: Some(sealed),
                            ..TsRequest::default()
                        })
                    }
                    (_, SEC_I_CONTINUE_NEEDED | SEC_E_OK) => {
                        self.refuse("NTLM out of sequence", STATUS_LOGON_FAILURE)
                    }
                    _ => self
                        .refuse("NTLM refused the logon (user or password)", STATUS_LOGON_FAILURE),
                }
            }
            State::Credentials => {
                let Some(sealed) = req.auth_info else {
                    return self.refuse("no authInfo where it was due", STATUS_LOGON_FAILURE);
                };
                let Some(der) = self.unseal(&sealed) else {
                    return self.refuse("authInfo does not unseal", STATUS_LOGON_FAILURE);
                };
                match credssp::parse_credentials(&der) {
                    Ok(creds) => {
                        self.state = State::Done;
                        Outcome::Authenticated(self.identity(), creds)
                    }
                    Err(e) => self.refuse(e.0, STATUS_LOGON_FAILURE),
                }
            }
            State::Done => self.refuse("a TSRequest after the credentials", STATUS_LOGON_FAILURE),
        }
    }
}
