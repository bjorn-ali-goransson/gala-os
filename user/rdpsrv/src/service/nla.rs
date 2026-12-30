//! Network level authentication, the server side of CredSSP ([MS-CSSP]
//! 3.1.5): the client's tokens go to secur32 (AcceptSecurityContext,
//! which has the kernel check NTLM's response against gala's accounts:
//! GalaLogonNetwork): NTLM's own messages (FreeRDP, IronRDP's NTLM mode)
//! to the NTLM package, SPNEGO's (mstsc and the Windows App) to
//! Negotiate, chosen by the client's first negoToken. The public key
//! proofs bind the exchange to this TLS connection, and the delegated
//! password comes back sealed for the logon the session runs under.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{null, null_mut};

use rdpsrv::credssp::{self, PasswordCreds, TsRequest};
use rdpsrv::spnego::{self, Package};

use super::ffi::*;
use super::wide;

/// STATUS_LOGON_FAILURE, the errorCode for a refused logon.
pub const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;

const SEC_E_INVALID_TOKEN: u32 = 0x8009_0308;
const SEC_E_LOGON_DENIED: u32 = 0x8009_030c;
const SEC_E_MESSAGE_ALTERED: u32 = 0x8009_030f;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// The package's tokens are exchanged.
    Tokens,
    /// The package is done (its last token went back); the client's
    /// pubKeyAuth is due (SPNEGO's four legs: IronRDP's sspi).
    PubKey,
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
    Refused(String, u32, Option<Vec<u8>>),
}

pub struct Nla {
    /// The package's credentials, once the first token chose it.
    cred: Option<(Package, SecHandle)>,
    context: SecHandle,
    started: bool,
    state: State,
    version: u32,
    nonce: Option<[u8; 32]>,
    server_key: Vec<u8>,
    /// A line for the connection's log (the package chosen and why).
    note: Option<String>,
}

impl Drop for Nla {
    fn drop(&mut self) {
        // SAFETY: our handles.
        unsafe {
            if self.started {
                DeleteSecurityContext(&mut self.context);
            }
            if let Some((_, cred)) = self.cred.as_mut() {
                FreeCredentialsHandle(cred);
            }
        }
    }
}

impl Nla {
    /// `server_key`: the SubjectPublicKey of the certificate TLS uses.
    pub fn new(server_key: Vec<u8>) -> Nla {
        Nla {
            cred: None,
            context: NO_HANDLE,
            started: false,
            state: State::Tokens,
            version: credssp::VERSION,
            nonce: None,
            server_key,
            note: None,
        }
    }

    /// The package's inbound credentials for the client's first token.
    fn choose(&mut self, token: &[u8]) -> Result<(), String> {
        let Some(package) = spnego::package_of(token) else {
            return Err(format!(
                "the client's first negoToken is neither NTLM nor SPNEGO: {}",
                spnego::describe(token)
            ));
        };
        let name = match package {
            Package::Ntlm => "NTLM",
            Package::Negotiate => "Negotiate",
        };
        let mut cred = NO_HANDLE;
        let mut expiry = 0;
        // SAFETY: SSPI with outputs of ours.
        let r = unsafe {
            AcquireCredentialsHandleW(
                null(),
                wide(name).as_ptr(),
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
            return Err(format!("AcquireCredentialsHandleW({name}) failed: 0x{r:08x}"));
        }
        self.cred = Some((package, cred));
        self.note = Some(match package {
            Package::Ntlm => {
                format!("CredSSP with NTLM (its own tokens): {}", spnego::describe(token))
            }
            Package::Negotiate => {
                format!("CredSSP with Negotiate (SPNEGO): {}", spnego::describe(token))
            }
        });
        Ok(())
    }

    /// A line for the log, once.
    pub fn take_note(&mut self) -> Option<String> {
        self.note.take()
    }

    /// The package that authenticated the client, for the log.
    pub fn package(&self) -> &'static str {
        match self.cred {
            Some((Package::Negotiate, _)) => "Negotiate (SPNEGO), NTLM chosen",
            _ => "NTLM",
        }
    }

    /// The client's CredSSP version (after its first TSRequest).
    pub fn version(&self) -> u32 {
        self.version
    }

    fn refuse(&self, why: impl Into<String>, status: u32) -> Outcome {
        let reply = (self.version >= 3).then(|| {
            credssp::encode_request(&TsRequest {
                version: self.version,
                error_code: Some(status),
                ..TsRequest::default()
            })
        });
        Outcome::Refused(why.into(), status, reply)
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
        let Some((_, cred)) = self.cred.as_mut() else { return (SEC_E_INVALID_TOKEN, Vec::new()) };
        let r = unsafe {
            AcceptSecurityContext(
                cred,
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

    /// Why the package refused the client's token, for the log.
    fn why(&self, status: u32, token: &[u8]) -> String {
        let (package, prefix) = match self.cred {
            Some((Package::Negotiate, _)) => ("Negotiate", "Negotiate (SPNEGO): "),
            _ => ("NTLM", ""),
        };
        let what = spnego::describe(token);
        match status {
            SEC_E_LOGON_DENIED => format!("{prefix}NTLM refused the logon (user or password)"),
            SEC_E_MESSAGE_ALTERED => format!(
                "{prefix}the client's mechListMIC does not match its mechanism list \
                 (changed on the way, or NTLM keys that differ): {what}"
            ),
            SEC_E_INVALID_TOKEN if prefix.is_empty() => {
                format!("NTLM did not take the client's token ({what})")
            }
            SEC_E_INVALID_TOKEN => format!(
                "{prefix}the client's token was not taken ({what}; a mechListMIC is required \
                 when NTLM was not the client's first choice)"
            ),
            _ => format!("{package} failed (0x{status:08x}) on {what}"),
        }
    }

    /// The client's pubKeyAuth checked, the server's sent back (with the
    /// package's last token, if it has one).
    fn public_key(&mut self, proof: &[u8], last: Option<Vec<u8>>) -> Outcome {
        let want = credssp::client_binding(self.version, self.nonce.as_ref(), &self.server_key);
        match self.unseal(proof) {
            Some(got) if got == want => {}
            Some(_) => {
                return self.refuse(
                    "the client's public key proof does not match this server's certificate \
                     (a TLS proxy between them?)",
                    STATUS_LOGON_FAILURE,
                );
            }
            None => return self.refuse("pubKeyAuth does not unseal", STATUS_LOGON_FAILURE),
        }
        let proof = credssp::server_binding(self.version, self.nonce.as_ref(), &self.server_key);
        let Some(sealed) = self.seal(&proof) else {
            return self.refuse("sealing the server's proof failed", STATUS_LOGON_FAILURE);
        };
        self.state = State::Credentials;
        self.reply(TsRequest {
            version: self.version,
            nego_token: last,
            pub_key_auth: Some(sealed),
            ..TsRequest::default()
        })
    }

    pub fn receive(&mut self, req: TsRequest) -> Outcome {
        if req.version == 0 {
            return self.refuse("TSRequest without a version", STATUS_LOGON_FAILURE);
        }
        if !self.started {
            self.version = req.version.min(credssp::VERSION);
        }
        if let Some(e) = req.error_code {
            return Outcome::Refused(
                "the client reported an error (its errorCode)".into(),
                e,
                None,
            );
        }
        // The nonce comes with pubKeyAuth ([MS-CSSP] 2.2.1: IronRDP's
        // sspi); FreeRDP sends it from its first TSRequest on.
        if req.client_nonce.is_some() {
            self.nonce = req.client_nonce;
        }
        match self.state {
            State::Tokens => {
                let Some(mut token) = req.nego_token else {
                    return self.refuse("no negoToken where one was due", STATUS_LOGON_FAILURE);
                };
                if self.cred.is_none()
                    && let Err(why) = self.choose(&token)
                {
                    return self.refuse(why, STATUS_LOGON_FAILURE);
                }
                let (r, out) = self.accept(&mut token);
                match r {
                    SEC_I_CONTINUE_NEEDED => self.reply(TsRequest {
                        version: self.version,
                        nego_token: Some(out),
                        ..TsRequest::default()
                    }),
                    SEC_E_OK => {
                        let last = (!out.is_empty()).then_some(out);
                        match (req.pub_key_auth, last) {
                            (Some(proof), last) => self.public_key(&proof, last),
                            // SPNEGO's last token (accept-completed, the
                            // server's mechListMIC) first; pubKeyAuth
                            // follows.
                            (None, Some(last)) => {
                                self.state = State::PubKey;
                                self.reply(TsRequest {
                                    version: self.version,
                                    nego_token: Some(last),
                                    ..TsRequest::default()
                                })
                            }
                            (None, None) => self.refuse(
                                "no pubKeyAuth with the client's last token",
                                STATUS_LOGON_FAILURE,
                            ),
                        }
                    }
                    r => {
                        let why = self.why(r, &token);
                        self.refuse(why, STATUS_LOGON_FAILURE)
                    }
                }
            }
            State::PubKey => {
                let Some(proof) = req.pub_key_auth else {
                    return self.refuse("no pubKeyAuth where it was due", STATUS_LOGON_FAILURE);
                };
                self.public_key(&proof, None)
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
