//! The supplicant's side of the group key handshake (12.7.7): the
//! authenticator distributes a new GTK under the PTK in force.
//!
//! - Group message 1 (12.7.7.2): Secure, MIC, Ack and Encrypted Key Data
//!   set, Key Type group, Install clear; a new replay counter; the GTK's
//!   Key RSC; the Key Data, wrapped with the KEK, carries the GTK KDE.
//! - The supplicant (12.7.7.3) checks the replay counter against its
//!   local one (12.7.2 c)), the MIC under the KCK, and unwraps the Key
//!   Data; then it answers with group message 2 (Secure and MIC set, Key
//!   Type group, group message 1's replay counter, no Key Data) and the
//!   GTK is handed over to install. With MFP negotiated the Key Data
//!   carries an IGTK KDE too, which is required and handed over beside
//!   the GTK.
//!
//! A GTK or IGTK that is the one installed (a retransmitted group message
//! 1, its message 2 lost) is answered without being handed over again:
//! installing it again would reset its receive counter.

use crate::crypto::ct_eq;
use crate::eapol::{self, KeyFrame};
use crate::{GroupKeys, Gtk, KeyInfo, Reject, Step, Supplicant, ccmp, kde};

impl Gtk {
    /// The receive replay counters this GTK starts with: its Key RSC
    /// (12.5.3.4.4, 12.7.2).
    pub fn rx_counters(&self) -> ccmp::ReplayCounters {
        ccmp::ReplayCounters::from_rsc(&self.rsc)
    }

    /// The same key under the same Key ID (the key compared in constant
    /// time).
    pub(crate) fn same_key(&self, other: &Gtk) -> bool {
        self.key_id == other.key_id && ct_eq(self.key(), other.key())
    }
}

impl Supplicant {
    /// 12.7.7.3: checks group message 1 and answers with group message 2.
    pub(crate) fn group_message1(
        &mut self,
        frame: &[u8],
        k: &KeyFrame,
        key_data: &[u8],
    ) -> Result<Step, Reject> {
        // The PTK installed by a completed 4-way handshake (a PTK rekey
        // under way leaves it in force).
        let ptk = self.ptk.clone().ok_or(Reject::NoPairwiseKey)?;
        if !k.info.contains(KeyInfo::MIC | KeyInfo::SECURE) || k.info.contains(KeyInfo::INSTALL) {
            return Err(Reject::Unexpected);
        }
        if let Some(last) = self.verified
            && k.replay_counter <= last
        {
            return Err(Reject::Replay { counter: k.replay_counter, last });
        }
        if !eapol::check_mic(self.akm, &ptk.kck, frame) {
            return Err(Reject::Mic);
        }
        if !k.info.contains(KeyInfo::ENCRYPTED_KEY_DATA) {
            return Err(Reject::KeyDataNotEncrypted);
        }
        let (gtk, igtk) =
            kde::unwrap_with(&ptk.kek, key_data, |kd| self.group_keys(kde::parse(kd, k.rsc)?))?;

        // Accepted: the MIC verified, so the counter is the local one now.
        self.verified = Some(k.replay_counter);
        self.seen = Some(self.seen.map_or(k.replay_counter, |s| s.max(k.replay_counter)));
        let mut m2 = KeyFrame::new(
            k.protocol_version,
            KeyInfo::MIC | KeyInfo::SECURE | KeyInfo::version(self.akm.descriptor_version()),
        );
        m2.replay_counter = k.replay_counter;
        let reply = self.write(&m2, &[], &ptk.kck);
        match self.new_group_keys(Some(gtk), igtk) {
            (None, None) => Ok(Step::Send(reply)),
            (gtk, igtk) => Ok(Step::SendAndInstallGroup(reply, GroupKeys { gtk, igtk })),
        }
    }
}
