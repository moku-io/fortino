//! Saved passwords during a connection attempt.
//!
//! The password prompt is answered from the user's secret store when the profile has
//! **Save password** on. The daemon can't tell the difference: it gets the same answer as a
//! typed one. A password the user types is saved once the tunnel is up, so only a password the
//! gateway accepted is kept. When the gateway rejects a saved password it is marked and never
//! sent again; the next attempt asks the user.

use fortino_config::ProfileSpec;
use fortino_core::ErrorCode;
use fortino_core::proto::ChallengeKind;
use fortino_secret::{CredentialStore, SavedPassword, Secret, StoreError};

/// The gateway a saved password belongs to: host, port and realm, which together say where
/// the password is sent. A WireGuard private key is never sent anywhere: it belongs to the peer
/// that knows it, whose address may change.
pub fn gateway(spec: &ProfileSpec) -> String {
    if let Some(wg) = &spec.wireguard {
        return format!("wireguard:{}", wg.peer_public_key);
    }
    if spec.ipsec.is_some() {
        return format!("ipsec:{}:{}", spec.endpoint.host, spec.endpoint.port);
    }
    let e = &spec.endpoint;
    match &e.realm {
        Some(r) => format!("{}:{}/{r}", e.host, e.port),
        None => format!("{}:{}", e.host, e.port),
    }
}

/// What the store has for a profile and username.
#[derive(Debug)]
pub enum Lookup {
    /// A password the gateway has not rejected.
    Found(Secret),
    /// Nothing saved for this username.
    Missing,
    /// Saved for another gateway (the profile was moved, or the item doesn't say): never sent.
    OtherGateway,
    /// The saved password was rejected by the gateway last time.
    Rejected,
    /// The store couldn't be read (locked, access refused).
    Unavailable(StoreError),
}

impl Lookup {
    /// Short reason, for the app: `missing`, `rejected` or `unavailable`.
    pub fn reason(&self) -> &'static str {
        match self {
            Lookup::Found(_) => "found",
            Lookup::Missing => "missing",
            Lookup::OtherGateway => "other-gateway",
            Lookup::Rejected => "rejected",
            Lookup::Unavailable(_) => "unavailable",
        }
    }
}

/// Looks up the saved password for `profile_id`, `username` and `gateway`. Reads the secret only
/// when the item is for this username and this gateway and not marked rejected.
pub fn lookup(
    store: &dyn CredentialStore,
    profile_id: &str,
    username: &str,
    gateway: &str,
) -> Lookup {
    match store.info(profile_id) {
        Ok(Some(i)) if i.username == username && i.gateway.as_deref() != Some(gateway) => {
            Lookup::OtherGateway
        }
        Ok(Some(i)) if i.username == username && i.rejected => Lookup::Rejected,
        Ok(Some(i)) if i.username == username => match store.read(profile_id, username) {
            Ok(Some(s)) => Lookup::Found(s),
            Ok(None) => Lookup::Missing,
            Err(e) => Lookup::Unavailable(e),
        },
        Ok(_) => Lookup::Missing,
        Err(e) => Lookup::Unavailable(e),
    }
}

/// What to do with a typed password once connected.
#[derive(Debug, PartialEq, Eq)]
pub enum AfterConnect {
    /// Nothing to save.
    Nothing,
    /// Save it: nothing was saved for this username.
    Save,
    /// The saved one was rejected: ask before replacing it.
    AskToReplace,
}

/// Tracks one attempt's password: whether it came from the store, whether the gateway took it,
/// and a typed one to save.
#[derive(Debug)]
pub struct Keeper {
    profile_id: String,
    label: String,
    /// The profile's username when its password is saved: the only account whose password is
    /// read from or saved to the store. `None` leaves the store alone.
    account: Option<String>,
    /// The profile's gateway, which a saved password must have been saved for.
    gateway: String,
    /// The store's item when the attempt started.
    initial: Option<SavedPassword>,
    /// The username whose saved password was sent in this attempt.
    sent_saved: Option<String>,
    /// A password the user typed in this attempt, with its username.
    typed: Option<(String, Secret)>,
    /// Why the store wasn't used for the typed password.
    typed_because: Option<&'static str>,
    /// The gateway got past the password (a code was asked for, or the tunnel came up).
    accepted: bool,
}

impl Keeper {
    /// A keeper for `profile_id`. `account` is the profile's username when it has **Save
    /// password** on (`None` otherwise): an attempt that signs in as anyone else neither gets
    /// that account's password nor replaces it.
    pub fn new(
        store: &dyn CredentialStore,
        profile_id: &str,
        label: &str,
        account: Option<&str>,
        gateway: &str,
    ) -> Self {
        let initial = if account.is_some() {
            store.info(profile_id).ok().flatten()
        } else {
            None
        };
        Self {
            profile_id: profile_id.to_owned(),
            label: label.to_owned(),
            account: account.map(str::to_owned),
            gateway: gateway.to_owned(),
            initial,
            sent_saved: None,
            typed: None,
            typed_because: None,
            accepted: false,
        }
    }

    /// The saved password to answer this prompt with, if there is one and it hasn't been sent in
    /// this attempt yet. `note` receives a line for the user when the store isn't used.
    pub fn saved_answer(
        &mut self,
        store: &dyn CredentialStore,
        username: Option<&str>,
        note: &mut dyn FnMut(String),
    ) -> Option<Secret> {
        if self.sent_saved.is_some() {
            return None;
        }
        let username = username.filter(|u| self.account.as_deref() == Some(*u))?;
        let l = lookup(store, &self.profile_id, username, &self.gateway);
        self.typed_because = Some(l.reason());
        match l {
            Lookup::Found(s) => {
                note(format!("Using the password saved in {}.", store.location()));
                self.sent_saved = Some(username.to_owned());
                Some(s)
            }
            Lookup::Missing => None,
            Lookup::OtherGateway => {
                note("The saved password is for another gateway; type it.".into());
                None
            }
            Lookup::Rejected => {
                note("The gateway rejected the saved password last time; type it again.".into());
                None
            }
            Lookup::Unavailable(e) => {
                note(format!("Could not read the saved password: {e}."));
                None
            }
        }
    }

    /// Remembers a password the user typed, to save once connected.
    pub fn typed(&mut self, username: Option<&str>, password: &str) {
        if let Some(u) = username.filter(|u| self.account.as_deref() == Some(*u))
            && !password.is_empty()
        {
            self.typed = Some((u.to_owned(), Secret::new(password)));
        }
    }

    /// A new prompt appeared: a prompt after the password means the gateway accepted it.
    pub fn saw_challenge(&mut self, kind: ChallengeKind) {
        if kind == ChallengeKind::Otp {
            self.accepted = true;
        }
    }

    /// The tunnel is up. Returns what to do with a typed password.
    pub fn connected(&mut self) -> AfterConnect {
        self.accepted = true;
        let Some((user, _)) = &self.typed else {
            return AfterConnect::Nothing;
        };
        match (&self.initial, self.typed_because) {
            // The store was there but couldn't be read: writing would fail the same way.
            (_, Some("unavailable")) => AfterConnect::Nothing,
            (Some(i), _)
                if &i.username == user
                    && i.rejected
                    && i.gateway.as_deref() == Some(self.gateway.as_str()) =>
            {
                AfterConnect::AskToReplace
            }
            _ => AfterConnect::Save,
        }
    }

    /// Saves the typed password.
    pub fn save_typed(&self, store: &dyn CredentialStore) -> Result<(), StoreError> {
        match &self.typed {
            Some((u, p)) => store.save(&self.profile_id, &self.label, u, &self.gateway, p),
            None => Ok(()),
        }
    }

    /// The attempt ended with `code`. If a saved password was sent and the gateway refused the
    /// login before asking for anything else, marks it rejected and returns true.
    pub fn finished(&self, store: &dyn CredentialStore, code: Option<ErrorCode>) -> bool {
        let Some(user) = &self.sent_saved else {
            return false;
        };
        if self.accepted || code != Some(ErrorCode::AuthDenied) {
            return false;
        }
        store.mark_rejected(&self.profile_id, user).is_ok()
    }
}

/// The item an IPsec profile's preshared key is saved under, next to its password.
pub fn psk_id(profile_id: &str) -> String {
    format!("{profile_id}.psk")
}

/// The account name of a saved preshared key.
pub const PSK_ACCOUNT: &str = "preshared-key";

/// Tracks one attempt's preshared key. Unlike a password it is always saved once the gateway
/// proves it: it identifies the gateway, not the user, and nobody types it from memory.
#[derive(Debug)]
pub struct PskKeeper {
    id: String,
    label: String,
    gateway: String,
    /// The key was asked for in this attempt.
    asked: bool,
    /// The saved key was sent.
    sent_saved: bool,
    typed: Option<Secret>,
    /// The gateway proved the key (it asked for more, or the tunnel came up).
    accepted: bool,
}

impl PskKeeper {
    /// A keeper for `profile_id`'s key.
    pub fn new(profile_id: &str, label: &str, gateway: &str) -> Self {
        Self {
            id: psk_id(profile_id),
            label: format!("{label} (preshared key)"),
            gateway: gateway.to_owned(),
            asked: false,
            sent_saved: false,
            typed: None,
            accepted: false,
        }
    }

    /// A prompt appeared. One after the key means the gateway proved it, except a single
    /// sign-on, which comes before IKE.
    pub fn saw_challenge(&mut self, kind: ChallengeKind) {
        if kind == ChallengeKind::PresharedKey {
            self.asked = true;
        } else if self.asked && kind != ChallengeKind::Saml {
            self.accepted = true;
        }
    }

    /// The saved key, if there is a usable one and it wasn't sent in this attempt.
    pub fn saved_answer(
        &mut self,
        store: &dyn CredentialStore,
        note: &mut dyn FnMut(String),
    ) -> Option<Secret> {
        if self.sent_saved {
            return None;
        }
        match lookup(store, &self.id, PSK_ACCOUNT, &self.gateway) {
            Lookup::Found(s) => {
                self.sent_saved = true;
                Some(s)
            }
            Lookup::Missing => None,
            Lookup::OtherGateway => {
                note("The saved preshared key is for another gateway; type it.".into());
                None
            }
            Lookup::Rejected => {
                note("The saved preshared key didn't match last time; type it again.".into());
                None
            }
            Lookup::Unavailable(e) => {
                note(format!("Could not read the saved preshared key: {e}."));
                None
            }
        }
    }

    /// Remembers a typed key, to save once the gateway proved it.
    pub fn typed(&mut self, key: &str) {
        if !key.is_empty() {
            self.typed = Some(Secret::new(key));
        }
    }

    /// The tunnel is up: saves a typed key. Returns whether one was saved.
    pub fn connected(&mut self, store: &dyn CredentialStore) -> Result<bool, StoreError> {
        self.accepted = true;
        self.save_if_accepted(store)
    }

    fn save_if_accepted(&mut self, store: &dyn CredentialStore) -> Result<bool, StoreError> {
        match self.typed.take() {
            Some(k) if self.accepted => store
                .save(&self.id, &self.label, PSK_ACCOUNT, &self.gateway, &k)
                .map(|()| true),
            other => {
                self.typed = other;
                Ok(false)
            }
        }
    }

    /// The attempt ended with `code`. A key the gateway proved is saved even if the user's
    /// credentials then failed; a saved key refused before anything else was asked is marked
    /// rejected (returns true).
    pub fn finished(&mut self, store: &dyn CredentialStore, code: Option<ErrorCode>) -> bool {
        let _ = self.save_if_accepted(store);
        if !self.sent_saved || self.accepted || code != Some(ErrorCode::AuthDenied) {
            return false;
        }
        store.mark_rejected(&self.id, PSK_ACCOUNT).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fortino_secret::store::MemoryStore;

    fn quiet() -> impl FnMut(String) {
        |_| {}
    }

    const GW: &str = "vpn.example.org:443";

    /// A profile moved to another gateway (edited, re-imported, or changed by another program
    /// over the service's socket) never sends its saved password there; the password typed for
    /// the new gateway replaces it once connected.
    #[test]
    fn a_password_saved_for_another_gateway_is_not_sent() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), "attacker.example:443");
        let mut notes = Vec::new();
        assert!(
            k.saved_answer(&s, Some("alice"), &mut |n| notes.push(n))
                .is_none()
        );
        assert!(notes[0].contains("another gateway"));
        k.typed(Some("alice"), "new");
        assert_eq!(k.connected(), AfterConnect::Save);
        k.save_typed(&s).unwrap();
        let i = s.info("p").unwrap().unwrap();
        assert_eq!(i.gateway.as_deref(), Some("attacker.example:443"));
    }

    #[test]
    fn disabled_profile_never_reads_or_saves() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", None, GW);
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_none());
        k.typed(Some("alice"), "typed");
        assert_eq!(k.connected(), AfterConnect::Nothing);
    }

    #[test]
    fn first_connection_saves_the_typed_password_once_connected() {
        let s = MemoryStore::default();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_none());
        k.typed(Some("alice"), "secret");
        k.saw_challenge(ChallengeKind::Otp);
        assert_eq!(k.connected(), AfterConnect::Save);
        k.save_typed(&s).unwrap();
        assert_eq!(s.read("p", "alice").unwrap().unwrap().expose(), "secret");
    }

    #[test]
    fn saved_password_answers_once_per_attempt() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        let mut notes = Vec::new();
        let a = k.saved_answer(&s, Some("alice"), &mut |n| notes.push(n));
        assert_eq!(a.unwrap().expose(), "pw");
        assert!(notes[0].starts_with("Using the password saved in"));
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_none());
        assert_eq!(k.connected(), AfterConnect::Nothing);
    }

    #[test]
    fn another_username_neither_gets_nor_replaces_the_saved_password() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        // `fortino connect --username bob` on alice's profile.
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        assert!(k.saved_answer(&s, Some("bob"), &mut quiet()).is_none());
        k.typed(Some("bob"), "bobs");
        assert_eq!(k.connected(), AfterConnect::Nothing);
        assert_eq!(s.read("p", "alice").unwrap().unwrap().expose(), "pw");
    }

    #[test]
    fn rejected_saved_password_is_marked_and_not_sent_again() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("old")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_some());
        assert!(k.finished(&s, Some(ErrorCode::AuthDenied)));
        assert!(s.info("p").unwrap().unwrap().rejected);

        // Next attempt: not sent, the user types it and is asked before it replaces the old one.
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        let mut notes = Vec::new();
        assert!(
            k.saved_answer(&s, Some("alice"), &mut |n| notes.push(n))
                .is_none()
        );
        assert!(notes[0].contains("rejected"));
        k.typed(Some("alice"), "new");
        assert_eq!(k.connected(), AfterConnect::AskToReplace);
        k.save_typed(&s).unwrap();
        assert!(!s.info("p").unwrap().unwrap().rejected);
    }

    #[test]
    fn a_refusal_after_the_code_prompt_is_not_blamed_on_the_password() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_some());
        k.saw_challenge(ChallengeKind::Otp);
        assert!(!k.finished(&s, Some(ErrorCode::AuthDenied)));
        assert!(!s.info("p").unwrap().unwrap().rejected);
    }

    #[test]
    fn other_failures_do_not_mark_the_password() {
        let s = MemoryStore::default();
        s.save("p", "P", "alice", GW, &Secret::new("pw")).unwrap();
        let mut k = Keeper::new(&s, "p", "P", Some("alice"), GW);
        assert!(k.saved_answer(&s, Some("alice"), &mut quiet()).is_some());
        assert!(!k.finished(&s, Some(ErrorCode::TransportFailure)));
        assert!(!k.finished(&s, None));
        assert!(!s.info("p").unwrap().unwrap().rejected);
    }

    #[test]
    fn preshared_key_is_saved_once_proven_and_marked_when_refused() {
        let s = MemoryStore::default();
        let gw = "ipsec:vpn.example.org:500";
        let mut k = PskKeeper::new("p", "P", gw);
        k.saw_challenge(ChallengeKind::PresharedKey);
        assert!(k.saved_answer(&s, &mut quiet()).is_none());
        k.typed("key");
        // The gateway proved it, then refused the password: the key is kept anyway.
        k.saw_challenge(ChallengeKind::Password);
        assert!(!k.finished(&s, Some(ErrorCode::AuthDenied)));
        let mut k = PskKeeper::new("p", "P", gw);
        k.saw_challenge(ChallengeKind::PresharedKey);
        assert_eq!(k.saved_answer(&s, &mut quiet()).unwrap().expose(), "key");
        // Refused before anything else: marked, and not offered again.
        assert!(k.finished(&s, Some(ErrorCode::AuthDenied)));
        let mut k = PskKeeper::new("p", "P", gw);
        let mut notes = Vec::new();
        assert!(k.saved_answer(&s, &mut |n| notes.push(n)).is_none());
        assert!(notes[0].contains("didn't match"));
        k.typed("new");
        assert!(k.connected(&s).unwrap());
        // A key typed for an unproven gateway is never saved.
        let s = MemoryStore::default();
        let mut k = PskKeeper::new("q", "Q", gw);
        k.saw_challenge(ChallengeKind::PresharedKey);
        k.typed("guess");
        assert!(!k.finished(&s, Some(ErrorCode::AuthDenied)));
        assert!(s.info(&psk_id("q")).unwrap().is_none());
    }
}
