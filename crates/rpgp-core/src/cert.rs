//! Flattened, GUI-friendly view of a certificate.

use std::time::SystemTime;

use sequoia_openpgp::Cert;
use sequoia_openpgp::cert::amalgamation::UserIDAmalgamation;
use sequoia_openpgp::policy::Policy;
use sequoia_openpgp::types::RevocationStatus;

use crate::error::{Error, Result};
use crate::policy;

/// The name to show for a certificate: its policy-valid primary user ID, else
/// the first name it has signed for itself, else — for a certificate that
/// validates under no policy at all — the first name it merely carries, else a
/// placeholder.
///
/// Shared with [`crate::certify`], which needs the same answer per signature.
/// It used to carry its own copy of this rule, kept in step by hand, because
/// the alternative on offer was building a whole [`CertSummary`] to read one
/// field — which also walks every key for capabilities, computes revocation
/// status and allocates a String per user ID, all of it then dropped. Taking
/// the already-resolved `ValidCert` costs none of that, so the duplication had
/// nothing left to buy.
///
/// `valid` is the certificate under whichever policy the caller cares about, or
/// `None` when it satisfies none. A certificate too weak to validate still has
/// a name, and refusing to show one is how a user loses track of the key they
/// are trying to fix — but that reason applies just as well to a certificate
/// that *does* validate and whose user IDs do not, which is a shape sequoia
/// produces readily: the primary key falls back to its direct-key signature for
/// its own binding, so a certificate whose every user-ID binding the policy
/// rejects still validates, with no user ID in it. Such a row read "(no user
/// ID)" and could not be found by searching for the name printed on it.
///
/// The middle step is the reason this is three steps rather than two. Sequoia
/// keeps a user ID that carries no self-signature at all, so `cert.userids()`
/// includes any name a stranger appended to a certificate in flight; falling
/// straight back to it would put that name on the row, beside the `valid` pill,
/// as the certificate's own. [`self_signed_user_ids`] is the cryptographic
/// question instead of the claimed one, and only where even that finds nothing
/// — for a certificate that validates under no policy, whose row therefore
/// reads `unusable`, or `revoked` where it is both — is an unsigned name shown.
pub(crate) fn primary_user_id(
    cert: &Cert,
    valid: Option<&sequoia_openpgp::cert::ValidCert<'_>>,
) -> String {
    let text =
        |ua: &sequoia_openpgp::packet::UserID| String::from_utf8_lossy(ua.value()).into_owned();
    valid
        .and_then(|vc| vc.primary_userid().ok())
        .map(|ua| text(ua.userid()))
        .or_else(|| self_signed_user_ids(cert).next())
        .or_else(|| {
            valid
                .is_none()
                .then(|| cert.userids().next().map(|ua| text(ua.userid())))
                .flatten()
        })
        .unwrap_or_else(|| "(no user ID)".to_string())
}

/// The names a certificate has signed for itself, whatever the policy makes of
/// those signatures.
///
/// Sequoia hands out no self-signature it has not verified: `self_signatures`
/// is an `iter_verified`, which checks each one and drops those that fail. So
/// this is the cryptographic question — a user ID anyone at all can append has
/// nothing here. What it deliberately does not ask is whether the *policy*
/// accepts the signature, which is the whole case it exists for: a SHA-1
/// self-signature is a real signature the standard policy will not act on, and
/// the certificate is still that person's.
///
/// The verification is on demand rather than done once when the certificate is
/// canonicalised — sequoia moved it because doing it eagerly was expensive — so
/// it is real work here: one signature check per user ID, against a key already
/// parsed, for every row that gets this far. That is every `unusable` row on
/// every reload, where the old fallback took `cert.userids().next()` and
/// verified nothing. What it buys is the difference between a name the key
/// signed for itself and a name somebody else wrote on it.
fn self_signed_user_ids(cert: &Cert) -> impl Iterator<Item = String> + '_ {
    cert.userids()
        .filter(|ua| ua.self_signatures().next().is_some())
        .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// Binding signatures check out under the standard policy and the
    /// certificate has not expired.
    Valid,
    Expired,
    Revoked,
    /// Nothing in the certificate is usable under the standard policy: the
    /// algorithms are too weak, or the self-signatures are missing or broken.
    Unusable,
}

impl Validity {
    pub fn as_str(self) -> &'static str {
        match self {
            Validity::Valid => "valid",
            Validity::Expired => "expired",
            Validity::Revoked => "revoked",
            Validity::Unusable => "unusable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CertSummary {
    pub fingerprint: String,
    pub key_id: String,
    /// Primary user ID: the policy-valid one, else a name the certificate has
    /// signed for itself, else — for a certificate that validates under no
    /// policy — one it merely carries, else a placeholder. The rule lives in
    /// `cert::primary_user_id`, which answers it for [`crate::certify`] too;
    /// plain text rather than a link because that function is crate-private.
    pub primary_user_id: String,
    /// The identities the row is searched by, from the same three steps.
    pub user_ids: Vec<String>,
    pub algorithm: String,
    pub created: SystemTime,
    pub expires: Option<SystemTime>,
    pub validity: Validity,
    /// What this app will use the certificate for, each answered under the
    /// policy the corresponding operation builds for itself and by the same key
    /// filters it selects with — so that what a picker offers and what the
    /// operation behind it accepts cannot come apart. A certificate its owner
    /// has revoked answers no to all three, as one that has expired or that
    /// does not validate already did.
    ///
    /// They are not a description of the certificate's contents. The details
    /// pane has that, per key, in [`subkeys_with`], where a revoked
    /// certificate's subkeys are still listed with the flags they carry. That
    /// pane answers under the standard policy, though, and so lists nothing for
    /// a certificate the user accepts SHA-1 from — for which the `-` on the row
    /// is now the only thing the app says about its key flags.
    pub can_certify: bool,
    pub can_sign: bool,
    pub can_encrypt: bool,
    /// Whether this certificate carries secret key material.
    pub has_secret: bool,
    /// Whether that secret key material includes the primary key's, in a form
    /// this process can sign with ([`crate::secret::can_sign_here`]), rather
    /// than the GnuPG stub `has_secret` counts as well: `gpg
    /// --export-secret-subkeys` writes one where the primary is kept offline,
    /// and `--export-secret-keys` one for every key on a card. Certifying signs
    /// with the primary key and nothing else, so this, and not `has_secret`,
    /// says whether the certificate can certify without gpg-agent. The caller
    /// that sets `has_secret` from the store fills this in from
    /// [`crate::Store::primary_secret_fingerprints`].
    pub primary_secret: bool,
    /// Filled in by the caller from [`crate::wot`]; `from_cert` cannot know it,
    /// because authentication is a property of the whole store, not of one
    /// certificate.
    pub authentication: crate::Authentication,
    /// Whether the user has designated this certificate a trust root.
    pub is_trust_root: bool,
    /// Whether this certificate is a trust root whatever the user has
    /// designated, because its secret key was generated here rather than
    /// imported. Filled in by the caller from [`crate::Store::implicit_roots`],
    /// like [`CertSummary::is_trust_root`] beside it.
    pub implicit_root: bool,
    /// The certificate is unusable, and SHA-1 self-signatures are the reason —
    /// so offering the opt-in in [`crate::sha1`] would actually help. False for
    /// a certificate that is broken some other way, where the opt-in would
    /// change nothing and offering it would only mislead.
    pub sha1_blocked: bool,
    /// The user has opted this certificate into SHA-1 verification. Filled in
    /// by the caller from [`crate::Store::sha1_accepted`], like
    /// [`CertSummary::is_trust_root`] beside it.
    pub sha1_accepted: bool,
    /// Why the certificate was revoked, when it has been, in this app's words:
    /// the reason's [`crate::revoke::Reason::label`].
    pub revocation: Option<String>,
    /// The note left with that revocation, as whoever signed it wrote it, or
    /// empty. Kept apart from the reason, after which it used to be joined
    /// with a dash into one line of the details pane's red banner, so that it
    /// can be shown as a quotation rather than in the app's own voice: anyone
    /// holding the key can write it, a thief among them, and "Replaced by a
    /// newer key — use 0x… instead" read as the app's advice.
    pub revocation_note: String,
    /// Whether that revocation is hard, invalidating the signatures the key
    /// made before it as well as after. A key revoked only softly, retired or
    /// superseded, still has a hard revocation to give if its secret turns
    /// out to have been exposed, which is what keeps the details pane
    /// offering one: without it, every signature the key made before it was
    /// retired, or that a thief dates to then, goes on verifying.
    pub revocation_hard: bool,
    /// What the user's gpg-agent holds of this certificate, in its own store
    /// or on a smartcard, for signing, certifying and decrypting each. Filled
    /// in by the caller from [`crate::agent::annotate`], which asks the agent,
    /// so empty until the caller has heard from it, and whenever no agent
    /// answers.
    pub agent: crate::agent::AgentHolds,
}

impl CertSummary {
    /// Summarise under the standard policy.
    pub fn from_cert(cert: &Cert) -> Self {
        Self::from_cert_with(cert, &crate::Sha1Policy::strict())
    }

    /// Summarise under the caller's SHA-1 opt-in.
    ///
    /// Exists so the key list can show an opted-in SHA-1 certificate as what it
    /// is — a certificate with user IDs and subkeys — rather than as `unusable`
    /// while its signatures verify perfectly well two panes over. Pass
    /// [`crate::Store::sha1_policy`] to get that; pass
    /// [`crate::Sha1Policy::strict`], as [`CertSummary::from_cert`] does, and
    /// every certificate is judged strictly, which is what every trust-bearing
    /// caller wants.
    ///
    /// The opt-in reaches what this function reports the certificate to *be*:
    /// its validity and its user IDs. It does not reach the three
    /// capability flags, which say what this app will do with the certificate
    /// and are therefore answered under the policy the operations themselves
    /// construct. Accepting SHA-1 buys the ability to check a signature and
    /// nothing else, so an opted-in certificate reports no capability at all:
    /// [`crate::ops::encrypt`] and [`crate::ops`]'s signing paths would refuse
    /// it, and a picker that offered it would be offering a refusal.
    ///
    /// Taking the opt-in list rather than a `&dyn Policy` is what makes the
    /// relaxation stop at the certificate the user named. The list is asked
    /// which policy *this* certificate is to be judged under and answers from
    /// its fingerprint, so a certificate nobody opted in is judged strictly
    /// however its signatures are addressed — which a policy handed in ready
    /// to use could not arrange, having only the signature to go on.
    pub fn from_cert_with(cert: &Cert, policy: &crate::Sha1Policy) -> Self {
        let now = SystemTime::now();

        let fingerprint = cert.fingerprint().to_hex();
        let key_id = cert.keyid().to_hex();
        let algorithm = format!("{}", cert.primary_key().key().pk_algo());
        let created = cert.primary_key().key().creation_time();
        let has_secret = cert.is_tsk();

        // The one question the opt-in list answers here, asked once: is this
        // the certificate the user accepted SHA-1 from? Everything below is
        // judged under `judged`, which is the standard policy for every other
        // certificate in the store.
        let relaxed = policy.accepts(cert);
        let judged = policy.for_cert(cert);

        // Everything below needs the certificate interpreted under the policy.
        // A certificate that fails to validate still gets a row in the list —
        // Kleopatra shows unusable certificates rather than hiding them — so
        // fall back to the unpoliced parts instead of returning an error.
        let valid = cert.with_policy(judged, now).ok();

        let revocation = cert.revocation_status(judged, now);
        let revoked = matches!(revocation, RevocationStatus::Revoked(_));

        // Only asked when the certificate has already failed, which keeps it
        // off the hot path: a store full of ordinary certificates pays nothing
        // for this, and a certificate that is unusable anyway is worth one more
        // check to find out whether the user can do something about it. Skip
        // when the certificate is already hard-revoked under the strict policy,
        // since accepting SHA-1 cannot make a hard-revoked certificate usable.
        let strict_hard_revoked = matches!(
            &revocation,
            RevocationStatus::Revoked(sigs)
                if !relaxed && crate::revoke::reported(sigs.iter().copied()).is_some_and(|(r, _)| r.is_hard())
        );
        let sha1_blocked = valid.is_none()
            && !strict_hard_revoked
            && cert.with_policy(&crate::sha1::permissive(), now).is_ok();

        // What the row is searched by, resolved exactly as the name above it
        // is: the policy-valid identities, else the ones the certificate has
        // signed for itself, else — for a certificate that validates under no
        // policy, whose row therefore reads `unusable`, or `revoked` where it
        // is both — whatever it carries. A row
        // that shows a name and cannot be found by typing it is the bug this
        // shares with `primary_user_id`.
        let user_ids: Vec<String> = match valid.as_ref() {
            Some(vc) => {
                let bound: Vec<String> = vc
                    .userids()
                    .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
                    .collect();
                if bound.is_empty() {
                    self_signed_user_ids(cert).collect()
                } else {
                    bound
                }
            }
            None => {
                let signed: Vec<String> = self_signed_user_ids(cert).collect();
                if signed.is_empty() {
                    cert.userids()
                        .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
                        .collect()
                } else {
                    signed
                }
            }
        };

        let primary_user_id = primary_user_id(cert, valid.as_ref());

        let expires = valid
            .as_ref()
            .and_then(|vc| vc.primary_key().key_expiration_time());

        // The certificate the capabilities below are read off: the one the
        // operations see, which is not always the one the caller does, since
        // they build `crate::policy()` themselves and never consult the opt-in
        // list.
        //
        // A revoked certificate is nothing to any of them, which the key
        // filters cannot work out for themselves: `revoked(false)` asks the
        // *certificate* only of the primary key, and asks a subkey about itself
        // alone. So a revoked certificate kept exactly the capabilities that
        // happened to sit on subkeys — "SE" for a key generated here, "E" for a
        // GnuPG-shaped one — and the pickers went on offering it for signing
        // and as a recipient with the `revoked` pill against its own row.
        // Expiry never needed this, because `alive()` does fold the
        // certificate's expiry into every subkey.
        //
        // The second pass costs nothing where it can decide nothing: not for a
        // revoked certificate, and not for a certificate nobody opted in,
        // because that one was judged strictly to begin with and `valid` is
        // already the answer.
        let strict_policy = (!revoked && relaxed).then(crate::policy);
        let strict_revoked = strict_policy.as_ref().is_some_and(|strict| {
            matches!(
                cert.revocation_status(strict, now),
                RevocationStatus::Revoked(_)
            )
        });
        let strictly_valid = strict_policy
            .as_ref()
            .filter(|_| !strict_revoked)
            .and_then(|strict| cert.with_policy(strict, now).ok());
        let usable = match (revoked || strict_revoked, relaxed) {
            (true, _) => None,
            (false, false) => valid.as_ref(),
            (false, true) => strictly_valid.as_ref(),
        };

        // One traversal for all three. Each `alive()` rebuilds the whole
        // policy-filtered iterator, so asking separately walked every subkey
        // once per question, and this runs once per certificate on every
        // reload. Encryption is still asked of `ops` via `is_encryption_key`
        // so the picker and `encrypt` share one rule for which encryption
        // flags count. `supported()` is here for the same reason:
        // `signing_keypair`, `certify` and the encryption filters all select
        // local key material with it, so a key whose algorithm this build
        // cannot use is not a capability, whatever its flags say. Their agent
        // fallbacks do not filter on it, because the agent does the arithmetic
        // rather than this build; for an agent-backed key of an algorithm this
        // build lacks, the flag is therefore the narrower of the two, which is
        // the direction a picker can afford to be wrong in.
        let (mut can_certify, mut can_sign, mut can_encrypt) = (false, false, false);
        if let Some(vc) = usable {
            let primary = vc.primary_key();
            if primary.alive().is_ok()
                && crate::secret::key_is_supported(primary.key())
                && primary
                    .key_flags()
                    .is_none_or(|flags| flags.for_certification())
            {
                can_certify = true;
            }
            for ka in vc
                .keys()
                .alive()
                .revoked(false)
                .supported()
                .filter(|ka| crate::secret::key_is_supported(ka.key()))
            {
                let Some(flags) = ka.key_flags() else {
                    continue;
                };
                can_sign |= flags.for_signing();
                can_encrypt |= crate::ops::is_encryption_key(&flags);
            }
        }

        // Read once for both fields that report it, the label and whether it
        // is hard, using the signatures already judged under `judged` at `now`
        // so that the two cannot disagree on policy or clock.
        let reason = match revocation {
            RevocationStatus::Revoked(signatures) => crate::revoke::reported(signatures),
            _ => None,
        };

        let expired = expires.is_some_and(|t| t <= now);
        let validity = if revoked {
            Validity::Revoked
        } else if valid.is_none() {
            Validity::Unusable
        } else if expired {
            Validity::Expired
        } else {
            Validity::Valid
        };

        CertSummary {
            fingerprint,
            key_id,
            primary_user_id,
            user_ids,
            algorithm,
            created,
            expires,
            validity,
            can_certify,
            can_sign,
            can_encrypt,
            has_secret,
            primary_secret: crate::secret::can_sign_here(cert.primary_key().key()),
            authentication: crate::Authentication::Unknown,
            is_trust_root: false,
            implicit_root: false,
            sha1_blocked,
            sha1_accepted: false,
            revocation: reason
                .as_ref()
                .map(|(reason, _)| reason.label().to_string()),
            revocation_note: reason
                .as_ref()
                .map(|(_, note)| note.clone())
                .unwrap_or_default(),
            revocation_hard: reason.is_some_and(|(reason, _)| reason.is_hard()),
            agent: Default::default(),
        }
    }

    /// Serial of the smartcard holding the key gpg-agent signs for this
    /// certificate with, when it is on one: the key [`CertSummary::agent`]
    /// holds for signing, which is what the list's smartcard badge has always
    /// stood for. The key it certifies with can be elsewhere.
    pub fn card_serial(&self) -> Option<&str> {
        self.agent.sign.as_ref()?.card_serial.as_deref()
    }

    /// `SCE` in Kleopatra's shorthand: certify, sign, encrypt.
    pub fn capabilities(&self) -> String {
        let mut out = String::new();
        if self.can_certify {
            out.push('C');
        }
        if self.can_sign {
            out.push('S');
        }
        if self.can_encrypt {
            out.push('E');
        }
        if out.is_empty() {
            out.push('-');
        }
        out
    }

    /// Fingerprint in the spaced, four-hex-digit grouping used for reading
    /// aloud and comparing by eye.
    pub fn fingerprint_pretty(&self) -> String {
        // Written into one buffer of known size. Collecting the chunks into
        // owned Strings and joining them allocated a dozen times to produce a
        // 50-character string, once per row, on every reload and keystroke.
        let hex = self.fingerprint.as_bytes();
        let groups = hex.len().div_ceil(4);
        let mut out = String::with_capacity(hex.len() + groups.saturating_sub(1));
        for (i, chunk) in hex.chunks(4).enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&String::from_utf8_lossy(chunk));
        }
        out
    }

    /// True when `needle` appears in any field a user would plausibly search
    /// by.
    pub fn matches(&self, needle: &Needle) -> bool {
        needle.is_empty()
            || needle.in_hex(&self.fingerprint)
            || needle.in_hex(&self.key_id)
            || self.user_ids.iter().any(|u| needle.in_text(u))
    }
}

/// What was typed into a search box, made ready once to be matched against
/// every certificate.
///
/// A fingerprint is searched for the way people have one to hand: grouped in
/// fours, as the details pane and `gpg --fingerprint` print it, with gpg's
/// double space halfway, or a key ID with `0x` in front. Both used to find
/// nothing, since the fingerprints searched are one unbroken run of hex, and
/// the list said "Nothing matches this search" of a certificate that was in
/// it. Made once per search rather than per certificate, since every
/// keystroke matches the whole keyring.
#[derive(Debug, Clone)]
pub struct Needle {
    /// What was typed, trimmed and lowercased, which is how every field is
    /// compared: a pasted fingerprint or address often brings a space or a
    /// line break with it.
    text: String,
    /// The same without its spaces and the `0x`, where what was typed is hex
    /// with `0x` in front, or hex in groups of four or more but for the last
    /// group, which can be shorter, so that a fingerprint typed a group at a
    /// time goes on finding its certificate between one group and the next.
    /// Not for smaller groups: "a b" or "be ef" is more likely the start of a
    /// name than a piece of a fingerprint, and would otherwise match every
    /// fingerprint holding "ab" or "beef" as well. Nothing where there was no
    /// space and no `0x` to take out, since `text` is then the same.
    hex: Option<String>,
}

impl Needle {
    /// `typed`, exactly as it stands in the search box.
    pub fn new(typed: &str) -> Self {
        let text = typed.trim().to_lowercase();
        let unprefixed = text.strip_prefix("0x");
        let groups: Vec<&str> = unprefixed.unwrap_or(&text).split_whitespace().collect();
        let grouped = groups.split_last().is_some_and(|(_, before)| {
            (unprefixed.is_some() || !before.is_empty())
                && before.iter().all(|group| group.len() >= 4)
                && groups
                    .iter()
                    .all(|group| group.chars().all(|c| c.is_ascii_hexdigit()))
        });
        let hex = grouped.then(|| groups.concat());
        Needle { text, hex }
    }

    /// Whether nothing was typed, which matches everything.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Whether this is part of `text`, a user ID or a part of one, in any
    /// case.
    pub fn in_text(&self, text: &str) -> bool {
        if self.text.is_empty() {
            return true;
        }
        if self.text.is_ascii() && text.is_ascii() {
            return contains_ascii_ignore_case(text.as_bytes(), self.text.as_bytes());
        }
        text.to_lowercase().contains(&self.text)
    }

    /// Whether this is part of `hex`, a fingerprint or key ID, in any case,
    /// whether it was typed grouped or not.
    pub fn in_hex(&self, hex: &str) -> bool {
        if self.text.is_empty() {
            return true;
        }
        if hex.is_ascii() {
            let haystack = hex.as_bytes();
            let matches_text =
                self.text.is_ascii() && contains_ascii_ignore_case(haystack, self.text.as_bytes());
            return matches_text
                || self
                    .hex
                    .as_ref()
                    .is_some_and(|h| contains_ascii_ignore_case(haystack, h.as_bytes()));
        }
        let hex = hex.to_lowercase();
        hex.contains(&self.text) || self.hex.as_ref().is_some_and(|h| hex.contains(h))
    }
}

/// Zero-allocation case-insensitive ASCII substring search where
/// `needle_lower_ascii` is already lowercase ASCII.
fn contains_ascii_ignore_case(haystack: &[u8], needle_lower_ascii: &[u8]) -> bool {
    let Some((&first, rest)) = needle_lower_ascii.split_first() else {
        return true;
    };
    let Some(last_start) = haystack.len().checked_sub(needle_lower_ascii.len()) else {
        return false;
    };
    for i in 0..=last_start {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i + 1..i + 1 + rest.len()]
                .iter()
                .zip(rest)
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            return true;
        }
    }
    false
}

/// One subkey, flattened for the details dialog.
#[derive(Debug, Clone)]
pub struct SubkeySummary {
    pub fingerprint: String,
    pub algorithm: String,
    pub created: SystemTime,
    pub expires: Option<SystemTime>,
    pub can_sign: bool,
    pub can_encrypt: bool,
    pub can_certify: bool,
    pub revoked: bool,
    pub has_secret: bool,
}

impl SubkeySummary {
    pub fn capabilities(&self) -> String {
        let mut out = String::new();
        if self.can_certify {
            out.push('C');
        }
        if self.can_sign {
            out.push('S');
        }
        if self.can_encrypt {
            out.push('E');
        }
        if out.is_empty() {
            out.push('-');
        }
        out
    }
}

/// Every subkey of `cert`, primary key excluded — it is already the headline
/// of the details pane.
pub fn subkeys(cert: &Cert) -> Vec<SubkeySummary> {
    subkeys_with(cert, &policy())
}

pub fn subkeys_with(cert: &Cert, policy: &dyn Policy) -> Vec<SubkeySummary> {
    let now = SystemTime::now();
    let Ok(valid) = cert.with_policy(policy, now) else {
        return Vec::new();
    };

    // ValidKeyAmalgamation has no revocation_status; ask the iterator for the
    // revoked ones and match on fingerprint.
    let revoked: std::collections::HashSet<sequoia_openpgp::Fingerprint> = valid
        .keys()
        .subkeys()
        .revoked(true)
        .map(|ka| ka.key().fingerprint())
        .collect();

    valid
        .keys()
        .subkeys()
        .map(|ka| {
            let fp = ka.key().fingerprint();
            SubkeySummary {
                fingerprint: fp.to_hex(),
                algorithm: format!("{}", ka.key().pk_algo()),
                created: ka.key().creation_time(),
                expires: ka.key_expiration_time(),
                can_sign: ka.for_signing(),
                can_encrypt: ka.for_transport_encryption() || ka.for_storage_encryption(),
                can_certify: ka.for_certification(),
                revoked: revoked.contains(&fp),
                has_secret: ka.key().has_secret(),
            }
        })
        .collect()
}

/// One user ID with the parts the summary pane cannot show.
#[derive(Debug, Clone)]
pub struct UserIdDetail {
    pub text: String,
    pub is_primary: bool,
    pub revoked: bool,
    /// When the holder last self-signed this identity.
    pub self_signed: Option<SystemTime>,
}

pub fn user_ids(cert: &Cert) -> Vec<UserIdDetail> {
    user_ids_with(cert, &policy())
}

pub fn user_ids_with(cert: &Cert, policy: &dyn Policy) -> Vec<UserIdDetail> {
    let now = SystemTime::now();
    let primary = cert
        .with_policy(policy, now)
        .ok()
        .and_then(|vc| vc.primary_userid().ok())
        .map(|ua| ua.userid().clone());

    cert.userids()
        .map(|ua| UserIdDetail {
            text: String::from_utf8_lossy(ua.userid().value()).into_owned(),
            is_primary: primary.as_ref() == Some(ua.userid()),
            revoked: matches!(
                ua.revocation_status(policy, now),
                RevocationStatus::Revoked(_)
            ),
            self_signed: ua
                .self_signatures()
                .filter_map(|sig| sig.signature_creation_time())
                .max(),
        })
        .collect()
}

/// The one user ID on `cert` that [`user_ids_with`] renders as `wanted`.
///
/// A user ID is bytes; the text every dialog shows is those bytes rendered
/// lossily, and that is not injective — every invalid byte becomes U+FFFD. Two
/// user IDs differing only there display identically, so picking the first
/// match signs over whichever came first while the list named the other, and
/// nothing in the dialog could have told the user which one they picked. Refuse
/// instead, and say why.
///
/// Sequoia sorts a certificate's user IDs by their raw bytes, so "whichever came
/// first" was not even arbitrary: it was always the lower-sorting one, silently,
/// whichever row was clicked. [`crate::certify`] has refused ambiguity since it
/// learned this; the two paths that retract something — withdrawing a
/// certification, retiring one of your own identities — kept the first match,
/// so Withdraw could sign a revocation over a user ID that carries no
/// certification of ours, and Revoke on one row could retire the row above it,
/// both reporting success. One copy of the rule, so the three cannot drift
/// apart again.
///
/// Every user ID the certificate carries is considered, including those with no
/// binding signature, because those are exactly what an ambiguous match is made
/// of: sequoia keeps a user ID anyone appended in flight, and resolving to it
/// silently is the failure this prevents.
pub(crate) fn resolve_user_id<'a>(cert: &'a Cert, wanted: &str) -> Result<UserIDAmalgamation<'a>> {
    let mut candidates = cert
        .userids()
        .filter(|ua| String::from_utf8_lossy(ua.userid().value()) == wanted);
    let found = candidates
        .next()
        .ok_or_else(|| Error::invalid(format!("{wanted} is not a user ID on this key")))?;
    if candidates.next().is_some() {
        return Err(Error::invalid(format!(
            "{wanted} matches more than one user ID on this key; they differ in \
             bytes that do not display, so there is no way to say which you meant"
        )));
    }
    Ok(found)
}

/// A revocation's reason in one line: the label, and the note after it where
/// there is one, in quotation marks, since whoever signed the revocation wrote
/// it and this app did not.
pub(crate) fn describe_revocation((reason, message): &(crate::revoke::Reason, String)) -> String {
    if message.is_empty() {
        reason.label().to_string()
    } else {
        format!("{} — “{message}”", reason.label())
    }
}

/// Render a timestamp as a local-time date, or `""` for "never".
pub fn format_time(time: Option<SystemTime>) -> String {
    match time {
        Some(t) => chrono::DateTime::<chrono::Local>::from(t)
            .format("%Y-%m-%d")
            .to_string(),
        None => String::new(),
    }
}

/// Whether any key on `cert` is named as an issuer of `signature`.
///
/// Issuer subpackets may carry a fingerprint or only a key ID, so the
/// comparison goes through `KeyHandle::aliases`, which treats a key ID as
/// matching the fingerprint it abbreviates.
pub fn issued_by(
    signature: &sequoia_openpgp::packet::Signature,
    cert: &sequoia_openpgp::Cert,
) -> bool {
    signature
        .get_issuers()
        .iter()
        .any(|issuer| cert.keys().any(|ka| issuer.aliases(ka.key().key_handle())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{KeyGenRequest, generate};
    use crate::store::Store;
    use sequoia_openpgp::Packet;
    use sequoia_openpgp::cert::CertBuilder;
    use sequoia_openpgp::packet::UserID;
    use sequoia_openpgp::packet::signature::SignatureBuilder;
    use sequoia_openpgp::types::{KeyFlags, SignatureType};
    use std::time::Duration;

    fn scratch() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        (dir, store)
    }

    /// Revoking a key withdraws it, and which capabilities survived that used
    /// to depend on where they happened to sit.
    ///
    /// `revoked(false)` asks the *certificate* only of the primary key; of a
    /// subkey it asks that subkey alone. A key generated here certifies with
    /// its primary and signs and encrypts with subkeys, so revoking it left
    /// "SE" on the row beside the `revoked` pill, and the Sign / Encrypt dialog
    /// went on offering it as a signer and as a recipient. A GnuPG-shaped key,
    /// which signs with its primary, kept "E" instead — the same certificate
    /// state reading two different ways because of key layout.
    #[test]
    fn a_revoked_certificate_offers_no_capability() {
        let (_dir, store) = scratch();
        let cert = generate(&KeyGenRequest::new("Alice <alice@example.org>"))
            .unwrap()
            .cert;
        let fingerprint = cert.fingerprint().to_hex();
        store.insert_secret(&cert).unwrap();
        assert_eq!(
            CertSummary::from_cert(&cert).capabilities(),
            "CSE",
            "the premise: live, it can do all three"
        );

        // The app's own default reason, Retired, which is soft — the case where
        // the key looks healthiest to anyone who has not read the revocation.
        crate::revoke::revoke_cert(&store, &crate::revoke::RevokeRequest::new(&fingerprint))
            .unwrap();
        let summary = CertSummary::from_cert(&store.lookup(&fingerprint).unwrap());
        assert_eq!(summary.validity, Validity::Revoked);
        assert_eq!(
            summary.capabilities(),
            "-",
            "a withdrawn key is not offered for anything new"
        );
        assert!(!summary.can_sign && !summary.can_encrypt && !summary.can_certify);

        // The other layout, so that the answer is the certificate's state and
        // not the arrangement of its keys. Revoked with the signature
        // `CertBuilder` hands back, which is Unspecified and therefore hard.
        let (gnupg_shaped, revocation) = CertBuilder::new()
            .add_userid("Bob <bob@example.org>")
            .set_primary_key_flags(KeyFlags::empty().set_certification().set_signing())
            .add_transport_encryption_subkey()
            .generate()
            .unwrap();
        assert_eq!(
            CertSummary::from_cert(&gnupg_shaped).capabilities(),
            "CSE",
            "the premise again, for the second layout"
        );
        let revoked = gnupg_shaped
            .insert_packets(vec![Packet::from(revocation)])
            .unwrap()
            .0;
        let summary = CertSummary::from_cert(&revoked);
        assert_eq!(summary.validity, Validity::Revoked);
        assert_eq!(summary.capabilities(), "-");
    }

    /// A certificate can validate while none of its user IDs does, and then the
    /// row showed "(no user ID)" over a certificate whose name is right there.
    ///
    /// Sequoia's primary key falls back to the direct-key signature for its own
    /// binding when no user ID binds, so the certificate as a whole is valid.
    /// The name and the searchable identities were both taken from the
    /// policy-valid user IDs alone, so the row could not be found by typing the
    /// name printed on the key — and the details pane, which reads the
    /// unpoliced user IDs, disagreed with the list about the same certificate.
    ///
    /// The binding here is expired rather than SHA-1 — the shape this build can
    /// make, since its backend refuses to *create* a SHA-1 signature — but the
    /// certificate is the same shape either way: a self-signature that verifies
    /// and that the policy will not act on.
    #[test]
    fn a_valid_certificate_whose_user_ids_do_not_bind_is_still_named_and_searchable() {
        let hour = Duration::from_secs(60 * 60);
        // Dated in the past so the expired binding below is still made after
        // the key it binds to.
        let (cert, _) = CertBuilder::new()
            .set_creation_time(SystemTime::now() - 30 * hour)
            .add_signing_subkey()
            .generate()
            .unwrap();
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();

        // One name the key has signed for itself, bound by a signature that has
        // since run out; and one anybody could have appended on the way here,
        // which carries no signature at all.
        let mine = UserID::from("Old Maintainer <maint@example.org>");
        let expired = SignatureBuilder::new(SignatureType::PositiveCertification)
            .set_signature_creation_time(SystemTime::now() - 2 * hour)
            .unwrap()
            .set_signature_validity_period(hour)
            .unwrap()
            .sign_userid_binding(&mut signer, None, &mine)
            .unwrap();
        let theirs = UserID::from("Mallory <mallory@example.invalid>");
        let cert = cert
            .insert_packets(vec![
                Packet::from(mine),
                Packet::from(expired),
                Packet::from(theirs),
            ])
            .unwrap()
            .0;

        let summary = CertSummary::from_cert(&cert);
        assert_eq!(
            summary.validity,
            Validity::Valid,
            "the premise: the certificate itself validates"
        );
        assert!(
            cert.with_policy(&policy(), None)
                .unwrap()
                .userids()
                .next()
                .is_none(),
            "and the premise's other half: no user ID binds under the policy"
        );

        assert_eq!(
            summary.primary_user_id,
            "Old Maintainer <maint@example.org>"
        );
        assert!(
            summary.matches(&Needle::new("maint")) && summary.matches(&Needle::new("example.org")),
            "the row has to be findable by the name it shows: {:?}",
            summary.user_ids
        );
        assert!(
            !summary.matches(&Needle::new("mallory")),
            "and a name the key never signed is not the key's: {:?}",
            summary.user_ids
        );

        // Strip every signature and the certificate validates under nothing.
        // Then even an unsigned name earns its place: the row says `unusable`
        // beside it, and a key nobody can identify is a key nobody can fix.
        let stripped = Cert::from_packets(
            cert.into_packets()
                .filter(|p| !matches!(p, Packet::Signature(_))),
        )
        .unwrap();
        let summary = CertSummary::from_cert(&stripped);
        assert_eq!(summary.validity, Validity::Unusable);
        assert_eq!(summary.user_ids.len(), 2);
        assert_ne!(summary.primary_user_id, "(no user ID)");
    }

    /// A fingerprint found the way the app and gpg print it, grouped in fours,
    /// finds its certificate, as does a key ID written with `0x` and anything
    /// pasted with a line break after it.
    ///
    /// Each was compared as typed against a fingerprint held as one unbroken
    /// run of hex, and so matched nothing: the list said "Nothing matches
    /// this search" beside a certificate that was in it.
    #[test]
    fn a_fingerprint_is_found_grouped_as_the_app_and_gpg_print_it() {
        let cert = generate(&KeyGenRequest::new("Alice <alice@example.org>"))
            .unwrap()
            .cert;
        let summary = CertSummary::from_cert(&cert);
        let grouped = summary.fingerprint_pretty();
        // `gpg --fingerprint`, which leaves a double space halfway.
        let groups: Vec<&str> = grouped.split(' ').collect();
        let (front, back) = groups.split_at(groups.len() / 2);
        let gpg = format!("{}  {}", front.join(" "), back.join(" "));

        for typed in [
            grouped.clone(),
            gpg,
            grouped.to_lowercase(),
            groups[..2].join(" "),
            // Part of the way through typing it, a group at a time.
            format!("{} {}", groups[0], &groups[1][..1]),
            format!("0x{}", summary.key_id),
            format!("0x{}", &summary.key_id[..4]),
            format!("{}\n", summary.fingerprint),
            "  alice@example.org ".to_string(),
        ] {
            assert!(
                summary.matches(&Needle::new(&typed)),
                "{typed:?} should find {}",
                summary.fingerprint
            );
        }

        // Groups too short to be taken for a fingerprint's, and no piece of
        // the name.
        let short = format!(
            "{} {}",
            &summary.fingerprint[..1],
            &summary.fingerprint[1..2]
        );
        assert!(
            !summary.matches(&Needle::new(&short)),
            "{short:?} is two characters apart, not a fingerprint"
        );
    }

    #[test]
    fn can_certify_allows_flagless_primary_and_rejects_expired_primary() {
        use sequoia_openpgp::Packet;
        use sequoia_openpgp::packet::key::{Key4, PrimaryRole, SecretParts};
        use sequoia_openpgp::packet::signature::SignatureBuilder;
        use sequoia_openpgp::packet::{Key, UserID};
        use sequoia_openpgp::types::{Curve, KeyFlags, SignatureType};

        // Construct a minimal certificate whose primary binding omits KeyFlags.
        let primary: Key<SecretParts, PrimaryRole> =
            Key4::generate_ecc(true, Curve::Ed25519).unwrap().into();
        let mut signer = primary.clone().into_keypair().unwrap();
        let uid = UserID::from("Flagless <flagless@example.org>");
        let binding = SignatureBuilder::new(SignatureType::PositiveCertification)
            .set_signature_creation_time(primary.creation_time())
            .unwrap()
            .sign_userid_binding(&mut signer, primary.parts_as_public(), &uid)
            .unwrap();
        let flagless = Cert::from_packets(
            [
                Packet::from(primary),
                Packet::from(uid),
                Packet::from(binding),
            ]
            .into_iter(),
        )
        .unwrap();
        let summary = CertSummary::from_cert(&flagless);
        assert_eq!(summary.validity, Validity::Valid);
        assert!(
            summary.can_certify,
            "a live, supported primary without KeyFlags must set can_certify"
        );

        // Primary with KeyFlags omitting certification + subkey carrying C must NOT set can_certify.
        let (subkey_c_only, _) = sequoia_openpgp::cert::CertBuilder::new()
            .set_primary_key_flags(KeyFlags::empty().set_signing())
            .add_userid("NoCertPrimary <nocert@example.org>")
            .add_subkey(KeyFlags::empty().set_certification(), None, None)
            .generate()
            .unwrap();
        let no_cert_summary = CertSummary::from_cert(&subkey_c_only);
        assert!(
            !no_cert_summary.can_certify,
            "a subkey C flag must not set can_certify when primary lacks certification"
        );

        // An expired primary key must not set can_certify.
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        let (expired_cert, _) = sequoia_openpgp::cert::CertBuilder::new()
            .add_userid("Expired <expired@example.org>")
            .set_creation_time(SystemTime::now() - 2 * day)
            .set_validity_period(day)
            .generate()
            .unwrap();
        let expired_summary = CertSummary::from_cert(&expired_cert);
        assert_eq!(expired_summary.validity, Validity::Expired);
        assert!(
            !expired_summary.can_certify,
            "an expired primary key must not set can_certify"
        );
    }

    #[test]
    fn needle_matches_ascii_and_unicode_case_insensitively() {
        assert!(Needle::new("ALICE").in_text("alice@example.org"));
        assert!(Needle::new("alice").in_text("ALICE@EXAMPLE.ORG"));
        assert!(!Needle::new("bob").in_text("alice@example.org"));
        assert!(Needle::new("élodie").in_text("Élodie <elodie@example.org>"));
        assert!(Needle::new("0xDEADBEEF").in_hex("00112233deadbeef4455"));
        assert!(Needle::new("DEAD BEEF").in_hex("00112233deadbeef4455"));
    }
}
