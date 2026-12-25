//! Web-of-trust authentication.
//!
//! Certificate *validity* — what [`crate::cert::Validity`] reports — only says
//! the certificate is internally sound: the self-signatures check out and it
//! has not expired or been revoked. It says nothing about whether the name on
//! it is real. That second question is what this module answers, by looking for
//! a chain of certifications from one of the store's trust roots to the binding
//! between a certificate and one of its user IDs.
//!
//! Both matter, and validity comes first: a perfectly valid certificate from a
//! stranger is unauthenticated, and so is an expired or revoked one, however
//! well it was certified while it was live. sequoia-wot 0.15.2 finds no path
//! to a certificate that is expired or revoked at the network's reference
//! time, which [`authenticate_all`] leaves at now, so a friend's key confirmed
//! years ago reads as unauthenticated once it expires. 0.15.3 does find one,
//! since it no longer checks the target's status; the workspace Cargo.toml says
//! why rPGP is held at 0.15.2.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::SystemTime;

use sequoia_openpgp::{Cert, Fingerprint, KeyHandle};
use sequoia_wot::store::{
    CertStore as WotCertStore, Store as WotStore, StoreError as WotStoreError,
};
use sequoia_wot::{CertSynopsis, CertificationSet, Depth, Network};

/// Wrapper around [`WotCertStore`] that caches [`CertSynopsis`] per fingerprint.
///
/// `sequoia_wot::store::CertStore::lookup_synopsis_by_fpr` re-validates a
/// certificate under the policy on every call. Authenticating a certificate
/// with many User IDs calls it once per User ID, so caching each fingerprint's
/// synopsis once avoids repeated certificate validation (note that
/// `sequoia-wot`'s own `redges` and `backward_propagate` still scan
/// certifications and User IDs inside each query).
struct CachedSynopsisStore<S> {
    inner: S,
    synopses: RefCell<HashMap<Fingerprint, Option<CertSynopsis>>>,
}

impl<S: WotStore> CachedSynopsisStore<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            synopses: RefCell::new(HashMap::new()),
        }
    }
}

impl<S: WotStore> WotStore for CachedSynopsisStore<S> {
    fn reference_time(&self) -> SystemTime {
        self.inner.reference_time()
    }

    fn iter_fingerprints<'a>(&'a self) -> Box<dyn Iterator<Item = Fingerprint> + 'a> {
        self.inner.iter_fingerprints()
    }

    fn lookup_synopses(&self, kh: &KeyHandle) -> sequoia_openpgp::Result<Vec<CertSynopsis>> {
        if let KeyHandle::Fingerprint(fpr) = kh {
            return self.lookup_synopsis_by_fpr(fpr).map(|s| vec![s]);
        }
        self.inner.lookup_synopses(kh)
    }

    fn lookup_synopsis_by_fpr(
        &self,
        fingerprint: &Fingerprint,
    ) -> sequoia_openpgp::Result<CertSynopsis> {
        if let Some(cached) = self.synopses.borrow().get(fingerprint) {
            return cached.clone().ok_or_else(|| {
                WotStoreError::NotFound(KeyHandle::from(fingerprint.clone())).into()
            });
        }
        let synopsis = self.inner.lookup_synopsis_by_fpr(fingerprint).ok();
        self.synopses
            .borrow_mut()
            .insert(fingerprint.clone(), synopsis.clone());
        synopsis.ok_or_else(|| WotStoreError::NotFound(KeyHandle::from(fingerprint.clone())).into())
    }

    fn certifications_of(
        &self,
        target: &Fingerprint,
        min_depth: Depth,
    ) -> sequoia_openpgp::Result<Arc<Vec<CertificationSet>>> {
        self.inner.certifications_of(target, min_depth)
    }

    fn certified_userids_of(&self, fpr: &Fingerprint) -> Vec<sequoia_openpgp::packet::UserID> {
        self.inner.certified_userids_of(fpr)
    }

    fn certified_userids(&self) -> Vec<(Fingerprint, sequoia_openpgp::packet::UserID)> {
        self.inner.certified_userids()
    }

    fn lookup_synopses_by_userid(
        &self,
        userid: sequoia_openpgp::packet::UserID,
    ) -> Vec<Fingerprint> {
        self.inner.lookup_synopses_by_userid(userid)
    }

    fn lookup_synopses_by_email(
        &self,
        email: &str,
    ) -> Vec<(Fingerprint, sequoia_openpgp::packet::UserID)> {
        self.inner.lookup_synopses_by_email(email)
    }
}

/// How well a certificate's identity is backed by the web of trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Authentication {
    /// No chain of certifications reaches this binding from a trust root.
    #[default]
    Unknown,
    /// Some evidence, but below the threshold to accept the name outright.
    Marginal,
    /// Authenticated: a chain of sufficient weight reaches it.
    Full,
}

impl Authentication {
    pub fn as_str(self) -> &'static str {
        match self {
            Authentication::Unknown => "unverified",
            Authentication::Marginal => "partly verified",
            Authentication::Full => "verified",
        }
    }

    fn from_amount(amount: usize) -> Self {
        if amount >= sequoia_wot::FULLY_TRUSTED {
            Authentication::Full
        } else if amount >= sequoia_wot::PARTIALLY_TRUSTED {
            Authentication::Marginal
        } else {
            Authentication::Unknown
        }
    }
}

/// Authenticate every certificate in `certs` against `roots`.
///
/// Returns a verdict for each binding a path could reach, keyed by uppercase
/// fingerprint and user ID; see [`for_user_id`], which answers Unknown for
/// every other.
///
/// Building the network is the cheap part: it indexes the certificates and
/// computes nothing. The work is in asking it about each binding, which
/// validates the certificate under the policy and summarises it several times
/// over before the search can even find that nothing certifies it. This used
/// to say the opposite, and asked about every binding in the store; see the
/// loop below for the ones it now leaves out.
///
/// A failure to build the network is reported as "nothing is authenticated"
/// rather than as an error: an unusable trust graph should grey out the
/// trust column, not stop the list from being shown.
pub fn authenticate_all<C>(
    certs: &[C],
    roots: &[String],
) -> HashMap<(String, String), Authentication>
where
    C: std::ops::Deref<Target = Cert>,
{
    // Empty rather than an all-Unknown map: `for_user_id` answers Unknown for
    // anything absent, so the two are indistinguishable to every caller, and
    // building one entry per binding up front only to overwrite it allocated
    // the key twice per certificate on every reload.
    let mut roots: Vec<Fingerprint> = roots.iter().filter_map(|r| r.parse().ok()).collect();
    if roots.is_empty() {
        return HashMap::new();
    }
    roots.sort_unstable();
    roots.dedup();

    let policy = crate::policy();
    // sequoia-wot 0.15.2 unwraps `RegexSet::from_signature(sig).expect(...)` on
    // trust signatures inside `Certification::try_from_signature`, panicking if
    // a signature's regular-expression subpackets fail regex compilation (for
    // example by exceeding `regex`'s nesting or compiled-size limit). Filter
    // out any such uncompilable trust signatures before building the WoT store;
    // the common case where no certificate carries one borrows without cloning.
    let sanitized: Vec<Cow<'_, Cert>> = certs
        .iter()
        .filter_map(|c| {
            let cert: &Cert = c;
            if has_uncompilable_trust_regex(cert) {
                strip_uncompilable_trust_regexes(cert).map(Cow::Owned)
            } else {
                Some(Cow::Borrowed(cert))
            }
        })
        .collect();
    let Ok(wot_store) = WotCertStore::from_cert_refs(
        sanitized.iter().map(Cow::as_ref),
        &policy,
        SystemTime::now(),
    ) else {
        return HashMap::new();
    };
    let Ok(network) = Network::new(CachedSynopsisStore::new(wot_store), roots.as_slice()) else {
        return HashMap::new();
    };

    // Known issuer primary handles in this store (both full fingerprint and
    // 64-bit key ID), used to keep dummy/unrecognized third-party certification
    // packets from defeating the uncertified-certificate and unsigned-UID skip
    // checks below. `sequoia-wot` only accepts certifications verified by a
    // stored certificate's primary key.
    let mut known_fingerprints: HashSet<Fingerprint> = HashSet::with_capacity(certs.len());
    let mut known_keyids: HashSet<sequoia_openpgp::KeyID> = HashSet::with_capacity(certs.len());
    for cert in certs {
        let fpr = cert.fingerprint();
        known_keyids.insert(sequoia_openpgp::KeyID::from(&fpr));
        known_fingerprints.insert(fpr);
    }
    let has_known_certification =
        |ua: &sequoia_openpgp::cert::amalgamation::UserIDAmalgamation<'_>| {
            ua.certifications().any(|sig| {
                sig.get_issuers()
                    .iter()
                    .take(64)
                    .any(|issuer| match issuer {
                        KeyHandle::Fingerprint(fpr) => known_fingerprints.contains(fpr),
                        KeyHandle::KeyID(id) => known_keyids.contains(id),
                    })
            })
        };

    // Keyed by binding — (certificate, user ID) — not by certificate.
    //
    // sequoia-wot authenticates a binding: the question it answers is whether
    // *this name* on *this key* is vouched for, and answering it for each user
    // ID and keeping the maximum threw away which name earned the verdict. A
    // certificate carrying a certified work address and an uncertified
    // pseudonym then reported one verdict for both, and every display site
    // re-attached it to whichever name it happened to be printing — so the
    // pseudonym wore the work address's badge.
    let mut result: HashMap<(String, String), Authentication> = HashMap::new();
    let mut filed: HashMap<String, Filed<'_>> = HashMap::new();
    for cert in certs {
        let fingerprint = cert.fingerprint();
        // Not asked about at all, a certificate that is not a root and that
        // nobody in this store appears to have certified on any of its user
        // IDs. A path to one of its bindings has to start at a root and reach
        // the certificate through a stored certificate's certification of it,
        // and sequoia-wot finds those only among the third-party certifications
        // on its user IDs, so the answer is Unknown before it is asked.
        if roots.binary_search(&fingerprint).is_err()
            && cert.userids().all(|ua| !has_known_certification(&ua))
        {
            continue;
        }
        let key = fingerprint.to_hex().to_uppercase();
        for ua in cert.userids() {
            // Skip User IDs with neither self-signatures nor certifications
            // naming any certificate in this store: sequoia-wot can never
            // authenticate them, and an unsigned User ID flood carrying dummy
            // certifications would otherwise cause redundant queries.
            if ua.self_signatures().next().is_none() && !has_known_certification(&ua) {
                continue;
            }
            let paths = network.authenticate(
                ua.userid().clone(),
                fingerprint.clone(),
                sequoia_wot::FULLY_TRUSTED,
            );
            let verdict = Authentication::from_amount(paths.amount());
            // Settled here, per certificate, when another user ID already
            // has this name.
            //
            // The question is asked of the raw user ID, but the answer is
            // filed under its lossy rendering, which is all a display site
            // has to look it up by, and that rendering is not injective:
            // every invalid byte becomes U+FFFD, so `them@\xFF` and a literal
            // `them@\u{FFFD}` file under the same name. A plain insert let
            // whichever came last in `cert.userids()`, which sorts by raw
            // bytes, decide for both: an authenticated variant sorting last
            // lent its badge to a name that reads the same and has no path of
            // its own, and an unsigned variant sorting last, which anyone can
            // append to a certificate in flight, took an authenticated one's
            // badge away.
            //
            // The name cannot say which of the two the user is looking at, so
            // it gets the lower verdict, whatever the order, with one
            // exception: a variant the certificate has not signed for itself
            // gives way to one it has. It is never the name on a row while a
            // signed one exists (`primary_user_id` in cert.rs), so it cannot
            // be what the user is reading, and letting it pull the shared
            // verdict down would hand the stranger who appended it the power
            // to strip a badge. Whether a variant is signed is a signature
            // check, so it is asked only on a collision, which almost no
            // certificate has.
            match filed.entry(String::from_utf8_lossy(ua.userid().value()).into_owned()) {
                Entry::Vacant(slot) => {
                    slot.insert(Filed {
                        verdict,
                        first: ua,
                        signed: None,
                    });
                }
                Entry::Occupied(mut slot) => {
                    let held = slot.get_mut();
                    let held_signed = *held
                        .signed
                        .get_or_insert_with(|| held.first.self_signatures().next().is_some());
                    let signed = ua.self_signatures().next().is_some();
                    if signed == held_signed {
                        held.verdict = held.verdict.min(verdict);
                    } else if signed {
                        held.verdict = verdict;
                        held.signed = Some(true);
                    }
                }
            }
        }
        result.extend(
            filed
                .drain()
                .map(|(name, filed)| ((key.clone(), name), filed.verdict)),
        );
    }

    result
}

/// Whether any certification on `cert` carries a trust-signature regular
/// expression that `sequoia_openpgp::regex::RegexSet::from_signature` fails
/// to compile.
fn has_uncompilable_trust_regex(cert: &Cert) -> bool {
    cert.userids()
        .flat_map(|ua| ua.certifications())
        .chain(cert.primary_key().certifications())
        .any(|sig| {
            sig.trust_signature().is_some()
                && sequoia_openpgp::regex::RegexSet::from_signature(sig).is_err()
        })
}

/// Copy `cert` without any signature packets whose trust-signature regular
/// expression fails `RegexSet::from_signature`.
fn strip_uncompilable_trust_regexes(cert: &Cert) -> Option<Cert> {
    let packets = cert.clone().into_packets().filter(|p| match p {
        sequoia_openpgp::Packet::Signature(sig) => {
            sig.trust_signature().is_none()
                || sequoia_openpgp::regex::RegexSet::from_signature(sig).is_ok()
        }
        _ => true,
    });
    Cert::from_packets(packets).ok()
}

/// What `authenticate_all` has filed under one rendered name of one
/// certificate: the verdict so far, and whether the user IDs it came from are
/// ones the certificate signed for itself, found out only once a second user
/// ID renders the same.
struct Filed<'a> {
    verdict: Authentication,
    first: sequoia_openpgp::cert::amalgamation::UserIDAmalgamation<'a>,
    signed: Option<bool>,
}

/// The verdict for one identity, which is the only question this answers.
///
/// Absent means Unknown: a certificate with no path to a root, a user ID that
/// was not on the certificate when the graph was built, or an empty map from
/// the early returns above.
pub fn for_user_id(
    authenticated: &HashMap<(String, String), Authentication>,
    fingerprint: &str,
    user_id: &str,
) -> Authentication {
    authenticated
        .get(&(fingerprint.to_uppercase(), user_id.to_string()))
        .copied()
        .unwrap_or_default()
}

// Ordering so that a greater verdict means "more authenticated", and so
// `min` in `authenticate_all` keeps the less authenticated of two: spelled
// out by rank rather than derived, so that reordering the variants above
// cannot turn that fail-closed merge into a fail-open one.
impl PartialOrd for Authentication {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Authentication {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn rank(a: Authentication) -> u8 {
            match a {
                Authentication::Unknown => 0,
                Authentication::Marginal => 1,
                Authentication::Full => 2,
            }
        }
        rank(*self).cmp(&rank(*other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certify::{CertifyRequest, FULL, PARTIAL, certify};
    use crate::keygen::{KeyGenRequest, generate};
    use crate::store::Store;

    fn scratch() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        (dir, store)
    }

    fn authentication_of(store: &Store, fingerprint: &str, user_id: &str) -> Authentication {
        let certs = store.certs().unwrap();
        let roots: Vec<String> = store.effective_roots().unwrap().into_iter().collect();
        for_user_id(&authenticate_all(&certs, &roots), fingerprint, user_id)
    }

    /// A verdict belongs to one identity, not to the whole certificate.
    ///
    /// sequoia-wot authenticates a binding — this name on this key. Folding
    /// every user ID into a maximum and storing it under the fingerprint alone
    /// meant one certified identity lent its badge to every other name on the
    /// same key, including one nobody has vouched for. Someone certifies a
    /// colleague's work address, and the pseudonym beside it inherits the tick.
    ///
    /// Restore the fold — take the maximum over `cert.userids()` and key the map
    /// by fingerprint — and this fails: the uncertified identity reads Full.
    #[test]
    fn a_verdict_belongs_to_one_identity_not_to_the_certificate() {
        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let them = generate(&KeyGenRequest::new("Work <work@example.org>"))
            .unwrap()
            .cert;

        // The second identity is added in a store of its own: add_user_id needs
        // the secret to sign the binding, and a secret key in the store under
        // review would make Them a trust root and authenticate it trivially.
        let (_their_dir, their_store) = scratch();
        their_store.insert_secret(&them).unwrap();
        let them = crate::lifecycle::add_user_id(
            &their_store,
            &them.fingerprint().to_hex(),
            "Pseudonym <alias@example.org>",
            None,
        )
        .unwrap();

        store.insert_secret(&me).unwrap();
        store.insert(&them).unwrap();

        // Only the work address is vouched for.
        let mut request =
            CertifyRequest::new(me.fingerprint().to_hex(), them.fingerprint().to_hex());
        request.user_ids = vec!["Work <work@example.org>".to_string()];
        certify(&store, &request).unwrap();

        let fpr = them.fingerprint().to_hex();
        assert_eq!(
            authentication_of(&store, &fpr, "Work <work@example.org>"),
            Authentication::Full,
            "the certified identity is authenticated"
        );
        assert_eq!(
            authentication_of(&store, &fpr, "Pseudonym <alias@example.org>"),
            Authentication::Unknown,
            "an identity nobody certified must not inherit the other's verdict"
        );
    }

    /// Two user IDs that render alike share one verdict: the lower of the two
    /// when the certificate signed both for itself, and the signed one's when
    /// it signed only one, whichever of them sorts last.
    ///
    /// Verdicts are filed under the lossy rendering of each user ID, and
    /// `them@\xFF` and a literal `them@\u{FFFD}` render the same. A plain
    /// insert let the later of the two in `cert.userids()` win: an unsigned
    /// variant anyone can append took an authenticated identity's badge away
    /// when it sorted after it, and an authenticated variant sorting after a
    /// variant with no path of its own lent it its badge. Raw bytes sort 0xFF
    /// after the 0xEF that starts U+FFFD, so each case below is run with the
    /// authenticated variant first and then last.
    ///
    /// The certificate is a trust root, its own self-signature authenticating
    /// the variant it binds, because that is the one way sequoia-wot 0.15.2
    /// authenticates a user ID that is not UTF-8: it reads no third-party
    /// certification of one (`redges` in its store.rs), and a
    /// trust signature reaches none either, since sequoia-openpgp's
    /// `RegexSet::matches_userid` never matches one, even with no regex set.
    /// The variant with no path of its own is signed too in the second case,
    /// by a self-signature dated a day ahead: a real signature, so the
    /// certificate did sign it, that binds nothing until that day, so nothing
    /// authenticates it now.
    ///
    /// Restore the plain insert and the unsigned case fails when the unsigned
    /// variant sorts last, and the second case when the future-dated variant
    /// sorts first.
    #[test]
    fn user_ids_that_render_alike_share_the_lower_verdict() {
        use sequoia_openpgp::Packet;
        use sequoia_openpgp::packet::UserID;
        use sequoia_openpgp::packet::signature::SignatureBuilder;
        use sequoia_openpgp::types::SignatureType;
        use std::time::{Duration, SystemTime};

        let literal = "Them <them@\u{FFFD}.example>".as_bytes().to_vec();
        let invalid = [b"Them <them@".as_slice(), &[0xFF], b".example>"].concat();
        let displayed = String::from_utf8_lossy(&invalid).into_owned();
        assert_eq!(
            displayed.as_bytes(),
            literal,
            "the two must render alike, or nothing here is tested"
        );
        let verdict = |them: &Cert| {
            let fingerprint = them.fingerprint().to_hex();
            let authenticated = authenticate_all(&[them], std::slice::from_ref(&fingerprint));
            for_user_id(&authenticated, &fingerprint, &displayed)
        };
        // `name` bound to `them` by its own self-signature, dated `when`.
        let bind = |them: Cert, name: &[u8], when: SystemTime| {
            let mut holder = them
                .primary_key()
                .key()
                .clone()
                .parts_into_secret()
                .unwrap()
                .into_keypair()
                .unwrap();
            let name = UserID::from(name.to_vec());
            let binding = SignatureBuilder::new(SignatureType::PositiveCertification)
                .set_signature_creation_time(when)
                .unwrap()
                .sign_userid_binding(&mut holder, them.primary_key().key(), &name)
                .unwrap();
            them.insert_packets(vec![Packet::from(name), Packet::from(binding)])
                .unwrap()
                .0
        };

        for (good, other) in [(&literal, &invalid), (&invalid, &literal)] {
            let root = || {
                let them = generate(&KeyGenRequest::new("Them <them@example.org>"))
                    .unwrap()
                    .cert;
                let them = bind(them, good, SystemTime::now());
                assert_eq!(
                    verdict(&them),
                    Authentication::Full,
                    "on its own, the bound identity is authenticated by the root"
                );
                them
            };

            // The other variant with no signature at all: what anyone can
            // append to a certificate they do not hold. It is never the name
            // on the row, so it must not take the badge away.
            let them = root()
                .insert_packets(Some(Packet::from(UserID::from(other.clone()))))
                .unwrap()
                .0;
            assert_eq!(
                them.userids().count(),
                3,
                "the unsigned variant must be kept, or nothing here is tested"
            );
            assert_eq!(
                verdict(&them),
                Authentication::Full,
                "a variant the certificate never signed must give way to the one it did, \
                 whichever sorts last"
            );

            // The other variant signed by the holder, but dated a day ahead,
            // so that no path reaches it yet. Either could be the name on the
            // row.
            let tomorrow = SystemTime::now() + Duration::from_secs(24 * 60 * 60);
            let them = bind(root(), other, tomorrow);
            assert_eq!(
                them.userids()
                    .filter(|ua| ua.self_signatures().next().is_some())
                    .count(),
                3,
                "the future-dated variant must count as signed, or nothing here is tested"
            );
            assert_eq!(
                verdict(&them),
                Authentication::Unknown,
                "of two variants the certificate signed, the one with no path of its own \
                 must pull the shared verdict down, whichever sorts last"
            );
        }
    }

    #[test]
    fn a_stranger_is_unauthenticated_until_certified() {
        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let stranger = generate(&KeyGenRequest::new("Stranger <them@example.org>"))
            .unwrap()
            .cert;
        store.insert_secret(&me).unwrap();
        store.insert(&stranger).unwrap();

        let stranger_fpr = stranger.fingerprint().to_hex();
        assert_eq!(
            authentication_of(&store, &stranger_fpr, "Stranger <them@example.org>"),
            Authentication::Unknown
        );

        // My own key is a root, so it authenticates itself.
        assert_eq!(
            authentication_of(&store, &me.fingerprint().to_hex(), "Me <me@example.org>"),
            Authentication::Full
        );

        let mut request = CertifyRequest::new(me.fingerprint().to_hex(), &stranger_fpr);
        request.user_ids = vec!["Stranger <them@example.org>".to_string()];
        certify(&store, &request).unwrap();

        assert_eq!(
            authentication_of(&store, &stranger_fpr, "Stranger <them@example.org>"),
            Authentication::Full
        );
    }

    #[test]
    fn a_partial_certification_only_gets_partway() {
        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let acquaintance = generate(&KeyGenRequest::new("Pat <pat@example.org>"))
            .unwrap()
            .cert;
        store.insert_secret(&me).unwrap();
        store.insert(&acquaintance).unwrap();

        let mut request = CertifyRequest::new(
            me.fingerprint().to_hex(),
            acquaintance.fingerprint().to_hex(),
        );
        request.user_ids = vec!["Pat <pat@example.org>".to_string()];
        request.amount = PARTIAL;
        certify(&store, &request).unwrap();

        assert_eq!(
            authentication_of(
                &store,
                &acquaintance.fingerprint().to_hex(),
                "Pat <pat@example.org>"
            ),
            Authentication::Marginal
        );
    }

    /// Me, a trust root; an introducer whose secret key is here but was
    /// imported, so that it can certify without being a root itself; and a
    /// distant certificate only the introducer has certified. Me certifies the
    /// introducer as `delegate` sets out.
    ///
    /// The introducer is imported rather than generated for the reason the
    /// verdicts below depend on. A secret key generated here is a trust root,
    /// and these tests used to store the introducer that way, so its own
    /// certification made the distant certificate Full with or without the
    /// delegation, and they would have passed with trust signatures ignored
    /// altogether.
    fn introduced(delegate: impl FnOnce(&mut CertifyRequest)) -> Authentication {
        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let introducer = generate(&KeyGenRequest::new("Introducer <intro@example.org>"))
            .unwrap()
            .cert;
        let friend_of_friend = generate(&KeyGenRequest::new("Distant <far@example.org>"))
            .unwrap()
            .cert;
        let distant = |store: &Store| {
            authentication_of(
                store,
                &friend_of_friend.fingerprint().to_hex(),
                "Distant <far@example.org>",
            )
        };

        store.insert_secret(&me).unwrap();
        store.insert_imported_secret(&introducer).unwrap();
        store.insert(&friend_of_friend).unwrap();
        assert!(
            !store
                .effective_roots()
                .unwrap()
                .contains(&introducer.fingerprint().to_hex()),
            "the introducer must not be a trust root, or nothing here is tested"
        );

        let mut onward = CertifyRequest::new(
            introducer.fingerprint().to_hex(),
            friend_of_friend.fingerprint().to_hex(),
        );
        onward.user_ids = vec!["Distant <far@example.org>".to_string()];
        certify(&store, &onward).unwrap();
        assert_eq!(
            distant(&store),
            Authentication::Unknown,
            "certified only by someone nobody vouches for, the distant certificate is a stranger"
        );

        let mut request =
            CertifyRequest::new(me.fingerprint().to_hex(), introducer.fingerprint().to_hex());
        request.user_ids = vec!["Introducer <intro@example.org>".to_string()];
        delegate(&mut request);
        certify(&store, &request).unwrap();
        assert_eq!(
            authentication_of(
                &store,
                &introducer.fingerprint().to_hex(),
                "Introducer <intro@example.org>"
            ),
            Authentication::Full,
            "the introducer is certified either way"
        );
        distant(&store)
    }

    #[test]
    fn a_trusted_introducer_extends_authentication_one_hop() {
        let distant = introduced(|request| {
            request.depth = 1;
            request.amount = FULL;
        });
        assert_eq!(distant, Authentication::Full);
    }

    /// The dangerous direction: an ordinary certification vouches for the one
    /// identity it names, and must not make its subject an introducer whose
    /// own certifications count as well.
    #[test]
    fn a_plain_certification_does_not_make_an_introducer() {
        let distant = introduced(|request| request.depth = 0);
        assert_eq!(distant, Authentication::Unknown);
    }

    /// A certificate that is not a root and that nobody has certified is not
    /// searched for a path at all, and an introducer's other user IDs, which
    /// nobody certified either, still authenticate through it.
    ///
    /// Asking sequoia-wot about every binding in the store, when most can
    /// have no path, was most of what a reload spent on the web of trust.
    /// The second half is what leaving them out must not break: a trust
    /// signature on one of a certificate's user IDs makes it an introducer,
    /// whose own self-signature then vouches for its other user IDs, so the
    /// test is of the whole certificate, not of each user ID alone.
    #[test]
    fn only_bindings_a_path_can_reach_are_searched() {
        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let stranger = generate(&KeyGenRequest::new("Stranger <them@example.org>"))
            .unwrap()
            .cert;
        let introducer = generate(&KeyGenRequest::new("Work <work@example.org>"))
            .unwrap()
            .cert;
        // The second user ID is added in a store of its own, as in
        // a_verdict_belongs_to_one_identity_not_to_the_certificate, so that
        // the introducer's secret key is not in the store under test.
        let (_their_dir, their_store) = scratch();
        their_store.insert_secret(&introducer).unwrap();
        let introducer = crate::lifecycle::add_user_id(
            &their_store,
            &introducer.fingerprint().to_hex(),
            "Home <home@example.org>",
            None,
        )
        .unwrap();
        store.insert_secret(&me).unwrap();
        store.insert(&stranger).unwrap();
        store.insert(&introducer).unwrap();

        let mut request =
            CertifyRequest::new(me.fingerprint().to_hex(), introducer.fingerprint().to_hex());
        request.user_ids = vec!["Work <work@example.org>".to_string()];
        request.depth = 1;
        request.amount = FULL;
        certify(&store, &request).unwrap();

        let certs = store.certs().unwrap();
        let roots: Vec<String> = store.effective_roots().unwrap().into_iter().collect();
        let authenticated = authenticate_all(&certs, &roots);

        let stranger = stranger.fingerprint().to_hex().to_uppercase();
        assert!(
            !authenticated
                .keys()
                .any(|(fingerprint, _)| *fingerprint == stranger),
            "a certificate nobody certified was searched for a path: {authenticated:?}"
        );
        let introducer = introducer.fingerprint().to_hex();
        for user_id in ["Work <work@example.org>", "Home <home@example.org>"] {
            assert_eq!(
                for_user_id(&authenticated, &introducer, user_id),
                Authentication::Full,
                "{user_id} should authenticate through the introducer's trust signature"
            );
        }
    }

    #[test]
    fn explicit_trust_roots_are_honoured() {
        let (_dir, store) = scratch();
        let outside = generate(&KeyGenRequest::new("Outside <out@example.org>"))
            .unwrap()
            .cert;
        let vouched = generate(&KeyGenRequest::new("Vouched <v@example.org>"))
            .unwrap()
            .cert;
        let vouched_for = |store: &Store| {
            authentication_of(
                store,
                &vouched.fingerprint().to_hex(),
                "Vouched <v@example.org>",
            )
        };
        // Imported, so not a root until the user says so: a secret key
        // generated here would be one already, which is what this test used
        // to use while saying that nothing was a root to begin with.
        store.insert_imported_secret(&outside).unwrap();
        store.insert(&vouched).unwrap();
        assert!(
            store.effective_roots().unwrap().is_empty(),
            "nothing may be a root to begin with, or nothing here is tested"
        );

        let mut request = CertifyRequest::new(
            outside.fingerprint().to_hex(),
            vouched.fingerprint().to_hex(),
        );
        request.user_ids = vec!["Vouched <v@example.org>".to_string()];
        certify(&store, &request).unwrap();
        assert_eq!(vouched_for(&store), Authentication::Unknown);

        store
            .set_trust_root(&outside.fingerprint().to_hex(), true)
            .unwrap();
        assert_eq!(store.trust_roots().unwrap().len(), 1);
        assert_eq!(vouched_for(&store), Authentication::Full);

        store
            .set_trust_root(&outside.fingerprint().to_hex(), false)
            .unwrap();
        assert!(store.trust_roots().unwrap().is_empty());
        assert_eq!(
            vouched_for(&store),
            Authentication::Unknown,
            "a root taken away must stop authenticating what it vouched for"
        );
    }

    #[test]
    fn unsigned_user_id_flood_does_not_affect_authenticated_binding() {
        use sequoia_openpgp::Packet;
        use sequoia_openpgp::packet::UserID;

        let (_dir, store) = scratch();
        let me = generate(&KeyGenRequest::new("Me <me@example.org>"))
            .unwrap()
            .cert;
        let mut packets: Vec<Packet> = Vec::new();
        for i in 0..200 {
            packets.push(Packet::from(UserID::from(format!(
                "Unsigned {i} <u{i}@example.invalid>"
            ))));
        }
        let flooded = me.clone().insert_packets(packets).unwrap().0;
        store.insert_secret(&flooded).unwrap();

        let certs = store.certs().unwrap();
        let roots: Vec<String> = store.effective_roots().unwrap().into_iter().collect();
        let authenticated = authenticate_all(&certs, &roots);

        let fpr = flooded.fingerprint().to_hex();
        assert_eq!(
            for_user_id(&authenticated, &fpr, "Me <me@example.org>"),
            Authentication::Full
        );
        assert_eq!(
            for_user_id(&authenticated, &fpr, "Unsigned 0 <u0@example.invalid>"),
            Authentication::Unknown
        );
    }
}
