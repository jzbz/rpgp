//! Owning a key over time: changing when it expires, and managing the
//! identities bound to it.
//!
//! All three operations here are new self-signatures by the certificate's own
//! primary key. None of them removes anything: OpenPGP has no delete, only
//! newer signatures that supersede older ones and revocations that retract
//! them. A user ID "removed" from a key is a user ID everyone else still has.

use std::time::{Duration, SystemTime};

use sequoia_openpgp::cert::amalgamation::ValidAmalgamation;
use sequoia_openpgp::cert::{SubkeyRevocationBuilder, UserIDRevocationBuilder};
use sequoia_openpgp::packet::key::{PrimaryRole, PublicParts, SubordinateRole};
use sequoia_openpgp::packet::signature::SignatureBuilder;
use sequoia_openpgp::packet::{Key, Signature, UserID};
use sequoia_openpgp::types::{ReasonForRevocation, RevocationStatus, SignatureType};
use sequoia_openpgp::{Cert, Packet};

use crate::error::{Error, Result};
use crate::policy;
use crate::store::Store;

/// Set — or clear — when a certificate expires.
///
/// `None` makes it never expire. The change is a fresh self-signature over the
/// primary key and every valid subkey, so an expiry can be extended after the
/// fact: a key that lapsed last week can be brought back by setting a date in
/// the future.
///
/// A revoked certificate is refused outright; see the guard below for why.
///
/// Every signature this makes is newer than the newest self-signature already
/// on the key. Where that one was made in the current second the call waits
/// for the next, and where it is dated further ahead than a clock that keeps
/// time would put it, the call is refused; see [`crate::signature_time`]. Two
/// changes within the same second used to be dated alike, and the tie was not
/// settled in either one's favour: sequoia orders two self-signatures of one
/// second by comparing their MPIs, which are salted and so effectively random,
/// and does so separately for the direct-key signature, for each user ID's
/// binding and for each subkey's, so the certificate came out an unpredictable
/// mix of the two expiries.
pub fn set_expiry(
    store: &Store,
    fingerprint: &str,
    expires_in: Option<Duration>,
    password: Option<&str>,
) -> Result<Cert> {
    let cert = store.secret_cert(fingerprint)?;
    let merged = store.full_cert_from(&cert)?;

    // Each signature below replaces the newest self-signature on its
    // component, and replaces nothing unless it is newer: a key's expiry is
    // read off its newest binding. One already dated later — an extension made
    // on a machine whose clock ran ahead, or on this one before its clock was
    // stepped back — outranked the new signatures as soon as real time passed
    // it, and the change reported here was undone, silently and for everyone
    // the key had been published to. Every binding below is explicitly dated
    // `when`, after waiting for that moment through [`crate::signature_time`].
    // Ahead of `unlock_primary`, like the refusal below and for the same reasons.
    //
    // Every self-signature on the key counts, not only those of the components
    // re-signed below, which are not known until `valid` is read after the
    // wait. A subkey whose only binding is dated ahead of the clock is not in
    // `valid` yet, and was passed over without a word; by the time the wait is
    // over it is. A revoked component this leaves alone buys nothing by being
    // counted, and costs at most a wait it did not need, or a refusal that is
    // still true about the clock. Measured against `merged`, because
    // `store_both` writes into cert-d as well, where a self-signature that
    // never reached the secret key file would otherwise outrank everything
    // this makes.
    let when = crate::signature_time(
        merged
            .primary_key()
            .self_signatures()
            .chain(merged.userids().flat_map(|ua| ua.self_signatures()))
            .chain(merged.keys().subkeys().flat_map(|ka| ka.self_signatures())),
    )?;

    // The refusal is not merely tidy. Sequoia decides revocation status from
    // the newest of the primary key's self-signatures, and the direct-key
    // signature written below is dated `when`, so on a soft revocation —
    // KeyRetired, which is this app's default, or KeySuperseded — it overrides
    // the revocation and the certificate reads as live again, here and for
    // everyone who refreshes it afterwards. `revoke` opens by saying there is
    // no un-revoke; this is where that stopped being true.
    //
    // Asked of `merged` and not of `cert`, because one's own revocation can
    // reach the public half alone — by import, or by a keyserver refresh — and
    // `secret_cert`, which is the copy changed here, would still look live. The
    // change is still made to `cert`: `store_both` writes back whatever it is
    // handed, and folding cert-d's third-party signatures into the secret key
    // file is not this refusal's business.
    //
    // Evaluated at `Some(when)` rather than `None` so a clock step back during
    // the wait cannot hide a revocation or binding already in force at `when`.
    //
    // Ahead of `unlock_primary`, which is not about prompts — it unlocks with
    // the passphrase it is given and never reaches the agent — but so that a
    // refused change unlocks no secret, and so that the owner of a revoked key
    // is told it is revoked rather than that the passphrase is wrong.
    crate::revoke::refuse_if_revoked_at(&merged, Some(when))?;

    let policy = policy();
    let mut signer = unlock_primary(&cert, password)?;

    // Which components are still standing, and which binding each one is
    // re-issued from, are read off both halves of the store, for the reason
    // the refusal above is: a subkey or an identity retired on the owner's
    // other machine can reach cert-d alone, and the secret key file would
    // still show it live. Every binding below is dated `when`, after that
    // retirement, so a soft one — the app's default — would be overridden and
    // the retired component published back into service. See [`standing`].
    let view = standing(&cert, &merged);
    let valid = view
        .with_policy(&policy, Some(when))
        .map_err(|_| Error::invalid("this certificate is not valid under the standard policy"))?;

    // `SystemTime + Duration` panics on overflow, and this is a public entry
    // point whose signature offers to take any lifetime at all. The GUI only
    // ever passes one, two or five years, so nothing in the app can reach it;
    // a panic is still not an answer to an argument, and the check costs a
    // line. A lifetime that fits here but overruns the four-byte field a key
    // expiry is written into is left to sequoia, which measures it from each
    // key's own creation time and says so.
    let expiration = expires_in
        .map(|d| {
            when.checked_add(d)
                .ok_or_else(|| Error::invalid("that expiry is too far in the future"))
        })
        .transpose()?;

    // The primary key first: a direct-key signature plus one self-signature
    // per live user ID, each explicitly dated `when` with its unhashed area
    // cleared so third-party subpackets appended in transit never ride along.
    let mut signatures = rebind_primary_expiry(&valid, &mut signer, expiration, when)?;

    // Then every subkey, separately. This is not optional and it is not done
    // for us: the primary-key signatures above touch only the primary key's
    // own bindings, and each subkey carries its own expiry in its own binding
    // signature. Keys generated here give primary and subkeys the same
    // lifetime, so without this an extended certificate has a primary key
    // that lives on and signing and encryption subkeys that die on the
    // original date — the user believes they extended it and a month later
    // nobody can encrypt to them.
    //
    // Revoked subkeys are left alone: a new expiry on a revoked key is noise,
    // and for a soft revocation it is worse than noise, since the new binding
    // would override it. Revoked as both halves of the store see it, which is
    // what `valid` was built from.
    for ka in valid.keys().subkeys().revoked(false) {
        let needs_backsig = ka.for_signing() || ka.for_certification() || ka.for_authentication();

        // Not `parts_into_secret` alone: that succeeds on a GnuPG stub as
        // readily as on real key material, which is the whole trouble with
        // stubs. See [`crate::secret::is_usable`].
        let secret = ka
            .key()
            .clone()
            .parts_into_secret()
            .ok()
            .filter(crate::secret::is_usable_key);

        match (needs_backsig, secret) {
            (true, None) => signatures.push(rebind_subkey(
                &mut signer,
                cert.primary_key().key(),
                ka.key(),
                ka.binding_signature(),
                expiration,
                when,
            )?),
            // A secret that is real but will not open — no passphrase, or the
            // wrong one — is still an error rather than a reason to fall back.
            // The user has the key on this machine and typed something wrong,
            // and reusing the old back-sig would hide that.
            (true, Some(secret)) => {
                let mut subkey_signer = crate::secret::keypair(secret, password)?;
                signatures.push(rebind_subkey_with_expiry(
                    &mut signer,
                    Some(&mut subkey_signer),
                    cert.primary_key().key(),
                    ka.key(),
                    ka.binding_signature(),
                    expiration,
                    when,
                )?);
            }
            (false, _) => signatures.push(rebind_subkey_with_expiry(
                &mut signer,
                None,
                cert.primary_key().key(),
                ka.key(),
                ka.binding_signature(),
                expiration,
                when,
            )?),
        }
    }

    store_both(store, &cert, signatures)
}

/// Bind a new identity to a certificate.
///
/// The new binding is copied from the primary user ID's, so the new name
/// carries the key's flags, its expiry and its algorithm preferences rather
/// than nothing at all, and the primary identity does not move — unless it has
/// been retired, in which case the new name takes it over rather than the
/// retirement being quietly undone.
///
/// A name already on the key is refused, unless its owner has retired it: then
/// it is bound again, which is how a retirement is taken back. Any other name
/// has to pass [`crate::keygen::check_user_id`].
///
/// A revoked certificate is refused, as in [`set_expiry`] and for the same
/// reason, and so is one the standard policy cannot evaluate: the key's own
/// account of itself is what this copies, and a certificate that cannot be
/// read has none to copy.
pub fn add_user_id(
    store: &Store,
    fingerprint: &str,
    user_id: &str,
    password: Option<&str>,
) -> Result<Cert> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(Error::invalid("a user ID cannot be empty"));
    }

    let cert = store.secret_cert(fingerprint)?;
    let merged = store.full_cert_from(&cert)?;

    let policy = policy();
    let userid = UserID::from(user_id);

    // A name already on the key is refused rather than bound twice — unless its
    // owner has retired it. Sequoia lets a newer binding supersede a user ID's
    // revocation, whatever reason it gives, so binding the name again is the
    // way back from retiring the wrong one, and it used to be refused with "is
    // already on this key" beside a list that showed the name as revoked,
    // which left no way back inside this app. The new binding supersedes the
    // retirement only if it is newer, which the dating below sees to.
    //
    // Asked of both halves of the store, because that is the list the user is
    // looking at and what the binding is merged into: a retirement that
    // reached cert-d alone still shows as one there, and a name live there is
    // on the key whatever the secret key file says. A name that only renders
    // alike — other bytes, the same text once invalid UTF-8 is replaced — is
    // still refused, retired or not: binding this one beside it would put two
    // rows in the list that read the same.
    if merged
        .userids()
        .filter(|ua| {
            ua.self_signatures().next().is_some()
                && String::from_utf8_lossy(ua.userid().value()) == user_id
        })
        .any(|ua| {
            ua.userid() != &userid
                || !matches!(
                    ua.revocation_status(&policy, None),
                    RevocationStatus::Revoked(_)
                )
        })
    {
        // Unless the name is live only because the secret key file says so:
        // the last attempt to add it wrote the secret file, cert-d then
        // refused the public half, and the dialog stayed open for another try
        // on the strength of [`Error::PublicCertNotUpdated`]. That try met
        // this refusal every time, since `merged` carries the secret half and
        // the binding with it, and "already on this key" was beside a list,
        // read off cert-d, that did not show the name at all. What is left of
        // the add is the second write of [`Store::insert_secret`], so that is
        // what the retry makes: nothing is signed, the secret file is not
        // touched, and a cert-d that refuses again says so as it did the first
        // time.
        //
        // Only for these exact bytes, live in both halves together and not in
        // cert-d's: a look-alike is still refused, and a name retired on the
        // owner's other machine, whose retirement reached cert-d alone, is not
        // live in `merged` and goes on to be bound again below.
        let live = |c: &Cert| {
            c.userids().any(|ua| {
                ua.self_signatures().next().is_some()
                    && ua.userid() == &userid
                    && !matches!(
                        ua.revocation_status(&policy, None),
                        RevocationStatus::Revoked(_)
                    )
            })
        };
        // `lookup` searches subkeys as well and can answer with another
        // certificate, which is no answer about this one's public half.
        let public = store
            .lookup(fingerprint)
            .ok()
            .filter(|public| public.fingerprint() == cert.fingerprint());
        if live(&merged) && !public.as_ref().is_some_and(live) {
            crate::revoke::refuse_if_revoked(&merged)?;
            store.insert_public_half(&cert)?;
            return Ok(cert);
        }
        return Err(Error::invalid(format!("{user_id} is already on this key")));
    }

    // Held to the rules a new key's user IDs are, with one exception: a name
    // the key already carries (with a self-signature), which after the refusal
    // above is one its owner has retired. Binding it again is the way back
    // from retiring the wrong one, and a name made elsewhere under looser
    // rules, as GnuPG's are, has to be able to come back as it was.
    if !merged
        .userids()
        .any(|ua| ua.self_signatures().next().is_some() && ua.userid() == &userid)
    {
        crate::keygen::check_user_id(user_id)?;
    }

    // Both signatures below are dated together, by [`crate::signature_time`],
    // after the key's direct-key signatures and every user ID's bindings and,
    // where the name being added was on the key and retired, after every
    // retirement of it too.
    // A re-issued binding that tied with its predecessor would be settled by
    // comparing the two signatures' MPIs — a coin toss that, lost, leaves the
    // primary user ID unclaimed and moves it to the new name after all — and a
    // binding that tied with a retirement would leave the retirement standing
    // while this reported success.
    //
    // Every binding counts, not only the pinned identity's, and the wait comes
    // before the template and the pin are read rather than after: both are
    // read off whichever binding is in force, and one dated a moment ahead of
    // the clock is not in force until the wait is over. Read before it, an
    // older binding would be copied and re-issued past the newer one, and
    // whatever the newer one said about the key — an expiry extended
    // elsewhere, say — would be undone.
    //
    // Other identities' retirements are left out on purpose. One that could
    // move the date is dated ahead of the clock — made on another machine, and
    // not in force yet — and it is still its owner's decision, which a binding
    // dated past it would undo.
    let when = crate::signature_time(
        merged
            .primary_key()
            .self_signatures()
            .chain(merged.userids().flat_map(|ua| ua.self_signatures()))
            .chain(
                merged
                    .userids()
                    .filter(|ua| ua.userid() == &userid)
                    .flat_map(|ua| ua.self_revocations()),
            ),
    )?;

    // Where the binding over the primary user ID is re-issued below — which is
    // every certificate whose bindings claim no primary identity, the shape
    // most imported keys have — that signature is dated now, and the primary
    // user ID's binding overrides a soft revocation exactly as a direct-key
    // signature does. So naming a retired key would bring it back to life, and
    // the status bar would then invite its owner to publish it. A certificate
    // that already claims its primary identity takes no re-issue, so nothing
    // this writes lands on the primary user ID and the revocation stands; keys
    // generated here are that shape and so happen to be safe, which is
    // precisely the kind of accident not to leave a guarantee resting on. Both
    // shapes are refused.
    //
    // Both halves of the store are asked, and the guard sits after the wait
    // and ahead of `unlock_primary`, for the reasons set out in
    // [`set_expiry`].
    crate::revoke::refuse_if_revoked_at(&merged, Some(when))?;

    // What a certificate says about its own primary key — the key flags, the
    // expiry, the preferred algorithms, the features — lives in the primary
    // user ID's binding signature, with a direct-key signature as the fallback.
    // A bare `SignatureBuilder::new` carries none of it, and on a key whose
    // bindings claim no primary user ID, which is every key GnuPG makes, the
    // new binding is then the newest and becomes the primary one: the key loses
    // its certify and sign flags, loses the expiry its owner set, and is
    // published with neither. Sequoia-based tools, this one included, then
    // refuse to sign or certify with it. Keys generated here escape only
    // because `CertBuilder` flags their first user ID, which is why every test
    // passed.
    //
    // So copy the primary user ID's binding and re-sign it over the new name.
    // That is sequoia's own move when it re-issues a binding — `set_expiry`
    // goes through the same template — and what it copies is exactly what the
    // key claims about itself.
    //
    // Read off both halves of the store, as the refusal above is, and for more
    // than tidiness. The pin below is skipped for a retired identity, and an
    // identity retired on the owner's other machine can reach cert-d alone;
    // read off the secret key file it looked live, was pinned, and was
    // re-issued dated `when`, after its retirement, which brought it back. A
    // binding in force only in cert-d — an expiry extended elsewhere — would
    // likewise lose to a stale template copied out of the secret key file.
    // See [`standing`].
    let (template, pin) = {
        let view = standing(&cert, &merged);
        let valid = view.with_policy(&policy, Some(when)).map_err(|_| {
            Error::invalid("this certificate is not valid under the standard policy")
        })?;
        let primary = valid.primary_userid().ok();
        let template = match &primary {
            Some(primary) => primary.binding_signature().clone(),
            // No user ID the policy accepts, so there is nothing to copy but the
            // direct-key signature. A certificate with neither has nothing to
            // say about its own key and cannot be templated from at all.
            None => valid
                .direct_key_signature()
                .map_err(|_| {
                    Error::invalid(
                        "this certificate carries no self-signature to copy the key's \
                         flags and preferences from",
                    )
                })?
                .clone(),
        };

        // Copying the subpackets is not enough on its own: with identical
        // subpackets the new binding is still the newest, and sequoia ranks a
        // claimed primary user ID above a newer one but has nothing else to go
        // on. So where no binding claims it, re-issue the current primary's own
        // binding with the claim made explicit, and the primary stays where it
        // was. A certificate that already names a primary is left alone.
        //
        // A retired identity is left alone too, and that one is not a nicety.
        // Sequoia settles a user ID's revocation status from the newest binding
        // over it, so a binding dated now overrides a soft revocation —
        // UIDRetired, which is this app's own default — exactly as the
        // direct-key signature in `set_expiry` overrides a soft revocation of
        // the whole certificate. On a key whose identities have all been
        // withdrawn, pinning would put the retired name back in service, claim
        // it as the primary one, and write that to both halves of the store and
        // into whatever is published next. Nothing is lost by skipping it:
        // sequoia ranks a live identity above a revoked one whatever the dates
        // say, so the name just added becomes the primary one, which is the only
        // honest answer when every other name on the key has been withdrawn.
        let pin = primary
            .filter(|primary| !matches!(primary.revocation_status(), RevocationStatus::Revoked(_)))
            .filter(|primary| primary.binding_signature().primary_userid() != Some(true))
            .map(|primary| {
                (
                    primary.userid().clone(),
                    primary.binding_signature().clone(),
                )
            });
        (template, pin)
    };

    let mut signer = unlock_primary(&cert, password)?;

    let mut builder = SignatureBuilder::from(template)
        .set_type(SignatureType::PositiveCertification)
        .set_signature_creation_time(when)?;
    {
        // Nothing in the template's unhashed area is this signature's to carry.
        // That area is covered by no signature, so anyone who handles a
        // certificate can append to it in flight, and `SignatureBuilder` copies
        // the whole of it across — it drops only the creation time and the
        // issuers. Sequoia reads it for the issuers and for an embedded
        // signature, and signing writes the issuers this signature needs into
        // the hashed area, so emptying it loses nothing the new binding is
        // entitled to and keeps a stranger's packets out of a signature this
        // key makes.
        builder.unhashed_area_mut().clear();

        // What the template says about the key is the point of copying it; what
        // it says about the identity it was made over is not the new identity's
        // to inherit — above all the primary-user-ID claim, which would make
        // the certificate name two. This is the list sequoia strips when it
        // templates a direct-key signature out of a user ID binding: the same
        // question, asked of a subject that is not the identity signed over.
        use sequoia_openpgp::packet::signature::subpacket::SubpacketTag::*;
        for tag in [
            PrimaryUserID,
            SignersUserID,
            ExportableCertification,
            Revocable,
            TrustSignature,
            RegularExpression,
            ReasonForRevocation,
            SignatureTarget,
            EmbeddedSignature,
        ] {
            builder.hashed_area_mut().remove_all(tag);
        }
    }
    let binding = builder.sign_userid_binding(&mut signer, cert.primary_key().key(), &userid)?;

    let mut packets = vec![Packet::from(userid), Packet::from(binding)];
    if let Some((primary, binding)) = pin {
        // Re-issued from its own binding, so it keeps the type it had and every
        // hashed subpacket it carried; only the claim and the date are new.
        //
        // Not the unhashed area, though sequoia's own re-issue keeps it. The
        // binding is the one in force across both halves of the store, so it
        // can be cert-d's copy, and `Signature::merge` folds into that copy
        // the unhashed subpackets of every copy an import or a keyserver
        // refresh brought in: anyone who handled the certificate on the way.
        // Keeping the area made this the one place a packet appended in flight
        // was carried into a signature this key makes. Emptying it loses
        // nothing for the reason given for the binding above.
        let mut reissue = SignatureBuilder::from(binding)
            .set_signature_creation_time(when)?
            .set_primary_userid(true)?;
        reissue.unhashed_area_mut().clear();
        packets.push(Packet::from(reissue.sign_userid_binding(
            &mut signer,
            cert.primary_key().key(),
            &primary,
        )?));
    }

    // Commit under the store lock only while the secret key file is still
    // present, so a concurrent delete cannot be resurrected.
    store.update_secret_if_present(fingerprint, true, |secret| {
        Ok(secret.insert_packets(packets)?.0)
    })
}

/// Retract one of a certificate's own identities.
///
/// The user ID stays on the key — it has to, so anyone holding an old copy can
/// see it was withdrawn rather than simply not knowing about it.
///
/// The last live identity cannot be retired this way. Where the standard policy
/// cannot evaluate the certificate at all — a legacy key whose self-signatures
/// are all SHA-1, say — which identities are still standing cannot be answered,
/// and the guard falls back to the cruder count it used to keep, so such a key
/// is left exactly the operation it always had.
pub fn revoke_user_id(
    store: &Store,
    fingerprint: &str,
    user_id: &str,
    message: &str,
    password: Option<&str>,
) -> Result<Cert> {
    let cert = store.secret_cert(fingerprint)?;
    let merged = store.full_cert_from(&cert)?;

    // Exactly one user ID, or none. Taking the first row whose lossy rendering
    // matched retired whichever sorted first — which, since the GUI hides the
    // button on the primary and on already-revoked rows, could be the primary
    // identity the user was not offered the choice of retiring, or a second
    // revocation of one already retired while the row they clicked stayed live
    // and the status bar said it had been revoked. `cert::resolve_user_id`
    // carries the reasoning.
    //
    // Resolved among both halves of the store, because that is the list the
    // user picked from: a name that reached cert-d alone and renders like one
    // in the secret key file is two rows that read the same, and resolving
    // among the secret key file's names alone picked one of them without a
    // word. A name cert-d alone carries is still refused, as it always was:
    // the revocation is written into the secret key file, which has no such
    // name for it to attach to.
    let userid = crate::cert::resolve_user_id(&merged, user_id)?
        .userid()
        .clone();
    if !cert.userids().any(|ua| ua.userid() == &userid) {
        return Err(Error::invalid(format!(
            "{user_id} reached this store only as part of a public certificate, \
             and the secret key has no such user ID to retire"
        )));
    }

    // Which identities are actually standing. The count used to be
    // `cert.userids()`, which is every user ID the certificate carries,
    // including ones revoked years ago and ones with no binding signature at
    // all — sequoia keeps a name anyone appended in flight. A key whose second
    // identity was retired last year therefore passed a guard whose own message
    // promises it will not, and the last live name on the key went with it.
    //
    // The refusal comes only where this would take the last live identity
    // away, so retiring a name already retired now goes through where the old
    // count would sometimes have refused it. That writes a second UIDRetired
    // over a name already withdrawn, which leaves the certificate saying
    // exactly what it said before, and the GUI hides the button on those rows
    // in any case.
    //
    // Standing as both halves of the store judge it, over the names the
    // secret key file carries. An identity retired on the owner's other
    // machine can reach cert-d alone, and counted from the secret key file it
    // was still live, so the last name the key really had left could go. One
    // that cert-d alone carries does not count, as it never did: nothing this
    // app does afterwards re-binds it, so with every name the secret key file
    // has retired, the next expiry change would re-issue no user ID binding,
    // and the primary user ID's old binding, which is where the key's expiry
    // is read first, would keep the old date while the change reported
    // success. See [`standing`].
    let policy = policy();
    let view = standing(&cert, &merged);
    let refuse = match view.with_policy(&policy, None) {
        Ok(valid) => {
            let mut target_is_live = false;
            let mut others_live = 0usize;
            for ua in valid.userids().revoked(false) {
                if ua.userid() == &userid {
                    target_is_live = true;
                } else {
                    others_live += 1;
                }
            }
            target_is_live && others_live == 0
        }
        // Nothing here can read the certificate, so which identities are still
        // standing has no answer and the count above cannot be taken. Falling
        // back to the one this replaces rather than refusing outright: the old
        // count is crude, but a retirement it lets through is one it has always
        // let through, and a legacy key keeps the only way this app offers of
        // retiring an address on it. `set_expiry` refuses such a certificate,
        // but that is a different case — it has to read the key's own account
        // of itself in order to rewrite it, while nothing here does.
        Err(_) => view.userids().count() < 2,
    };
    if refuse {
        return Err(Error::invalid(
            "this is the only user ID; revoking the whole certificate is the honest \
             way to retire it",
        ));
    }

    // A retirement stands only until a newer binding over the same name:
    // sequoia lets any later self-signature on a user ID supersede its
    // revocation. Dated by the clock alone, one that the list showed as
    // revoked went back into service the moment real time passed a binding
    // already dated after it — an expiry extended on a machine whose clock ran
    // ahead, say — here and for everyone the key had been published to. See
    // [`crate::signature_time`].
    //
    // Measured against both halves of the store, because `store_both` writes
    // into cert-d as well, where a binding that arrived by import or refresh,
    // and never reached the secret key file, would otherwise outrank it.
    let when = crate::signature_time(
        merged
            .userids()
            .filter(|ua| ua.userid() == &userid)
            .flat_map(|ua| ua.self_signatures()),
    )?;

    let mut signer = unlock_primary(&cert, password)?;
    let signature = UserIDRevocationBuilder::new()
        .set_signature_creation_time(when)?
        .set_reason_for_revocation(ReasonForRevocation::UIDRetired, message.as_bytes())?
        .build(&mut signer, &cert, &userid, None)?;

    store_both(store, &cert, vec![signature])
}

/// Retract a single subkey, leaving the rest of the certificate intact.
///
/// Useful when one subkey's secret is exposed but the primary key is not: the
/// identity survives and only the compromised part is withdrawn. Which is why
/// the reason is a parameter and not hardcoded: "exposed" is a hard
/// revocation, and a soft one would leave whoever holds the subkey able to keep
/// making signatures that verify.
pub fn revoke_subkey(
    store: &Store,
    fingerprint: &str,
    subkey_fingerprint: &str,
    reason: crate::revoke::Reason,
    message: &str,
    password: Option<&str>,
) -> Result<Cert> {
    let cert = store.secret_cert(fingerprint)?;

    let subkey = cert
        .keys()
        .subkeys()
        .map(|ka| ka.key().clone())
        .find(|key| {
            key.fingerprint()
                .to_hex()
                .eq_ignore_ascii_case(subkey_fingerprint)
        })
        .ok_or_else(|| {
            Error::invalid(format!("{subkey_fingerprint} is not a subkey of this key"))
        })?;

    // A soft revocation of a subkey — Retired, the default, or Superseded —
    // stands only until a newer binding over the same subkey, so one dated by
    // the clock alone lost to a binding already dated later, as the retirement
    // in `revoke_user_id` did, and is dated the same way for the same reasons.
    // A hard one is final whatever is dated after it, so it supersedes nothing
    // and is dated now, as in `revoke::revoke_cert`: a subkey whose secret is
    // exposed is not one to leave unrevoked over a clock.
    let when = if reason.is_hard() {
        SystemTime::now()
    } else {
        let merged = store.full_cert_from(&cert)?;
        crate::signature_time(
            merged
                .keys()
                .subkeys()
                .filter(|ka| ka.key().fingerprint() == subkey.fingerprint())
                .flat_map(|ka| ka.self_signatures()),
        )?
    };

    let mut signer = unlock_primary(&cert, password)?;
    let signature = SubkeyRevocationBuilder::new()
        .set_signature_creation_time(when)?
        .set_reason_for_revocation(reason.to_openpgp(), message.as_bytes())?
        .build(&mut signer, &cert, &subkey, None)?;

    store_both(store, &cert, vec![signature])
}

/// The secret key file's certificate, judged by everything the store holds.
///
/// `merged` is [`Store::full_cert`]: the secret half with cert-d's signatures
/// folded in, so it already carries the secret key material, and whatever it
/// says about a component's revocation or its binding in force is what the
/// list shows and what everyone the key was published to sees. Reading those
/// off `cert` alone missed a subkey or an identity retired on the owner's
/// other machine and met here only as a public certificate — Import, or a
/// keyserver refresh, writes cert-d and never the secret key file — and the
/// lifecycle operations then signed a new binding over it, dated after the
/// retirement, which overrides a soft one.
///
/// Cut back to the components `cert` carries, because the signatures made from
/// this view are written into `cert`, by [`store_both`] or by
/// [`Store::insert_secret`]: a binding over a subkey or a user ID that reached
/// cert-d alone has nothing in the secret key file to attach to, and folding
/// cert-d's components into that file is a separate question from this one.
/// Such a component is left alone, as it always was.
fn standing(cert: &Cert, merged: &Cert) -> Cert {
    merged
        .clone()
        .retain_userids(|ua| cert.userids().any(|own| own.userid() == ua.userid()))
        .retain_user_attributes(|ua| {
            cert.user_attributes()
                .any(|own| own.user_attribute() == ua.user_attribute())
        })
        .retain_subkeys(|ka| {
            cert.keys()
                .subkeys()
                .any(|own| own.key().fingerprint() == ka.key().fingerprint())
        })
}

/// Merge new self-signatures into both halves of the store under the store
/// lock, failing with [`Error::NoSecretKey`] if the secret key was deleted
/// concurrently rather than resurrecting it.
fn store_both(store: &Store, cert: &Cert, signatures: Vec<Signature>) -> Result<Cert> {
    let fingerprint = cert.fingerprint().to_hex();
    store.update_secret_if_present(&fingerprint, true, |secret| {
        Ok(secret.insert_packets(signatures)?.0)
    })
}

/// Re-issue the primary key's direct-key signature and every live user ID's
/// binding with a new expiry, explicitly dated `when` and with every unhashed
/// subpacket cleared so third-party packets appended in transit never ride
/// along into new self-signatures.
fn rebind_primary_expiry(
    valid: &sequoia_openpgp::cert::ValidCert<'_>,
    signer: &mut (dyn sequoia_openpgp::crypto::Signer + Send + Sync),
    expiration: Option<SystemTime>,
    when: SystemTime,
) -> Result<Vec<Signature>> {
    use sequoia_openpgp::packet::signature::subpacket::SubpacketTag;

    let primary = valid.primary_key().key();
    let validity = expiration
        .map(|expires| expires.duration_since(primary.creation_time()))
        .transpose()
        .map_err(|_| {
            Error::invalid(format!(
                "that expiry is earlier than primary key {} was created",
                primary.fingerprint().to_hex()
            ))
        })?;

    let mut sigs = Vec::new();

    // Direct-key signature, templated from the existing direct-key signature or
    // from the primary binding signature (stripping non-direct-key subpackets,
    // matching Sequoia's `set_validity_period_as_of`).
    let mut direct = match valid.direct_key_signature() {
        Ok(sig) => SignatureBuilder::from(sig.clone()),
        Err(_) => {
            let mut template =
                SignatureBuilder::from(valid.primary_key().binding_signature().clone())
                    .set_type(SignatureType::DirectKey);
            let ha = template.hashed_area_mut();
            for tag in [
                SubpacketTag::ExportableCertification,
                SubpacketTag::Revocable,
                SubpacketTag::TrustSignature,
                SubpacketTag::RegularExpression,
                SubpacketTag::PrimaryUserID,
                SubpacketTag::SignersUserID,
                SubpacketTag::ReasonForRevocation,
                SubpacketTag::SignatureTarget,
                SubpacketTag::EmbeddedSignature,
            ] {
                ha.remove_all(tag);
            }
            template
        }
    }
    .set_signature_creation_time(when)?
    .set_key_validity_period(validity)?;
    direct
        .hashed_area_mut()
        .remove_all(SubpacketTag::PrimaryUserID);
    direct.unhashed_area_mut().clear();
    sigs.push(direct.sign_direct_key(signer, None)?);

    // Binding signature for every non-revoked user ID, preserving which one is
    // primary.
    let primary_uid = valid.primary_userid().ok().map(|u| u.userid().clone());
    for ua in valid.userids().revoked(false) {
        let mut builder = SignatureBuilder::from(ua.binding_signature().clone())
            .set_signature_creation_time(when)?
            .set_key_validity_period(validity)?
            .set_primary_userid(primary_uid.as_ref() == Some(ua.userid()))?;
        builder.unhashed_area_mut().clear();
        sigs.push(builder.sign_userid_binding(signer, primary, ua.userid())?);
    }

    Ok(sigs)
}

/// Re-issue a subkey's binding with a new expiry dated `when`, clearing its
/// unhashed area and (when `subkey_signer` is provided) attaching a fresh
/// primary-key binding back-signature dated `when`.
fn rebind_subkey_with_expiry(
    signer: &mut (dyn sequoia_openpgp::crypto::Signer + Send + Sync),
    subkey_signer: Option<&mut (dyn sequoia_openpgp::crypto::Signer + Send + Sync)>,
    primary: &Key<PublicParts, PrimaryRole>,
    subkey: &Key<PublicParts, SubordinateRole>,
    binding: &Signature,
    expiration: Option<SystemTime>,
    when: SystemTime,
) -> Result<Signature> {
    let validity = expiration
        .map(|expires| expires.duration_since(subkey.creation_time()))
        .transpose()
        .map_err(|_| {
            Error::invalid(format!(
                "that expiry is earlier than subkey {} was created",
                subkey.fingerprint().to_hex()
            ))
        })?;

    let mut builder = SignatureBuilder::from(binding.clone())
        .set_signature_creation_time(when)?
        .set_key_validity_period(validity)?;
    builder.unhashed_area_mut().clear();

    if let Some(subkey_signer) = subkey_signer {
        let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
            .set_signature_creation_time(when)?
            .set_hash_algo(binding.hash_algo())
            .sign_primary_key_binding(subkey_signer, primary, subkey)?;
        builder = builder.set_embedded_signature(backsig)?;
    }

    Ok(builder.sign_subkey_binding(signer, primary, subkey)?)
}

/// Re-issue a subkey's binding with a new expiry, using the primary key alone
/// (for signing/certifying/auth subkeys whose secret half is absent or a
/// GnuPG stub).
///
/// The unhashed area is cleared except for verified embedded back-signature
/// subpackets (which GnuPG places in the unhashed area), preventing third-party
/// unhashed subpackets appended in transit from riding along into the new
/// binding. Dated `when`, the time [`set_expiry`] waited for.
fn rebind_subkey(
    signer: &mut (dyn sequoia_openpgp::crypto::Signer + Send + Sync),
    primary: &Key<PublicParts, PrimaryRole>,
    subkey: &Key<PublicParts, SubordinateRole>,
    binding: &Signature,
    expiration: Option<SystemTime>,
    when: SystemTime,
) -> Result<Signature> {
    // A key expiry is stored as a lifetime counted from that key's own
    // creation, which is why this is per subkey rather than one figure for the
    // certificate. An imported subkey can predate the primary, or carry a
    // creation time in the future, so the subtraction is fallible.
    let validity = expiration
        .map(|expires| expires.duration_since(subkey.creation_time()))
        .transpose()
        .map_err(|_| {
            Error::invalid(format!(
                "that expiry is earlier than subkey {} was created",
                subkey.fingerprint().to_hex()
            ))
        })?;

    use sequoia_openpgp::packet::signature::subpacket::{SubpacketTag, SubpacketValue};

    let mut builder = SignatureBuilder::from(binding.clone())
        .set_signature_creation_time(when)?
        .set_key_validity_period(validity)?;
    // Preserve only verified embedded back-signature subpacket(s) from the
    // unhashed area (which GnuPG places there) rather than copying arbitrary
    // third-party unhashed subpackets appended in transit.
    let verified_backsigs: Vec<_> = binding
        .unhashed_area()
        .subpackets(SubpacketTag::EmbeddedSignature)
        .filter(|sp| {
            matches!(
                sp.value(),
                SubpacketValue::EmbeddedSignature(backsig)
                    if backsig.verify_primary_key_binding(primary, subkey).is_ok()
            )
        })
        .cloned()
        .collect();
    builder.unhashed_area_mut().clear();
    for sp in verified_backsigs {
        builder.unhashed_area_mut().add(sp)?;
    }

    Ok(builder.sign_subkey_binding(signer, primary, subkey)?)
}

fn unlock_primary(
    cert: &Cert,
    password: Option<&str>,
) -> Result<Box<dyn sequoia_openpgp::crypto::Signer + Send + Sync>> {
    let key = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .map_err(|_| Error::NoSecretKey(cert.fingerprint().to_hex()))?;

    // `gpg --export-secret-subkeys` — how a keyring whose primary is kept
    // offline is moved — puts a stub where the primary's secret belongs, and a
    // stub passes every test for secret key material sequoia applies: the call
    // above succeeds, the store files the certificate with the secret keys,
    // and the GUI offers its owner all of these operations. Saying so here is
    // the whole of the fix, because none of them can be done without the
    // primary. Left to `secret::unlock` the answer was a passphrase prompt the
    // key has no passphrase for, and then, for anyone who typed one anyway, a
    // malformed-packet error from the S2K that reads like a corrupt file.
    if !crate::secret::is_usable(key.secret()) {
        return Err(Error::invalid(
            "this key's primary secret is a GnuPG stub: the primary key itself is \
             offline or on a smartcard",
        ));
    }

    crate::secret::signer(key, password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Validity;
    use crate::keygen::{KeyGenRequest, generate};
    use crate::revoke::Reason;
    use crate::{CertSummary, cert};

    fn scratch() -> (tempfile::TempDir, Store, Cert) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let cert = generate(&KeyGenRequest::new("Alice <alice@example.org>"))
            .unwrap()
            .cert;
        store.insert_secret(&cert).unwrap();
        (dir, store, cert)
    }

    /// `revoke` opens by saying there is no un-revoke, and this is where that
    /// stopped being true. Sequoia settles a certificate's revocation status
    /// from the newest of the primary key's self-signatures, so the direct-key
    /// signature this writes, dated now, supersedes a soft revocation. The
    /// status bar then said "Expiry updated. Publish the key again so others see
    /// it." over a certificate that had just come back to life — and publishing
    /// it is what brings correspondents back to a key its owner retired.
    #[test]
    fn refuses_to_change_the_expiry_of_a_revoked_certificate() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let before = CertSummary::from_cert(&cert).expires;

        // Retired is the default and is soft, which is the case that undid the
        // revocation; a hard one survived a new self-signature by itself.
        let mut request = crate::revoke::RevokeRequest::new(&fingerprint);
        request.reason = Reason::Retired;
        crate::revoke::revoke_cert(&store, &request).unwrap();

        // A self-signature only supersedes one made strictly earlier and the
        // timestamps are whole seconds, so without this wait the revocation
        // would survive on a tie rather than on the guard, and the assertions
        // below would hold whether or not the guard exists.
        std::thread::sleep(Duration::from_millis(1100));

        let ten_years = Duration::from_secs(10 * 365 * 24 * 60 * 60);
        // Mapped to `()` before `expect_err` so that a broken guard reports the
        // assertion rather than `Debug`-printing the whole certificate over it.
        let refused = set_expiry(&store, &fingerprint, Some(ten_years), None)
            .map(|_| ())
            .expect_err("changed the expiry of a revoked certificate");
        let message = refused.to_string();
        assert!(
            message.contains("Alice <alice@example.org>") && message.contains("revoked"),
            "the refusal must say whose key and why: {message}"
        );

        // Both halves of the store still say revoked, and the expiry is where
        // it was.
        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.secret_cert(&fingerprint).unwrap(),
        ] {
            let summary = CertSummary::from_cert(&reloaded);
            assert_eq!(summary.validity, Validity::Revoked);
            assert_eq!(summary.expires, before);
        }
    }

    /// The same guard for the same reason, over the two certificate shapes that
    /// answer the question differently.
    ///
    /// Sequoia settles a certificate's revocation status from the newest
    /// self-signature on the *primary user ID*, so whether adding a name
    /// supersedes a soft revocation turns on whether this puts a signature
    /// there. A key generated here flags its first user ID, so that binding
    /// already claims the primary identity, no re-issue is taken, and nothing
    /// at all reaches the primary user ID: that shape is safe by accident. A
    /// certificate whose bindings carry no such subpacket, which is how a fair
    /// number of imported keys look, has its primary user ID re-signed so that
    /// the primary does not move, and that re-signature is dated now. With the
    /// guard removed the second half of this test reads `Valid` again after the
    /// call, which is the harm — a key retired with the default reason back in
    /// service, and the app suggesting it be published. Both halves are
    /// refused, because the difference between them is an accident of how the
    /// certificate was made and not something a guarantee should rest on.
    #[test]
    fn refuses_to_add_a_user_id_to_a_revoked_certificate() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        crate::revoke::revoke_cert(&store, &crate::revoke::RevokeRequest::new(&fingerprint))
            .unwrap();

        let refused = add_user_id(&store, &fingerprint, "Alice <alice@newjob.example>", None)
            .map(|_| ())
            .expect_err("bound a new name to a revoked certificate");
        let message = refused.to_string();
        assert!(
            message.contains("Alice <alice@example.org>") && message.contains("revoked"),
            "the refusal must say whose key and why: {message}"
        );

        let reloaded = store.secret_cert(&fingerprint).unwrap();
        assert_eq!(
            CertSummary::from_cert(&reloaded).validity,
            Validity::Revoked
        );
        assert!(
            !reloaded
                .userids()
                .any(|ua| String::from_utf8_lossy(ua.userid().value())
                    == "Alice <alice@newjob.example>"),
            "a refused change must not reach the store"
        );

        // Now the shape that un-revokes. Re-bind the existing user ID with a
        // signature carrying no primary-user-ID subpacket, so the certificate
        // looks like one that came in through Import rather than one this app
        // generated.
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let secret = store.secret_cert(&fingerprint).unwrap();
        let userid = secret.userids().next().unwrap().userid().clone();
        let mut signer = unlock_primary(&secret, None).unwrap();

        // A self-signature supersedes one made strictly earlier and the
        // timestamps are whole seconds, so each of these waits is what makes
        // the next signature count rather than tie. Without them the shape
        // under test is never actually built and the revocation would survive
        // on a tie rather than on the guard.
        std::thread::sleep(Duration::from_millis(1100));
        let unflagged = SignatureBuilder::new(SignatureType::PositiveCertification)
            .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
            .unwrap();
        let reshaped = secret
            .insert_packets(vec![Packet::from(unflagged)])
            .unwrap()
            .0;
        store.insert_secret(&reshaped).unwrap();

        let policy = policy();
        let reshaped = store.lookup(&fingerprint).unwrap();
        assert!(
            reshaped
                .with_policy(&policy, None)
                .unwrap()
                .primary_userid()
                .unwrap()
                .binding_signature()
                .primary_userid()
                .is_none(),
            "the point of this half is a binding with no primary-user-ID subpacket"
        );

        crate::revoke::revoke_cert(&store, &crate::revoke::RevokeRequest::new(&fingerprint))
            .unwrap();
        std::thread::sleep(Duration::from_millis(1100));

        add_user_id(&store, &fingerprint, "Alice <alice@newjob.example>", None)
            .map(|_| ())
            .expect_err("brought a revoked certificate back by naming it again");
        assert_eq!(
            CertSummary::from_cert(&store.lookup(&fingerprint).unwrap()).validity,
            Validity::Revoked,
            "the certificate must not come back to life"
        );
    }

    /// Both refusals again, over a revocation that is only half in the store.
    ///
    /// `Store::insert` writes cert-d and never the secret key file, so one's
    /// own revocation can arrive on the public half alone — Import of a copy
    /// that was published before it was retracted, or a keyserver refresh —
    /// and `secret_cert`, which is the copy these two operations read and
    /// write, still looks live. Asking that copy alone leaves the un-revoke
    /// open in the one configuration where the user can watch it happen: the
    /// list and the details pane read cert-d and say `revoked`, the dialogs
    /// gate on ownership rather than on validity, and the status bar then
    /// invites the owner to publish what it just brought back.
    ///
    /// Retired, because it is the default and it is soft: a hard revocation
    /// survives a later self-signature by itself, so it would prove nothing
    /// here.
    #[test]
    fn refuses_a_lifecycle_change_when_the_revocation_reached_only_cert_d() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let before = CertSummary::from_cert(&cert).expires;

        // Revoked where the key also lives — the owner's other machine — and
        // met here as a public certificate, which is all `insert` ever writes.
        let elsewhere_dir = tempfile::tempdir().unwrap();
        let elsewhere = Store::open(
            elsewhere_dir.path().join("certs.d"),
            elsewhere_dir.path().join("secrets"),
        )
        .unwrap();
        elsewhere.insert_secret(&cert).unwrap();
        let mut request = crate::revoke::RevokeRequest::new(&fingerprint);
        request.reason = Reason::Retired;
        crate::revoke::revoke_cert(&elsewhere, &request).unwrap();
        store
            .insert(&elsewhere.lookup(&fingerprint).unwrap())
            .unwrap();

        assert_eq!(
            CertSummary::from_cert(&store.secret_cert(&fingerprint).unwrap()).validity,
            Validity::Valid,
            "the secret half not knowing is the premise of this test"
        );

        // As in the expiry test above: a self-signature supersedes one made
        // strictly earlier and the timestamps are whole seconds, so without
        // this wait the revocation would survive a missing guard on a tie.
        std::thread::sleep(Duration::from_millis(1100));

        let ten_years = Duration::from_secs(10 * 365 * 24 * 60 * 60);
        let refused = set_expiry(&store, &fingerprint, Some(ten_years), None)
            .map(|_| ())
            .expect_err("changed the expiry of a key whose revocation was in cert-d");
        assert!(
            refused.to_string().contains("revoked"),
            "the refusal must say why: {refused}"
        );

        let refused = add_user_id(&store, &fingerprint, "Alice <alice@newjob.example>", None)
            .map(|_| ())
            .expect_err("named a key whose revocation was in cert-d");
        assert!(
            refused.to_string().contains("revoked"),
            "the refusal must say why: {refused}"
        );

        let public = store.lookup(&fingerprint).unwrap();
        assert_eq!(
            CertSummary::from_cert(&public).validity,
            Validity::Revoked,
            "the certificate must not come back to life"
        );
        assert_eq!(
            CertSummary::from_cert(&public).expires,
            before,
            "and a refused change must not reach the store"
        );
    }

    /// Soft retirements of `secret`'s components, signed as the owner's other
    /// machine would and handed to `store` as a public certificate, which is
    /// all Import or a refresh ever writes: cert-d learns of them and the
    /// secret key file never does. Returns the newest retirement's date.
    fn retire_in_cert_d_only(
        store: &Store,
        secret: &Cert,
        subkey: Option<&Key<PublicParts, SubordinateRole>>,
        userid: Option<&UserID>,
    ) -> SystemTime {
        let mut signer = unlock_primary(secret, None).unwrap();
        let mut retirements = Vec::new();
        if let Some(subkey) = subkey {
            retirements.push(
                SubkeyRevocationBuilder::new()
                    .set_reason_for_revocation(ReasonForRevocation::KeyRetired, b"")
                    .unwrap()
                    .build(&mut signer, secret, subkey, None)
                    .unwrap(),
            );
        }
        if let Some(userid) = userid {
            retirements.push(
                UserIDRevocationBuilder::new()
                    .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"left the job")
                    .unwrap()
                    .build(&mut signer, secret, userid, None)
                    .unwrap(),
            );
        }
        let retired_at = retirements
            .iter()
            .filter_map(|sig| sig.signature_creation_time())
            .max()
            .unwrap();
        store
            .insert(
                &secret
                    .clone()
                    .insert_packets(retirements)
                    .unwrap()
                    .0
                    .strip_secret_key_material(),
            )
            .unwrap();
        retired_at
    }

    /// No self-signature over `userid` or `subkey` on `cert` is dated after
    /// `retired_at`.
    fn nothing_signed_over_since(
        cert: &Cert,
        subkey: Option<&Key<PublicParts, SubordinateRole>>,
        userid: Option<&UserID>,
        retired_at: SystemTime,
    ) -> bool {
        let subkey_sigs = cert
            .keys()
            .subkeys()
            .filter(|ka| subkey.is_some_and(|k| k.fingerprint() == ka.key().fingerprint()))
            .flat_map(|ka| ka.self_signatures().cloned().collect::<Vec<_>>());
        let userid_sigs = cert
            .userids()
            .filter(|ua| userid == Some(ua.userid()))
            .flat_map(|ua| ua.self_signatures().cloned().collect::<Vec<_>>());
        subkey_sigs
            .chain(userid_sigs)
            .all(|sig| sig.signature_creation_time() <= Some(retired_at))
    }

    /// A subkey and an identity retired on the owner's other machine, and met
    /// here only in cert-d, stay retired through a new expiry.
    ///
    /// `set_expiry` writes a fresh binding over every subkey and every
    /// identity it takes to be standing, dated after everything already on the
    /// key, and sequoia lets a binding newer than a soft revocation override
    /// it. Which ones were standing used to be read off the secret key file,
    /// which an import never reaches, so both came back into service and were
    /// written into cert-d, ready to be published. The refusal for a revoked
    /// certificate already asked both halves; the components did not.
    #[test]
    fn a_new_expiry_does_not_revive_what_was_retired_only_in_cert_d() {
        const WORK: &str = "Alice <alice@work.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();
        let before = CertSummary::from_cert(&cert).expires;
        add_user_id(&store, &fingerprint, WORK, None).unwrap();

        let secret = store.secret_cert(&fingerprint).unwrap();
        let work = UserID::from(WORK);
        let subkeys: Vec<Key<PublicParts, SubordinateRole>> =
            secret.keys().subkeys().map(|ka| ka.key().clone()).collect();
        assert!(
            subkeys.len() > 1,
            "the test key should have several subkeys"
        );
        let retired = &subkeys[0];

        // A retirement tying with the binding it retracts still stands, but
        // the wait keeps the premise from resting on that.
        std::thread::sleep(Duration::from_millis(1100));
        let retired_at = retire_in_cert_d_only(&store, &secret, Some(retired), Some(&work));

        let subkey_revoked = |cert: &Cert| {
            cert.keys()
                .subkeys()
                .find(|ka| ka.key().fingerprint() == retired.fingerprint())
                .is_some_and(|ka| {
                    matches!(
                        ka.bundle().revocation_status(&policy, None),
                        RevocationStatus::Revoked(_)
                    )
                })
        };
        let work_revoked = |cert: &Cert| {
            cert.userids()
                .find(|ua| ua.userid() == &work)
                .is_some_and(|ua| {
                    matches!(
                        ua.revocation_status(&policy, None),
                        RevocationStatus::Revoked(_)
                    )
                })
        };
        let unaware = store.secret_cert(&fingerprint).unwrap();
        assert!(
            !subkey_revoked(&unaware) && !work_revoked(&unaware),
            "the secret half not knowing is the premise of this test"
        );

        // Without this the new bindings could tie with the retirements, and
        // they would survive a missing fix on the tie.
        std::thread::sleep(Duration::from_millis(1100));
        let ten_years = Duration::from_secs(10 * 365 * 24 * 60 * 60);
        set_expiry(&store, &fingerprint, Some(ten_years), None).unwrap();

        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.full_cert(&fingerprint).unwrap(),
        ] {
            assert!(
                subkey_revoked(&reloaded),
                "a new expiry brought back a subkey retired elsewhere"
            );
            assert!(
                work_revoked(&reloaded),
                "a new expiry brought back an identity retired elsewhere"
            );
            assert_ne!(
                CertSummary::from_cert(&reloaded).expires,
                before,
                "the rest of the key still takes the new expiry"
            );
            assert!(
                !nothing_signed_over_since(&reloaded, Some(&subkeys[1]), None, retired_at),
                "a subkey still standing is re-dated as before"
            );
        }
        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.full_cert(&fingerprint).unwrap(),
            store.secret_cert(&fingerprint).unwrap(),
        ] {
            assert!(
                nothing_signed_over_since(&reloaded, Some(retired), Some(&work), retired_at),
                "no binding may be written over a component its owner has retired"
            );
        }
    }

    /// The same over `add_user_id`, on the shape that re-issues the primary
    /// identity's binding: a key whose bindings claim no primary user ID, as
    /// GnuPG's do. The re-issue is skipped for a retired identity, which
    /// `adding_a_user_id_does_not_bring_a_retired_identity_back` covers, but
    /// "retired" was read off the secret key file. A retirement that reached
    /// cert-d alone left the name looking live there, so it was pinned,
    /// re-signed after its retirement and put back in service as the primary
    /// identity.
    #[test]
    fn adding_a_user_id_does_not_revive_an_identity_retired_only_in_cert_d() {
        const NEW: &str = "Alice <alice@newjob.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();

        // The wait is what makes this binding the active one rather than a tie
        // with the one keygen made.
        std::thread::sleep(Duration::from_millis(1100));
        let secret = store.secret_cert(&fingerprint).unwrap();
        let userid = secret.userids().next().unwrap().userid().clone();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let unflagged = SignatureBuilder::new(SignatureType::PositiveCertification)
            .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
            .unwrap();
        let reshaped = secret
            .insert_packets(vec![Packet::from(unflagged)])
            .unwrap()
            .0;
        store.insert_secret(&reshaped).unwrap();

        let retired_at = retire_in_cert_d_only(&store, &reshaped, None, Some(&userid));
        let revoked = |cert: &Cert| {
            cert.userids()
                .find(|ua| ua.userid() == &userid)
                .is_some_and(|ua| {
                    matches!(
                        ua.revocation_status(&policy, None),
                        RevocationStatus::Revoked(_)
                    )
                })
        };
        assert!(
            !revoked(&store.secret_cert(&fingerprint).unwrap())
                && revoked(&store.lookup(&fingerprint).unwrap()),
            "a retirement in cert-d alone is the premise of this test"
        );

        // A binding written in the same second as the retirement ties with it
        // and the retirement stands, fix or no fix.
        std::thread::sleep(Duration::from_millis(1100));
        add_user_id(&store, &fingerprint, NEW, None).unwrap();

        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.full_cert(&fingerprint).unwrap(),
        ] {
            assert!(
                revoked(&reloaded),
                "an identity retired elsewhere came back"
            );
            let ids = cert::user_ids(&reloaded);
            assert!(
                ids.iter()
                    .any(|u| u.text == NEW && u.is_primary && !u.revoked),
                "the name just added is the only one standing, so it is the primary one"
            );
        }
        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.full_cert(&fingerprint).unwrap(),
            store.secret_cert(&fingerprint).unwrap(),
        ] {
            assert!(
                nothing_signed_over_since(&reloaded, None, Some(&userid), retired_at),
                "no binding may be written over an identity its owner has retired"
            );
        }
    }

    /// And the last-live-identity guard in `revoke_user_id`, which counted
    /// what was standing in the secret key file. With the second identity
    /// retired elsewhere and the retirement in cert-d alone, the count found
    /// two live names where the key everyone else holds has one, and retiring
    /// that one left the key with none.
    #[test]
    fn the_last_live_user_id_counts_a_retirement_that_reached_only_cert_d() {
        const WORK: &str = "Alice <alice@work.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        add_user_id(&store, &fingerprint, WORK, None).unwrap();

        std::thread::sleep(Duration::from_millis(1100));
        let secret = store.secret_cert(&fingerprint).unwrap();
        retire_in_cert_d_only(&store, &secret, None, Some(&UserID::from(WORK)));

        let refused = revoke_user_id(&store, &fingerprint, "Alice <alice@example.org>", "", None)
            .map(|_| ())
            .expect_err("retired the only identity the key had left");
        assert!(
            refused.to_string().contains("only user ID"),
            "the refusal must say why: {refused}"
        );
        let ids = cert::user_ids(&store.lookup(&fingerprint).unwrap());
        assert!(
            ids.iter()
                .any(|u| u.text == "Alice <alice@example.org>" && !u.revoked),
            "a refused revocation must not reach the store"
        );
    }

    /// But an identity cert-d alone carries does not count towards the guard,
    /// and cannot be retired here.
    ///
    /// Bound and live on the key everyone else holds, it still reads like a
    /// second name, but nothing this app does afterwards re-binds it: retiring
    /// the secret key file's last name would leave the next expiry change
    /// with no user ID binding to re-issue, and the key's expiry, read first
    /// off the primary user ID's binding, keeping the old date. Retiring it is
    /// refused because the revocation is written into the secret key file,
    /// which has no such name to attach it to.
    #[test]
    fn an_identity_only_cert_d_carries_is_not_counted_or_retired() {
        const WORK: &str = "Alice <alice@work.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        let secret = store.secret_cert(&fingerprint).unwrap();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let work = UserID::from(WORK);
        let binding = work
            .bind(
                &mut signer,
                &secret,
                SignatureBuilder::new(SignatureType::PositiveCertification),
            )
            .unwrap();
        store
            .insert(
                &secret
                    .clone()
                    .insert_packets(vec![Packet::from(work), Packet::from(binding)])
                    .unwrap()
                    .0
                    .strip_secret_key_material(),
            )
            .unwrap();
        assert!(
            cert::user_ids(&store.lookup(&fingerprint).unwrap())
                .iter()
                .any(|u| u.text == WORK && !u.revoked),
            "cert-d must carry the second identity, or nothing here is tested"
        );
        assert!(
            !store
                .secret_cert(&fingerprint)
                .unwrap()
                .userids()
                .any(|ua| ua.userid().value() == WORK.as_bytes()),
            "the secret key file must not, or nothing here is tested"
        );

        let refused = revoke_user_id(&store, &fingerprint, "Alice <alice@example.org>", "", None)
            .map(|_| ())
            .expect_err("retired the secret key file's only identity");
        assert!(
            refused.to_string().contains("only user ID"),
            "the refusal must say why: {refused}"
        );

        let refused = revoke_user_id(&store, &fingerprint, WORK, "", None)
            .map(|_| ())
            .expect_err("retired a name the secret key file does not have");
        assert!(
            refused
                .to_string()
                .contains("only as part of a public certificate"),
            "the refusal must say why: {refused}"
        );
    }

    #[test]
    fn extends_and_clears_expiry() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let original = CertSummary::from_cert(&cert).expires.unwrap();

        let ten_years = Duration::from_secs(10 * 365 * 24 * 60 * 60);
        let updated = set_expiry(&store, &fingerprint, Some(ten_years), None).unwrap();
        let extended = CertSummary::from_cert(&updated).expires.unwrap();
        assert!(extended > original, "expiry should have moved outwards");

        // No wait between the two. Signature times are whole seconds, and two
        // calls this close used to land in the same one and tie on every
        // component; sequoia settles each tie separately, by comparing the
        // signatures' salted MPIs, so the key came out a random mix of both
        // expiries. The second call now waits for the next second by itself —
        // see the note on `set_expiry`.
        let updated = set_expiry(&store, &fingerprint, None, None).unwrap();
        assert!(CertSummary::from_cert(&updated).expires.is_none());

        // Both halves of the store must agree, or a reload undoes it.
        assert!(
            CertSummary::from_cert(&store.lookup(&fingerprint).unwrap())
                .expires
                .is_none()
        );
        assert!(
            CertSummary::from_cert(&store.secret_cert(&fingerprint).unwrap())
                .expires
                .is_none()
        );
    }

    /// Every self-signature `set_expiry` replaces, re-issued dated `when`, with
    /// the key and each subkey expiring at `expires`: what `set_expiry` leaves
    /// on a key when it runs on a machine whose clock is ahead of this one.
    fn reissued(secret: &Cert, when: SystemTime, expires: SystemTime) -> Vec<Signature> {
        let policy = policy();
        let valid = secret.with_policy(&policy, None).unwrap();
        let primary = secret.primary_key().key();
        let lifetime = expires.duration_since(primary.creation_time()).unwrap();
        let mut signer = unlock_primary(secret, None).unwrap();

        let mut signatures = vec![
            SignatureBuilder::from(valid.direct_key_signature().unwrap().clone())
                .set_signature_creation_time(when)
                .unwrap()
                .set_key_validity_period(lifetime)
                .unwrap()
                .sign_direct_key(&mut signer, primary)
                .unwrap(),
        ];
        for ua in valid.userids() {
            signatures.push(
                SignatureBuilder::from(ua.binding_signature().clone())
                    .set_signature_creation_time(when)
                    .unwrap()
                    .set_key_validity_period(lifetime)
                    .unwrap()
                    .sign_userid_binding(&mut signer, primary, ua.userid())
                    .unwrap(),
            );
        }
        for ka in valid.keys().subkeys() {
            signatures.push(
                rebind_subkey(
                    &mut signer,
                    primary,
                    ka.key(),
                    ka.binding_signature(),
                    Some(expires),
                    when,
                )
                .unwrap(),
            );
        }
        signatures
    }

    /// Each signature `set_expiry` writes supersedes only an older one, and the
    /// clock alone used to date them. A key already carrying self-signatures
    /// dated later — an extension made on a machine whose clock runs ahead —
    /// kept those as its newest, and once real time passed them theirs was the
    /// expiry everyone saw, while the status bar said the expiry was updated
    /// and the pane showed the new date.
    ///
    /// The later ones reach this store as a public certificate, which is how a
    /// keyserver refresh brings them: in cert-d and not in the secret key file
    /// the new signatures are made from, so the date has to come from both.
    #[test]
    fn a_new_expiry_outranks_self_signatures_dated_ahead_of_the_clock() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let day = Duration::from_secs(24 * 60 * 60);

        let secret = store.secret_cert(&fingerprint).unwrap();
        let planted = reissued(
            &secret,
            SystemTime::now() + Duration::from_secs(2),
            SystemTime::now() + 60 * day,
        );
        let ahead = planted
            .iter()
            .filter_map(|sig| sig.signature_creation_time())
            .max()
            .unwrap();
        store
            .insert(&secret.insert_packets(planted).unwrap().0)
            .unwrap();

        set_expiry(&store, &fingerprint, Some(730 * day), None).unwrap();

        // Read as of a minute past the planted signatures, when they would have
        // taken over.
        let later = ahead + Duration::from_secs(60);
        let policy = policy();
        let reloaded = store.lookup(&fingerprint).unwrap();
        let expiries: Vec<Option<SystemTime>> = reloaded
            .with_policy(&policy, later)
            .unwrap()
            .keys()
            .map(|ka| ka.key_expiration_time())
            .collect();
        let a_year_on = SystemTime::now() + 365 * day;
        assert_eq!(
            expiries.len(),
            cert.keys().count(),
            "the primary key and every subkey"
        );
        assert!(
            expiries.iter().all(|e| e.is_some_and(|e| e > a_year_on)),
            "a self-signature dated ahead of the clock took the expiry back: {expiries:?}"
        );
    }

    /// The refusal of a revoked key is asked once the wait for the newest
    /// self-signature is over. A soft revocation dated a moment ahead of the
    /// clock is not in force before then, and a binding in the same second as
    /// it leaves it standing; asked before the wait, the refusal let the change
    /// through, and the new signatures, dated past that binding and so past the
    /// revocation, overrode it once its time came.
    #[test]
    fn a_revocation_dated_a_moment_ahead_still_refuses_a_new_expiry() {
        use sequoia_openpgp::cert::CertRevocationBuilder;

        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let day = Duration::from_secs(24 * 60 * 60);

        let secret = store.secret_cert(&fingerprint).unwrap();
        let ahead = SystemTime::now() + Duration::from_secs(2);
        let mut planted = reissued(&secret, ahead, SystemTime::now() + 60 * day);
        let mut signer = unlock_primary(&secret, None).unwrap();
        planted.push(
            CertRevocationBuilder::new()
                .set_signature_creation_time(ahead)
                .unwrap()
                .set_reason_for_revocation(ReasonForRevocation::KeyRetired, b"")
                .unwrap()
                .build(&mut signer, &secret, None)
                .unwrap(),
        );
        let later = ahead + Duration::from_secs(60);
        store
            .insert_secret(&secret.insert_packets(planted).unwrap().0)
            .unwrap();
        let revoked_later = || {
            matches!(
                store
                    .lookup(&fingerprint)
                    .unwrap()
                    .revocation_status(&policy(), later),
                RevocationStatus::Revoked(_)
            )
        };
        assert!(
            revoked_later(),
            "the premise is a revocation that the bindings of its own second leave standing"
        );

        let refused = set_expiry(&store, &fingerprint, Some(730 * day), None)
            .map(|_| ())
            .expect_err("changed the expiry of a key revoked a moment ahead of the clock");
        assert!(
            refused.to_string().contains("revoked"),
            "refused for the wrong reason: {refused}"
        );
        assert!(revoked_later(), "a refused change must not reach the store");
    }

    /// A GnuPG key is [S][E][A], and the authentication subkey is the one this
    /// loop used to get wrong. It cannot sign messages, so `for_signing()` is
    /// false and it was handed no signer — but it *can* authenticate, and
    /// sequoia demands a back-signature from anything that can, so it refused
    /// the whole operation. The user saw "requires subkey signer" naming a
    /// capability their subkey does not have, and could never change that
    /// key's expiry at all. Nothing in the tree caught it because keygen here
    /// only ever makes [S][E].
    #[test]
    fn an_imported_gnupg_key_with_an_auth_subkey_can_still_be_extended() {
        use sequoia_openpgp::cert::CertBuilder;
        use sequoia_openpgp::policy::StandardPolicy;
        let policy = StandardPolicy::new();

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let (cert, _) = CertBuilder::new()
            .add_userid("Alice <alice@example.org>")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .add_authentication_subkey()
            .set_validity_period(Duration::from_secs(1))
            .generate()
            .unwrap();
        store.insert_secret(&cert).unwrap();
        let fingerprint = cert.fingerprint().to_hex();
        std::thread::sleep(Duration::from_millis(1500));

        assert_eq!(
            cert.with_policy(&policy, None)
                .unwrap()
                .keys()
                .subkeys()
                .count(),
            3,
            "the shape under test is [S][E][A]"
        );

        let extended = set_expiry(
            &store,
            &fingerprint,
            Some(Duration::from_secs(31_536_000)),
            None,
        )
        .expect("an authentication subkey must not abort the whole change");

        let valid = extended.with_policy(&policy, None).unwrap();
        assert!(
            valid.keys().subkeys().all(|ka| ka.alive().is_ok()),
            "every subkey must be re-dated, including the one that needed a back-signature"
        );
    }

    /// An encryption subkey does not countersign its own binding — only the
    /// primary signs it — so one whose secret is not held locally can still be
    /// re-dated. Filtering the loop by `.secret()` skipped it silently: the
    /// pane showed the new date, read off the primary, while the subkey lapsed
    /// on the old one and nobody could encrypt to the user a month later.
    #[test]
    fn an_encryption_subkey_without_a_local_secret_is_still_re_dated() {
        use sequoia_openpgp::policy::StandardPolicy;
        use sequoia_openpgp::{Packet, cert::CertBuilder};
        let policy = StandardPolicy::new();

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let (cert, _) = CertBuilder::new()
            .add_userid("Alice <alice@example.org>")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .set_validity_period(Duration::from_secs(1))
            .generate()
            .unwrap();

        // Strip the encryption subkey's secret, the way a key that has been
        // split across devices arrives.
        let encryption = cert
            .with_policy(&policy, None)
            .unwrap()
            .keys()
            .subkeys()
            .for_transport_encryption()
            .next()
            .unwrap()
            .key()
            .fingerprint();
        let stripped: Vec<Packet> = cert
            .as_tsk()
            .into_packets()
            .map(|p| match p {
                Packet::SecretSubkey(k) if k.fingerprint() == encryption => {
                    Packet::PublicSubkey(k.take_secret().0)
                }
                other => other,
            })
            .collect();
        let cert = Cert::try_from(stripped).unwrap();
        store.insert_secret(&cert).unwrap();
        let fingerprint = cert.fingerprint().to_hex();
        std::thread::sleep(Duration::from_millis(1500));

        let extended = set_expiry(
            &store,
            &fingerprint,
            Some(Duration::from_secs(31_536_000)),
            None,
        )
        .unwrap();

        let valid = extended.with_policy(&policy, None).unwrap();
        assert_eq!(
            valid
                .keys()
                .subkeys()
                .alive()
                .for_transport_encryption()
                .count(),
            1,
            "the encryption subkey lapsed while the pane showed the new date"
        );
    }

    /// The same failure, for the subkey it costs the most. A signing subkey
    /// does countersign its own binding, so with no secret to countersign
    /// with, the loop used to skip it and report success: the pane showed the
    /// new date, and the user's signatures stopped verifying as live on the
    /// original one.
    ///
    /// The countersignature already on the binding is what makes this
    /// unnecessary. It covers the pair of keys and says nothing about the
    /// binding carrying it, so the replacement can keep it.
    #[test]
    fn a_signing_subkey_without_a_local_secret_is_still_re_dated() {
        use sequoia_openpgp::policy::StandardPolicy;
        use sequoia_openpgp::{Packet, cert::CertBuilder};
        let policy = StandardPolicy::new();

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let (cert, _) = CertBuilder::new()
            .add_userid("Alice <alice@example.org>")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .set_validity_period(Duration::from_secs(1))
            .generate()
            .unwrap();

        // The signing subkey this time, the way a key whose signing half was
        // moved to another machine arrives.
        let signing = cert
            .with_policy(&policy, None)
            .unwrap()
            .keys()
            .subkeys()
            .for_signing()
            .next()
            .unwrap()
            .key()
            .fingerprint();
        let stripped: Vec<Packet> = cert
            .as_tsk()
            .into_packets()
            .map(|p| match p {
                Packet::SecretSubkey(k) if k.fingerprint() == signing => {
                    Packet::PublicSubkey(k.take_secret().0)
                }
                other => other,
            })
            .collect();
        let cert = Cert::try_from(stripped).unwrap();
        store.insert_secret(&cert).unwrap();
        let fingerprint = cert.fingerprint().to_hex();
        std::thread::sleep(Duration::from_millis(1500));

        let extended = set_expiry(
            &store,
            &fingerprint,
            Some(Duration::from_secs(31_536_000)),
            None,
        )
        .unwrap();

        let valid = extended.with_policy(&policy, None).unwrap();
        assert_eq!(
            valid.keys().subkeys().alive().for_signing().count(),
            1,
            "the signing subkey lapsed while the pane showed the new date"
        );
        assert_eq!(
            valid
                .keys()
                .subkeys()
                .for_signing()
                .next()
                .unwrap()
                .binding_signature()
                .embedded_signatures()
                .count(),
            1,
            "which works only because the countersignature was carried over"
        );
        // A reload reads the store, not the value returned here.
        let stored = store.secret_cert(&fingerprint).unwrap();
        assert_eq!(
            stored
                .with_policy(&policy, None)
                .unwrap()
                .keys()
                .subkeys()
                .alive()
                .for_signing()
                .count(),
            1
        );
    }

    /// `SystemTime + Duration` panics on overflow, and `expires_in` is an
    /// argument a caller chooses. The GUI offers one, two and five years, so
    /// nothing in the app can reach this; the argument is still part of what
    /// this function offers to take, and a panic is not an answer to it.
    #[test]
    fn an_expiry_too_far_in_the_future_is_refused_rather_than_panicking() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let before = CertSummary::from_cert(&cert).expires;

        assert!(set_expiry(&store, &fingerprint, Some(Duration::MAX), None).is_err());
        assert_eq!(
            CertSummary::from_cert(&store.secret_cert(&fingerprint).unwrap()).expires,
            before,
            "a refused change must not reach the store"
        );
    }

    /// The subkeys, not just the primary. Sequoia's primary-key call leaves
    /// subkey bindings untouched, and the older tests only ever looked at
    /// `CertSummary::expires`, which reads the primary — so a certificate
    /// whose subkeys had all lapsed passed them.
    #[test]
    fn extending_expiry_extends_every_subkey() {
        use sequoia_openpgp::policy::StandardPolicy;
        let policy = StandardPolicy::new();

        // Generated with a one-second lifetime, so primary AND subkeys lapse
        // together — the way a real key does years in. Shortening via
        // set_expiry would not do: it only ever moved the primary, which is
        // the very bug, so the subkeys would never have expired.
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let mut request = KeyGenRequest::new("Alice <alice@example.org>");
        request.validity = Some(Duration::from_secs(1));
        let cert = generate(&request).unwrap().cert;
        store.insert_secret(&cert).unwrap();
        let fingerprint = cert.fingerprint().to_hex();
        std::thread::sleep(Duration::from_millis(1500));

        // Precondition: everything really has lapsed.
        let lapsed = cert.with_policy(&policy, None).unwrap();
        assert!(lapsed.keys().subkeys().all(|ka| ka.alive().is_err()));

        let year = Duration::from_secs(365 * 24 * 60 * 60);
        let revived = set_expiry(&store, &fingerprint, Some(year), None).unwrap();
        let valid = revived.with_policy(&policy, None).unwrap();

        let subkeys: Vec<_> = valid.keys().subkeys().collect();
        assert!(!subkeys.is_empty(), "the generated key has subkeys");
        for ka in &subkeys {
            assert!(
                ka.alive().is_ok(),
                "subkey {} is still expired after the certificate was extended",
                ka.key().fingerprint()
            );
        }
        // What the user actually needs to still work.
        assert!(
            valid
                .keys()
                .subkeys()
                .alive()
                .for_signing()
                .next()
                .is_some(),
            "no live signing subkey"
        );
        assert!(
            valid
                .keys()
                .subkeys()
                .alive()
                .for_transport_encryption()
                .next()
                .is_some(),
            "no live encryption subkey"
        );
    }

    #[test]
    fn revives_a_lapsed_certificate() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // Expire it a second from now, then push the expiry back out.
        set_expiry(&store, &fingerprint, Some(Duration::from_secs(1)), None).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        let lapsed = store.secret_cert(&fingerprint).unwrap();
        assert_eq!(CertSummary::from_cert(&lapsed).validity, Validity::Expired);

        let year = Duration::from_secs(365 * 24 * 60 * 60);
        let revived = set_expiry(&store, &fingerprint, Some(year), None).unwrap();
        assert_eq!(CertSummary::from_cert(&revived).validity, Validity::Valid);
    }

    #[test]
    fn adds_a_user_id() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        let updated =
            add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        let ids: Vec<String> = cert::user_ids(&updated)
            .iter()
            .map(|u| u.text.clone())
            .collect();
        assert!(ids.iter().any(|u| u == "Alice <alice@work.example>"));
        assert!(ids.iter().any(|u| u == "Alice <alice@example.org>"));

        // Adding the same identity twice is refused rather than duplicated.
        assert!(add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).is_err());
        assert!(add_user_id(&store, &fingerprint, "   ", None).is_err());
    }

    /// Retiring a user ID is not the end of it: sequoia lets a newer binding over
    /// the name supersede the retirement, so binding it again is how a name
    /// retired by mistake comes back. Adding it used to be refused as "already
    /// on this key" beside a list that showed it as revoked, and nothing in the
    /// app could bring it back. It is added straight after the retirement, as
    /// someone who clicked the wrong row would, and a binding in the same
    /// second as the retirement ties with it and leaves it standing.
    ///
    /// Then the same over a retirement made on the owner's other machine, met
    /// here as a public certificate: cert-d alone knows of it, and it is what
    /// the list shows and what the new binding has to outrank.
    #[test]
    fn a_retired_user_id_can_be_added_back() {
        const WORK: &str = "Alice <alice@work.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let live = |cert: &Cert| -> Vec<bool> {
            cert::user_ids(cert)
                .into_iter()
                .filter(|u| u.text == WORK)
                .map(|u| !u.revoked)
                .collect()
        };

        add_user_id(&store, &fingerprint, WORK, None).unwrap();
        revoke_user_id(&store, &fingerprint, WORK, "wrong row", None).unwrap();
        assert_eq!(live(&store.lookup(&fingerprint).unwrap()), [false]);

        let updated = add_user_id(&store, &fingerprint, WORK, None)
            .map_err(|e| e.to_string())
            .expect("a retired name must be possible to bind again");
        for reloaded in [
            updated,
            store.secret_cert(&fingerprint).unwrap(),
            store.lookup(&fingerprint).unwrap(),
        ] {
            assert_eq!(
                live(&reloaded),
                [true],
                "the name must be back, once, and live"
            );
        }

        // Live again, so adding it once more is refused as it always was.
        assert!(add_user_id(&store, &fingerprint, WORK, None).is_err());

        let elsewhere_dir = tempfile::tempdir().unwrap();
        let elsewhere = Store::open(
            elsewhere_dir.path().join("certs.d"),
            elsewhere_dir.path().join("secrets"),
        )
        .unwrap();
        elsewhere
            .insert_secret(&store.secret_cert(&fingerprint).unwrap())
            .unwrap();
        revoke_user_id(&elsewhere, &fingerprint, WORK, "left the job", None).unwrap();
        store
            .insert(&elsewhere.lookup(&fingerprint).unwrap())
            .unwrap();
        assert_eq!(live(&store.lookup(&fingerprint).unwrap()), [false]);
        assert_eq!(
            live(&store.secret_cert(&fingerprint).unwrap()),
            [true],
            "the secret half not knowing is the premise of this half"
        );

        add_user_id(&store, &fingerprint, WORK, None)
            .map_err(|e| e.to_string())
            .expect("a name retired elsewhere must be possible to bind again");
        assert_eq!(live(&store.lookup(&fingerprint).unwrap()), [true]);
    }

    /// A retry after an add that wrote the secret key file, and whose public
    /// certificate cert-d then refused, finishes the add rather than refusing
    /// the name as already on the key.
    ///
    /// The GUI keeps the dialog open on [`Error::PublicCertNotUpdated`] for
    /// another try, and that try was refused every time: the duplicate guard
    /// asks both halves, and the secret half already carried the name. The
    /// partial write is made here by a second store over the same secrets
    /// directory with a cert-d of its own, so the add reaches this store's
    /// secret key file and not its cert-d. Then the same over a name retired
    /// and bound again, where cert-d still shows the retirement.
    #[test]
    fn a_retry_finishes_an_add_whose_certificate_was_not_written() {
        const WORK: &str = "Alice <alice@work.example>";
        let (dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let live = |cert: &Cert| -> Vec<bool> {
            cert::user_ids(cert)
                .into_iter()
                .filter(|u| u.text == WORK)
                .map(|u| !u.revoked)
                .collect()
        };
        let secret_only =
            Store::open(dir.path().join("elsewhere.d"), dir.path().join("secrets")).unwrap();
        let retry = || {
            let before = store.secret_cert(&fingerprint).unwrap();
            let updated = add_user_id(&store, &fingerprint, WORK, None)
                .map_err(|e| e.to_string())
                .expect("the retry must finish the add");
            assert_eq!(
                store.secret_cert(&fingerprint).unwrap(),
                before,
                "finishing the add signs nothing and leaves the secret key as it was"
            );
            for reloaded in [updated, store.lookup(&fingerprint).unwrap()] {
                assert_eq!(live(&reloaded), [true], "the name must be there, once");
            }
        };

        add_user_id(&secret_only, &fingerprint, WORK, None).unwrap();
        assert_eq!(live(&store.secret_cert(&fingerprint).unwrap()), [true]);
        assert!(
            live(&store.lookup(&fingerprint).unwrap()).is_empty(),
            "cert-d not knowing is the premise of this test"
        );
        retry();

        // Finished, so adding it once more is refused as it always was.
        let refused = add_user_id(&store, &fingerprint, WORK, None).unwrap_err();
        assert!(refused.to_string().contains("already on this key"));

        revoke_user_id(&store, &fingerprint, WORK, "wrong row", None).unwrap();
        add_user_id(&secret_only, &fingerprint, WORK, None).unwrap();
        assert_eq!(live(&store.secret_cert(&fingerprint).unwrap()), [true]);
        assert_eq!(live(&store.lookup(&fingerprint).unwrap()), [false]);
        retry();
    }

    #[test]
    fn a_retry_refuses_to_push_a_user_id_when_the_key_is_revoked_in_cert_d() {
        const WORK: &str = "Alice <alice@work.example>";
        let (dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // Simulate a previous `add_user_id` whose secret half succeeded while
        // `insert_public_half` failed, leaving WORK only in the secret file.
        let secret_only =
            Store::open(dir.path().join("elsewhere.d"), dir.path().join("secrets")).unwrap();
        add_user_id(&secret_only, &fingerprint, WORK, None).unwrap();

        // Meanwhile, a revocation of the key reaches cert-d (for instance from
        // another machine or a keyserver).
        let elsewhere_dir = tempfile::tempdir().unwrap();
        let elsewhere = Store::open(
            elsewhere_dir.path().join("certs.d"),
            elsewhere_dir.path().join("secrets"),
        )
        .unwrap();
        elsewhere.insert_secret(&cert).unwrap();
        let mut request = crate::revoke::RevokeRequest::new(&fingerprint);
        request.reason = Reason::Retired;
        crate::revoke::revoke_cert(&elsewhere, &request).unwrap();
        store
            .insert(&elsewhere.lookup(&fingerprint).unwrap())
            .unwrap();

        assert_eq!(
            CertSummary::from_cert(&store.full_cert(&fingerprint).unwrap()).validity,
            Validity::Revoked,
            "the key being revoked in cert-d is the premise of this test"
        );

        let refused = add_user_id(&store, &fingerprint, WORK, None)
            .map(|_| ())
            .expect_err("retry fast-path pushed a user ID onto a revoked key");
        assert!(
            refused.to_string().contains("revoked"),
            "the refusal must say why: {refused}"
        );
        assert!(
            cert::user_ids(&store.lookup(&fingerprint).unwrap())
                .into_iter()
                .all(|u| u.text != WORK),
            "cert-d must not receive the user ID from a refused retry"
        );
    }

    /// A new user ID is held to the rules a new key's are, and nothing is
    /// bound when it fails them; a retired one comes back as it was, whatever
    /// it reads.
    ///
    /// Adding a user ID used to refuse only a blank one, so `<>`, a name with
    /// no address in its brackets and pasted text holding a carriage return
    /// were all bound to the key and published with it. The key here was made
    /// elsewhere with a user ID in a shape the check refuses in anything new,
    /// its comment after the address, and retiring it must not leave it
    /// beyond reach.
    #[test]
    fn a_new_user_id_is_checked_and_a_retired_one_comes_back_as_it_was() {
        use sequoia_openpgp::cert::CertBuilder;
        const OLD: &str = "Alice <alice@example.org> (work)";

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        let (cert, _) = CertBuilder::new()
            .add_userid("Alice <alice@example.org>")
            .add_userid(OLD)
            .generate()
            .unwrap();
        store.insert_secret(&cert).unwrap();
        let fingerprint = cert.fingerprint().to_hex();
        let names = || -> Vec<(String, bool)> {
            cert::user_ids(&store.lookup(&fingerprint).unwrap())
                .into_iter()
                .map(|u| (u.text, u.revoked))
                .collect()
        };
        let before = names();
        assert_eq!(before.len(), 2);

        for meaningless in [
            "<>",
            "Bob <>",
            "Bob <bob>",
            "Bob <bob@example.org> (home)",
            "Bo\rb <bob@example.org>",
            "Bob\t(home)",
        ] {
            let refusal = add_user_id(&store, &fingerprint, meaningless, None)
                .err()
                .unwrap_or_else(|| panic!("{meaningless:?} was bound"))
                .to_string();
            assert!(
                refusal.contains("< and >") || refusal.contains("control character"),
                "{meaningless:?} was refused for another reason: {refusal}"
            );
        }
        assert_eq!(names(), before, "a refused user ID left something behind");

        // The same names in the usual shapes go through.
        for usual in ["Bob (home) <bob@example.org>", "Bob", "<bob@example.net>"] {
            add_user_id(&store, &fingerprint, usual, None)
                .unwrap_or_else(|e| panic!("{usual:?} was refused: {e}"));
        }

        revoke_user_id(&store, &fingerprint, OLD, "wrong row", None).unwrap();
        assert!(names().contains(&(OLD.to_string(), true)));
        add_user_id(&store, &fingerprint, OLD, None)
            .map_err(|e| e.to_string())
            .expect("a retired name must come back as it was");
        assert!(
            names().contains(&(OLD.to_string(), false)),
            "the name should be live again: {:?}",
            names()
        );
    }

    /// The new name's binding is copied from the primary user ID's, and it is
    /// read once the wait for the newest binding is over. Read before it, a
    /// binding dated a moment ahead of the clock was not yet the one in force,
    /// so the older one was copied — the expiry the key had before an
    /// extension made elsewhere — and, dated past both, that older account of
    /// the key would have been the newest thing on it.
    #[test]
    fn a_new_user_id_copies_the_newest_binding_even_one_a_moment_ahead() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();
        let lifetime = Duration::from_secs(3 * 365 * 24 * 60 * 60);

        let secret = store.secret_cert(&fingerprint).unwrap();
        let binding = {
            let valid = secret.with_policy(&policy, None).unwrap();
            let primary = valid.primary_userid().unwrap();
            assert_ne!(
                primary.binding_signature().key_validity_period(),
                Some(lifetime),
                "the planted binding must say something the old one does not"
            );
            let mut signer = unlock_primary(&secret, None).unwrap();
            SignatureBuilder::from(primary.binding_signature().clone())
                .set_signature_creation_time(SystemTime::now() + Duration::from_secs(2))
                .unwrap()
                .set_key_validity_period(lifetime)
                .unwrap()
                .sign_userid_binding(&mut signer, secret.primary_key().key(), primary.userid())
                .unwrap()
        };
        store
            .insert_secret(
                &secret
                    .insert_packets(vec![Packet::from(binding)])
                    .unwrap()
                    .0,
            )
            .unwrap();

        let updated =
            add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        let copied = updated
            .userids()
            .find(|ua| ua.userid().value() == b"Alice <alice@work.example>")
            .expect("the new identity is on the key")
            .binding_signature(&policy, None)
            .unwrap()
            .key_validity_period();
        assert_eq!(
            copied,
            Some(lifetime),
            "the new binding was copied from a binding that had been replaced"
        );
    }

    /// Pinning the primary identity means re-issuing its binding, and a
    /// re-issued self-signature has to supersede the one it replaces. Signature
    /// timestamps are whole seconds and a self-signature supersedes only one
    /// made strictly earlier, so a binding written in the same second as the
    /// one it replaces ties, and sequoia settles the tie by comparing the two
    /// signatures' MPIs. Losing that toss leaves the primary user ID unclaimed
    /// and hands the title to the name just added, which is what pinning it
    /// exists to prevent.
    ///
    /// The binding is replaced in the same second on purpose: the call follows
    /// it immediately, the way a second click does.
    #[test]
    fn the_re_issued_primary_binding_supersedes_the_one_it_replaces() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();

        // Reshape the key to look like one that came in through Import: re-bind
        // its user ID with a signature claiming no primary user ID, so that
        // adding a name has to pin it. The wait is what makes this binding the
        // active one rather than a tie with the one keygen made.
        std::thread::sleep(Duration::from_millis(1100));
        let secret = store.secret_cert(&fingerprint).unwrap();
        let userid = secret.userids().next().unwrap().userid().clone();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let unflagged = SignatureBuilder::new(SignatureType::PositiveCertification)
            .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
            .unwrap();
        let replaced = unflagged.signature_creation_time().unwrap();
        let reshaped = secret
            .insert_packets(vec![Packet::from(unflagged)])
            .unwrap()
            .0;
        store.insert_secret(&reshaped).unwrap();
        assert!(
            reshaped
                .with_policy(&policy, None)
                .unwrap()
                .primary_userid()
                .unwrap()
                .binding_signature()
                .primary_userid()
                .is_none(),
            "the point of the shape is a binding that claims nothing"
        );

        let updated =
            add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();

        let pinned = updated
            .userids()
            .find(|ua| ua.userid() == &userid)
            .expect("the identity is still there")
            .self_signatures()
            .filter(|sig| sig.primary_userid() == Some(true))
            .filter_map(|sig| sig.signature_creation_time())
            .max()
            .expect("the primary identity must be pinned");
        assert!(
            pinned > replaced,
            "the pinned binding ties with the one it replaces and may lose the tie"
        );
        assert_eq!(
            updated
                .with_policy(&policy, None)
                .unwrap()
                .primary_userid()
                .unwrap()
                .userid(),
            &userid,
            "the primary identity must not move, during that second or after it"
        );
    }

    /// `SignatureBuilder::from` carries the template's unhashed area across
    /// wholesale, dropping only the creation time and the issuers. Nothing
    /// covers that area, so anyone who handled the certificate on its way here
    /// could have appended to it, and stripping the hashed area alone left a
    /// stranger's packet sitting inside a signature this key had just made and
    /// published it under the owner's name.
    ///
    /// Two are planted, because emptying that area is a wider claim than the
    /// strip list. An embedded signature is the one that bites: sequoia reads it
    /// out of the unhashed area as readily as out of the hashed one. A preferred
    /// key server stands for everything else that can be appended there and
    /// would have survived a strip by tag.
    #[test]
    fn a_new_binding_carries_nothing_that_was_appended_to_the_template() {
        use sequoia_openpgp::packet::signature::subpacket::{
            Subpacket, SubpacketTag, SubpacketValue,
        };

        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();

        // Re-issue the primary user ID's binding from itself, so that it keeps
        // the flags and the primary-user-ID claim and is what `add_user_id`
        // templates from, and append the two packets to the unhashed area of
        // the re-issue. The wait is what makes the re-issue the active binding
        // rather than a tie with the one keygen made.
        std::thread::sleep(Duration::from_millis(1100));
        let secret = store.secret_cert(&fingerprint).unwrap();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let planted = {
            let primary = secret
                .with_policy(&policy, None)
                .unwrap()
                .primary_userid()
                .unwrap();
            let userid = primary.userid().clone();
            let original = primary.binding_signature().clone();
            let mut planted = SignatureBuilder::from(original.clone())
                .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
                .unwrap();
            planted
                .unhashed_area_mut()
                .add(Subpacket::new(SubpacketValue::EmbeddedSignature(original), false).unwrap())
                .unwrap();
            planted
                .unhashed_area_mut()
                .add(
                    Subpacket::new(
                        SubpacketValue::PreferredKeyServer(b"hkps://elsewhere.invalid".to_vec()),
                        false,
                    )
                    .unwrap(),
                )
                .unwrap();
            planted
        };
        let reshaped = secret
            .insert_packets(vec![Packet::from(planted)])
            .unwrap()
            .0;
        store.insert_secret(&reshaped).unwrap();
        let appended = [
            SubpacketTag::EmbeddedSignature,
            SubpacketTag::PreferredKeyServer,
        ];
        for tag in appended {
            assert!(
                reshaped
                    .with_policy(&policy, None)
                    .unwrap()
                    .primary_userid()
                    .unwrap()
                    .binding_signature()
                    .unhashed_area()
                    .subpacket(tag)
                    .is_some(),
                "the template must carry {tag:?}, or this proves nothing"
            );
        }

        let updated =
            add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        let binding = updated
            .userids()
            .find(|ua| String::from_utf8_lossy(ua.userid().value()) == "Alice <alice@work.example>")
            .expect("the new identity is on the key")
            .self_signatures()
            .next()
            .expect("with a binding signature")
            .clone();
        for tag in appended {
            assert!(
                binding.hashed_area().subpacket(tag).is_none()
                    && binding.unhashed_area().subpacket(tag).is_none(),
                "a new binding must carry no {tag:?} that was appended to the one it was \
                 copied from"
            );
        }
    }

    /// Pinning an identity is a binding signature dated now, and sequoia
    /// settles a user ID's revocation status from the newest binding over it:
    /// a soft revocation loses to a binding made later. UIDRetired, which is
    /// what retiring a name writes here, is soft. So on a certificate whose
    /// identities have all been withdrawn — the primary one included, since
    /// sequoia still names one of them primary when no other is left — pinning
    /// put the retired address back into service, claimed it as the primary
    /// identity, and wrote that to both halves of the store and into whatever
    /// was published next. Adding an address is exactly when a key is in that
    /// state: retire the old name, then add the new one.
    ///
    /// This is the harm the guard at the top of `add_user_id` exists to
    /// prevent, one level down. That guard asks whether the certificate is
    /// revoked, and here it is not — only its identities are.
    #[test]
    fn adding_a_user_id_does_not_bring_a_retired_identity_back() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // The shape that pins: a binding claiming no primary user ID, as an
        // imported key has. The wait is what makes this binding the active one
        // rather than a tie with the one keygen made.
        std::thread::sleep(Duration::from_millis(1100));
        let secret = store.secret_cert(&fingerprint).unwrap();
        let userid = secret.userids().next().unwrap().userid().clone();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let unflagged = SignatureBuilder::new(SignatureType::PositiveCertification)
            .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
            .unwrap();

        // Retired with the reason this app writes by default, and built here
        // rather than through `revoke_user_id`, which refuses to take the last
        // live name away.
        let retirement = UserIDRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"left the job")
            .unwrap()
            .build(&mut signer, &secret, &userid, None)
            .unwrap();
        let retired_at = retirement.signature_creation_time().unwrap();
        let reshaped = secret
            .insert_packets(vec![Packet::from(unflagged), Packet::from(retirement)])
            .unwrap()
            .0;
        store.insert_secret(&reshaped).unwrap();
        assert!(
            cert::user_ids(&reshaped).iter().all(|u| u.revoked),
            "the shape under test is a key with no identity left standing"
        );

        // A binding written in the same second as the revocation ties with it
        // and the revocation stands, so without this wait whether the harm
        // happens at all would depend on which second the call landed in.
        std::thread::sleep(Duration::from_millis(1100));
        let updated =
            add_user_id(&store, &fingerprint, "Alice <alice@newjob.example>", None).unwrap();

        for reloaded in [
            updated,
            store.secret_cert(&fingerprint).unwrap(),
            store.lookup(&fingerprint).unwrap(),
        ] {
            let ids = cert::user_ids(&reloaded);
            let retired = ids
                .iter()
                .find(|u| u.text == "Alice <alice@example.org>")
                .expect("a retired identity stays on the key");
            assert!(retired.revoked, "a retired identity must stay retired");
            assert!(
                !retired.is_primary,
                "a retired identity must not be named the primary one"
            );
            assert!(
                ids.iter().any(|u| u.text == "Alice <alice@newjob.example>"
                    && u.is_primary
                    && !u.revoked),
                "the name just added is the only one standing, so it is the primary one"
            );

            // Nothing new was signed over the retired name at all: skipping the
            // pin is the fix, not out-dating it.
            assert!(
                reloaded
                    .userids()
                    .find(|ua| ua.userid() == &userid)
                    .expect("a retired identity stays on the key")
                    .self_signatures()
                    .all(|sig| sig.signature_creation_time() <= Some(retired_at)),
                "no binding may be written over an identity its owner has retired"
            );
        }
    }

    #[test]
    fn revokes_one_subkey_and_leaves_the_others() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        let before = cert::subkeys(&cert);
        assert!(before.len() > 1, "the test key should have several subkeys");
        let victim = before[0].fingerprint.clone();

        let updated = revoke_subkey(
            &store,
            &fingerprint,
            &victim,
            Reason::Compromised,
            "secret exposed",
            None,
        )
        .unwrap();

        let after = cert::subkeys(&updated);
        assert!(
            after
                .iter()
                .find(|k| k.fingerprint == victim)
                .is_some_and(|k| k.revoked),
            "the named subkey should be revoked"
        );
        assert!(
            after
                .iter()
                .filter(|k| k.fingerprint != victim)
                .all(|k| !k.revoked),
            "no other subkey should be touched"
        );
        // The certificate itself is still usable.
        assert_eq!(CertSummary::from_cert(&updated).validity, Validity::Valid);

        assert!(
            revoke_subkey(
                &store,
                &fingerprint,
                &fingerprint,
                Reason::Retired,
                "",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn revokes_a_user_id_but_keeps_it_visible() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // The last remaining identity cannot be revoked on its own.
        assert!(
            revoke_user_id(&store, &fingerprint, "Alice <alice@example.org>", "", None).is_err()
        );

        add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        let updated = revoke_user_id(
            &store,
            &fingerprint,
            "Alice <alice@work.example>",
            "left the job",
            None,
        )
        .unwrap();

        let ids = cert::user_ids(&updated);
        let revoked = ids
            .iter()
            .find(|u| u.text == "Alice <alice@work.example>")
            .expect("a revoked user ID stays on the key");
        assert!(revoked.revoked);
        assert!(
            ids.iter()
                .any(|u| u.text == "Alice <alice@example.org>" && !u.revoked)
        );
    }

    /// A retirement stands only until a newer binding over the name, and one
    /// dated by the clock alone lost to a binding already dated after it: the
    /// list showed the name as revoked, and once real time passed that binding
    /// it was back in service, here and for everyone the key had been published
    /// to. The binding reaches this store as a public certificate, as a
    /// refresh brings it, so in cert-d alone.
    #[test]
    fn retiring_a_user_id_outranks_a_binding_dated_ahead_of_the_clock() {
        const OLD: &str = "Alice <alice@oldjob.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();
        add_user_id(&store, &fingerprint, OLD, None).unwrap();

        let secret = store.secret_cert(&fingerprint).unwrap();
        let binding = {
            let valid = secret.with_policy(&policy, None).unwrap();
            let ua = valid
                .userids()
                .find(|ua| ua.userid().value() == OLD.as_bytes())
                .unwrap();
            let mut signer = unlock_primary(&secret, None).unwrap();
            SignatureBuilder::from(ua.binding_signature().clone())
                .set_signature_creation_time(SystemTime::now() + Duration::from_secs(2))
                .unwrap()
                .sign_userid_binding(&mut signer, secret.primary_key().key(), ua.userid())
                .unwrap()
        };
        let ahead = binding.signature_creation_time().unwrap();
        store
            .insert(
                &secret
                    .insert_packets(vec![Packet::from(binding)])
                    .unwrap()
                    .0,
            )
            .unwrap();

        revoke_user_id(&store, &fingerprint, OLD, "left the job", None).unwrap();

        // Read as of a minute past the binding, when it would have taken over.
        let later = ahead + Duration::from_secs(60);
        for reloaded in [
            store.lookup(&fingerprint).unwrap(),
            store.full_cert(&fingerprint).unwrap(),
        ] {
            let ua = reloaded
                .userids()
                .find(|ua| ua.userid().value() == OLD.as_bytes())
                .unwrap();
            assert!(
                matches!(
                    ua.revocation_status(&policy, later),
                    RevocationStatus::Revoked(_)
                ),
                "a binding dated ahead of the clock took the retired name back"
            );
        }
    }

    /// The same for a subkey and its soft reasons: Retired, the default, and
    /// Superseded lose to a newer binding over the subkey, so one dated by the
    /// clock alone had the subkey encrypted to again once real time passed a
    /// binding already dated after it. The bindings reach this store as a
    /// public certificate, as a refresh brings them, so in cert-d alone.
    ///
    /// Each subkey's own bindings are what date its revocation, so the second
    /// subkey's binding, a day ahead, does not hold up the first's. It does
    /// refuse a soft revocation of its own subkey, which could not stand, and
    /// it does not hold up a hard one, which nothing dated after it undoes.
    #[test]
    fn a_soft_subkey_revocation_outranks_a_binding_dated_ahead_of_the_clock() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        let policy = policy();
        let day = Duration::from_secs(24 * 60 * 60);

        let secret = store.secret_cert(&fingerprint).unwrap();
        let subkeys: Vec<Key<PublicParts, SubordinateRole>> =
            secret.keys().subkeys().map(|ka| ka.key().clone()).collect();
        assert!(
            subkeys.len() > 1,
            "the test key should have several subkeys"
        );
        let (near, far) = (
            SystemTime::now() + Duration::from_secs(2),
            SystemTime::now() + day,
        );
        let bindings: Vec<Signature> = {
            let valid = secret.with_policy(&policy, None).unwrap();
            let mut signer = unlock_primary(&secret, None).unwrap();
            [(&subkeys[0], near), (&subkeys[1], far)]
                .into_iter()
                .map(|(subkey, when)| {
                    let ka = valid
                        .keys()
                        .subkeys()
                        .find(|ka| ka.key().fingerprint() == subkey.fingerprint())
                        .unwrap();
                    rebind_subkey(
                        &mut signer,
                        secret.primary_key().key(),
                        ka.key(),
                        ka.binding_signature(),
                        None,
                        when,
                    )
                    .unwrap()
                })
                .collect()
        };
        let ahead = bindings
            .iter()
            .filter_map(|sig| sig.signature_creation_time())
            .min()
            .unwrap();
        store
            .insert(&secret.insert_packets(bindings).unwrap().0)
            .unwrap();
        let revoked = |subkey: &Key<PublicParts, SubordinateRole>, t: SystemTime| {
            let reloaded = store.lookup(&fingerprint).unwrap();
            let status = reloaded
                .keys()
                .subkeys()
                .find(|ka| ka.key().fingerprint() == subkey.fingerprint())
                .unwrap()
                .bundle()
                .revocation_status(&policy, t);
            matches!(status, RevocationStatus::Revoked(_))
        };

        revoke_subkey(
            &store,
            &fingerprint,
            &subkeys[0].fingerprint().to_hex(),
            Reason::Retired,
            "",
            None,
        )
        .unwrap();
        assert!(
            revoked(&subkeys[0], ahead + Duration::from_secs(60)),
            "a binding dated ahead of the clock took the retired subkey back"
        );

        let refused = revoke_subkey(
            &store,
            &fingerprint,
            &subkeys[1].fingerprint().to_hex(),
            Reason::Superseded,
            "",
            None,
        )
        .map(|_| ())
        .expect_err("signed a soft revocation that a binding a day ahead would undo");
        assert!(
            refused.to_string().contains("clock"),
            "the refusal must point at the clock: {refused}"
        );
        assert!(
            !revoked(&subkeys[1], SystemTime::now()),
            "a refused revocation must not reach the store"
        );

        revoke_subkey(
            &store,
            &fingerprint,
            &subkeys[1].fingerprint().to_hex(),
            Reason::Compromised,
            "",
            None,
        )
        .expect("a hard revocation must not wait on the clock");
        assert!(revoked(&subkeys[1], SystemTime::now()));
        assert!(
            revoked(&subkeys[1], far + day),
            "a hard revocation stands whatever is dated after it"
        );
    }

    /// The same guard, over the shape that used to walk straight through it.
    ///
    /// It counted `cert.userids()`, which is every user ID the certificate
    /// carries — including ones retired years ago, and ones with no binding
    /// signature at all, which sequoia keeps and anyone can append in flight.
    /// A key whose second identity was already revoked therefore had two by
    /// that count and one in fact, and retiring the survivor left a certificate
    /// with no live name on it: precisely what the message this returns
    /// promises will not happen.
    #[test]
    fn refuses_to_revoke_the_last_live_user_id_when_another_is_already_revoked() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        revoke_user_id(
            &store,
            &fingerprint,
            "Alice <alice@work.example>",
            "left the job",
            None,
        )
        .unwrap();

        let refused = revoke_user_id(&store, &fingerprint, "Alice <alice@example.org>", "", None)
            .map(|_| ())
            .expect_err("retired the only identity the key had left");
        assert!(
            refused.to_string().contains("only user ID"),
            "the refusal must say why: {refused}"
        );

        let ids = cert::user_ids(&store.secret_cert(&fingerprint).unwrap());
        assert!(
            ids.iter()
                .any(|u| u.text == "Alice <alice@example.org>" && !u.revoked),
            "a refused revocation must not reach the store"
        );
    }

    /// A store holding nothing but `secret` with its signatures taken away,
    /// which leaves a certificate the standard policy cannot evaluate:
    /// `with_policy` wants a binding signature for the primary key and there is
    /// none. Sequoia keeps the names, as it keeps any user ID with no binding.
    ///
    /// That is the same state, as far as this guard can tell, as the key the
    /// guard is really about: one whose self-signatures are all SHA-1, which
    /// the standard policy has rejected on a user ID binding since February
    /// 2023. The SHA-1 key is what a test would rather use and cannot — the
    /// crypto backend refuses to make a SHA-1 signature to order — and what the
    /// guard sees of either is the one thing that matters, a `with_policy` that
    /// fails.
    ///
    /// A store of its own because `insert_secret` merges with whatever the
    /// secret file already holds, as it must: a store that had already seen the
    /// signed certificate would hand the signatures straight back, and the
    /// premise this rests on is asserted against what the store returns rather
    /// than what was handed to it.
    fn stored_unreadable(secret: &Cert) -> (tempfile::TempDir, Store) {
        // Through the TSK, because `Cert::into_packets` hands back the public
        // half alone and the store will not take a certificate with no secret
        // in it.
        let stripped = Cert::from_packets(
            secret
                .as_tsk()
                .into_packets()
                .filter(|packet| !matches!(packet, Packet::Signature(_))),
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("certs.d"), dir.path().join("secrets")).unwrap();
        store.insert_secret(&stripped).unwrap();
        assert!(
            store
                .secret_cert(&secret.fingerprint().to_hex())
                .unwrap()
                .with_policy(&policy(), None)
                .is_err(),
            "the stored certificate must be one the policy cannot read, or this proves nothing"
        );
        (dir, store)
    }

    /// The guard has to know which identities are still standing, and on a
    /// certificate the standard policy cannot evaluate there is no answer to
    /// that. Refusing outright there would take away the only way this app
    /// offers of retiring an address on a legacy key: the details dialog still
    /// lists such a key's identities and still offers Revoke on every row of
    /// it, since none of them reads as primary or as revoked, so every click
    /// would come back talking about the standard policy. The count this
    /// replaces is taken instead, which leaves that key exactly the operation
    /// it has always had — crude, but a retirement it lets through is one it
    /// has always let through.
    #[test]
    fn retiring_an_identity_still_works_on_a_key_the_policy_cannot_read() {
        let (_scratch_dir, scratch_store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();
        add_user_id(
            &scratch_store,
            &fingerprint,
            "Alice <alice@work.example>",
            None,
        )
        .unwrap();

        let (_dir, store) = stored_unreadable(&scratch_store.secret_cert(&fingerprint).unwrap());
        revoke_user_id(
            &store,
            &fingerprint,
            "Alice <alice@work.example>",
            "left the job",
            None,
        )
        .expect("a legacy key keeps the retirement it has always had");
        assert!(
            store
                .secret_cert(&fingerprint)
                .unwrap()
                .userids()
                .find(|ua| String::from_utf8_lossy(ua.userid().value())
                    == "Alice <alice@work.example>")
                .expect("the retired name stays on the key")
                .self_revocations()
                .next()
                .is_some(),
            "the retirement must reach the store"
        );

        // And the count is still a guard where it can answer at all: one
        // identity on a key nothing can read is still the only one it has.
        let last = generate(&KeyGenRequest::new("Alice <alice@example.org>"))
            .unwrap()
            .cert;
        let last_fingerprint = last.fingerprint().to_hex();
        let (_last_dir, last_store) = stored_unreadable(&last);
        let refused = revoke_user_id(
            &last_store,
            &last_fingerprint,
            "Alice <alice@example.org>",
            "",
            None,
        )
        .map(|_| ())
        .expect_err("retired the only identity a legacy key had");
        assert!(
            refused.to_string().contains("only user ID"),
            "the refusal must say why: {refused}"
        );
    }

    /// `certify`'s rule, on the path that retires an identity of your own.
    ///
    /// The details dialog renders every user ID lossily and hands that text
    /// back when Revoke is clicked, and sequoia orders user IDs by their raw
    /// bytes — so of two that display alike the lower-sorting one was retired,
    /// whichever row the user clicked. The dialog hides Revoke on the primary
    /// identity and on rows already revoked, so the click could retire an
    /// identity the user was never offered the choice of retiring, or add a
    /// second revocation to one already gone and report success while the row
    /// they clicked stayed live. Neither is undoable from here: `add_user_id`
    /// takes a `&str` and cannot put the invalid bytes back.
    #[test]
    fn revoking_a_user_id_refuses_a_name_that_matches_two_of_them() {
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // Two more user IDs, different bytes, identical rendering: 0xFE and
        // 0xFF are both invalid UTF-8 and both display as U+FFFD. A key like
        // this is imported, not made here — a legacy Latin-1 GnuPG key is the
        // usual way to come by one.
        let secret = store.secret_cert(&fingerprint).unwrap();
        let mut signer = unlock_primary(&secret, None).unwrap();
        let mut packets: Vec<Packet> = Vec::new();
        for byte in [0xFEu8, 0xFF] {
            let userid = UserID::from([b"Alice <alice@", &[byte][..], b".example>"].concat());
            let binding = SignatureBuilder::new(SignatureType::PositiveCertification)
                .sign_userid_binding(&mut signer, secret.primary_key().key(), &userid)
                .unwrap();
            packets.push(Packet::from(userid));
            packets.push(Packet::from(binding));
        }
        store
            .insert_secret(&secret.insert_packets(packets).unwrap().0)
            .unwrap();

        let displayed = String::from_utf8_lossy(
            &[b"Alice <alice@".to_vec(), vec![0xFE], b".example>".to_vec()].concat(),
        )
        .into_owned();

        let refused = revoke_user_id(&store, &fingerprint, &displayed, "", None)
            .map(|_| ())
            .expect_err("retired one of two identities that display alike");
        assert!(
            refused.to_string().contains("more than one user ID"),
            "an ambiguous identity must be refused, not guessed at: {refused}"
        );
        assert!(
            cert::user_ids(&store.secret_cert(&fingerprint).unwrap())
                .iter()
                .all(|u| !u.revoked),
            "a refused revocation must not reach the store"
        );

        // An unambiguous one is still retired, or this is only a wall.
        add_user_id(&store, &fingerprint, "Alice <alice@work.example>", None).unwrap();
        let updated = revoke_user_id(
            &store,
            &fingerprint,
            "Alice <alice@work.example>",
            "left the job",
            None,
        )
        .unwrap();
        assert!(
            cert::user_ids(&updated)
                .iter()
                .any(|u| u.text == "Alice <alice@work.example>" && u.revoked)
        );
    }

    #[test]
    fn an_unsigned_user_id_appended_in_cert_d_does_not_block_add_user_id() {
        const WORK: &str = "Alice <alice@work.example>";
        let (_dir, store, cert) = scratch();
        let fingerprint = cert.fingerprint().to_hex();

        // A stranger appends an unsigned UserID packet to Alice's public
        // certificate and it lands in cert-d (for example via keyserver refresh
        // or import).
        let (poisoned, _) = store
            .lookup(&fingerprint)
            .unwrap()
            .insert_packets(Packet::from(UserID::from(WORK)))
            .unwrap();
        store.insert(&poisoned).unwrap();

        let updated = add_user_id(&store, &fingerprint, WORK, None)
            .expect("an unsigned third-party UserID must not block add_user_id");
        assert!(
            cert::user_ids(&updated)
                .iter()
                .any(|u| u.text == WORK && !u.revoked),
            "the newly self-signed user ID must be live on the key"
        );
    }

    #[test]
    fn rebind_subkey_preserves_verified_unhashed_backsig_and_strips_junk() {
        use sequoia_openpgp::packet::signature::subpacket::{
            NotationData, NotationDataFlags, Subpacket, SubpacketTag, SubpacketValue,
        };

        let cert = generate(&KeyGenRequest::new("Alice <alice@example.org>"))
            .unwrap()
            .cert;
        let policy = policy();
        let valid = cert.with_policy(&policy, None).unwrap();
        let signing_ka = valid
            .keys()
            .subkeys()
            .for_signing()
            .next()
            .expect("generated cert has signing subkey");

        let mut primary_signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();
        let mut subkey_signer = signing_ka
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();

        // Build a GnuPG-shaped binding with a verified backsig in the unhashed
        // area alongside a stranger-injected unhashed Notation subpacket.
        let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
            .sign_primary_key_binding(
                &mut subkey_signer,
                cert.primary_key().key(),
                signing_ka.key(),
            )
            .unwrap();
        let mut builder = SignatureBuilder::from(signing_ka.binding_signature().clone());
        builder
            .hashed_area_mut()
            .remove_all(SubpacketTag::EmbeddedSignature);
        builder.unhashed_area_mut().clear();
        builder
            .unhashed_area_mut()
            .add(Subpacket::new(SubpacketValue::EmbeddedSignature(backsig), false).unwrap())
            .unwrap();
        builder
            .unhashed_area_mut()
            .add(
                Subpacket::new(
                    SubpacketValue::NotationData(NotationData::new(
                        "attacker@example.invalid",
                        b"injected",
                        NotationDataFlags::empty(),
                    )),
                    false,
                )
                .unwrap(),
            )
            .unwrap();
        let binding = builder
            .sign_subkey_binding(
                &mut primary_signer,
                cert.primary_key().key(),
                signing_ka.key(),
            )
            .unwrap();

        let when = SystemTime::now() + Duration::from_secs(5);
        let rebound = rebind_subkey(
            &mut primary_signer,
            cert.primary_key().key(),
            signing_ka.key(),
            &binding,
            Some(when + Duration::from_secs(3600)),
            when,
        )
        .unwrap();

        assert_eq!(
            rebound
                .unhashed_area()
                .subpackets(SubpacketTag::EmbeddedSignature)
                .count(),
            1,
            "verified unhashed back-signature must be preserved"
        );
        assert_eq!(
            rebound
                .unhashed_area()
                .subpackets(SubpacketTag::NotationData)
                .count(),
            0,
            "arbitrary third-party unhashed subpackets must be stripped"
        );
    }

    #[test]
    fn set_expiry_strips_injected_unhashed_subpackets_from_all_bindings() {
        use sequoia_openpgp::packet::signature::subpacket::{
            NotationData, NotationDataFlags, Subpacket, SubpacketTag, SubpacketValue,
        };

        let (_dir, store, cert) = scratch();
        let fp = cert.fingerprint().to_hex();

        // Inject a third-party unhashed NotationData into every self-signature
        // on the public copy in cert-d (simulating in-transit tampering).
        let mut tampered_packets = Vec::new();
        for mut pkt in cert.clone().strip_secret_key_material().into_packets() {
            if let Packet::Signature(ref mut sig) = pkt {
                let _ = sig.unhashed_area_mut().add(
                    Subpacket::new(
                        SubpacketValue::NotationData(NotationData::new(
                            "attacker@example.invalid",
                            b"injected",
                            NotationDataFlags::empty(),
                        )),
                        false,
                    )
                    .unwrap(),
                );
            }
            tampered_packets.push(pkt);
        }
        let tampered = Cert::from_packets(tampered_packets.into_iter()).unwrap();
        store.insert(&tampered).unwrap();

        let updated = set_expiry(&store, &fp, Some(Duration::from_secs(86400 * 30)), None).unwrap();
        let p = policy();
        let valid = updated.with_policy(&p, None).unwrap();
        assert_eq!(
            valid
                .primary_key()
                .binding_signature()
                .unhashed_area()
                .subpackets(SubpacketTag::NotationData)
                .count(),
            0,
            "primary binding must not inherit injected unhashed subpackets"
        );
        for ua in valid.userids() {
            assert_eq!(
                ua.binding_signature()
                    .unhashed_area()
                    .subpackets(SubpacketTag::NotationData)
                    .count(),
                0,
                "user ID binding must not inherit injected unhashed subpackets"
            );
        }
        for ka in valid.keys().subkeys() {
            assert_eq!(
                ka.binding_signature()
                    .unhashed_area()
                    .subpackets(SubpacketTag::NotationData)
                    .count(),
                0,
                "subkey binding must not inherit injected unhashed subpackets"
            );
        }
    }
}
