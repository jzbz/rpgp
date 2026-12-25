//! The one place a secret key is unlocked, and the one place that says whether
//! a secret is real key material at all.
//!
//! Choosing *which* key to use is deliberately not here. Signing, certification
//! and decryption each want a different key, and they disagree about what
//! counts as usable — decryption accepts expired and revoked keys on purpose,
//! because revoking a key withdraws it for future use and does not burn the
//! archive. Folding those filters together would silently change which subkey
//! an operation reaches for, so each caller still selects its own.
//!
//! What every caller does share is the last step: if the key is
//! passphrase-protected, decrypt it, then turn it into something that can sign
//! or decrypt. That is what lives here — so that if key material ever moves out
//! of this process, this is the file that changes. It is also where a secret
//! that sequoia decrypts leniently or refuses is validated and canonicalized;
//! see [`unlock`].
//!
//! Nothing here caches. A key is unlocked for one operation and dropped, and
//! sequoia zeroes it on the way out. The only exception is `cfb_plaintext`
//! inside `recover`, which runs only when sequoia itself refuses a version 4
//! CFB iterated-S2K SHA-1 secret (wrong passphrase or damaged ciphertext); see
//! [`crate::store`] for what that does and does not protect against.

use std::io::Read;

use sequoia_openpgp::crypto::mem::Protected;
use sequoia_openpgp::crypto::mpi::{self, ProtectedMPI, SecretKeyChecksum};
use sequoia_openpgp::crypto::symmetric::{self, BlockCipherMode, UnpaddingMode};
use sequoia_openpgp::crypto::{Decryptor, KeyPair, Password, S2K, SessionKey, Signer};
use sequoia_openpgp::packet::Key;
use sequoia_openpgp::packet::key::{
    Encrypted, KeyParts, KeyRole, SecretKeyMaterial, SecretParts, Unencrypted,
};
use sequoia_openpgp::parse::{Cookie, buffered_reader};
use sequoia_openpgp::policy::S2KContext;
use sequoia_openpgp::types::{HashAlgorithm, PublicKeyAlgorithm};
use zeroize::Zeroizing;

use crate::error::{Error, Result, Unusable};

/// What a request's `Debug` shows in place of the passphrase it carries.
///
/// `Zeroizing` is `#[repr(transparent)]` and its `Debug` delegates straight to
/// the inner `String`, so a derived `Debug` renders the passphrase verbatim
/// into whatever formats the request. Nothing does today; the point is that a
/// `dbg!` or an error that captured a request would, and a type carrying a
/// secret should not depend on nobody ever doing that. So every request that
/// carries one, [`crate::keygen::KeyGenRequest`],
/// [`crate::certify::CertifyRequest`] and [`crate::revoke::RevokeRequest`],
/// writes its `Debug` out and puts this where the passphrase would be.
pub(crate) fn redacted(password: &Option<Zeroizing<String>>) -> &'static str {
    match password {
        Some(_) => "<redacted>",
        None => "None",
    }
}

/// The largest exponent of the Argon2 memory size, in KiB, that rpgp will
/// allocate for a single key-derivation attempt (2^21 KiB = 2 GiB, matching
/// RFC 9580 / RFC 9106's first recommended parameter set).
pub(crate) const MAX_ARGON2_M: u8 = 21;

/// Maximum Argon2 work per attempt in KiB-passes (`t * 2^m`, 2^21 = 2 GiB
/// hashed once).
pub(crate) const MAX_ARGON2_WORK: u64 = 1 << 21;

/// Verify that `s2k`, if it is `S2K::Argon2`, stays within RFC 9580's 2 GiB /
/// `2^21` KiB-passes ceiling and has non-zero `t` and `p`.
pub(crate) fn check_argon2(s2k: &S2K) -> Result<()> {
    let &S2K::Argon2 { t, p, m, .. } = s2k else {
        return Ok(());
    };
    if t == 0 || p == 0 {
        return Err(Error::invalid(
            "this key's Argon2 password hashing has invalid parameters",
        ));
    }
    if m > MAX_ARGON2_M {
        return Err(Error::invalid(format!(
            "this key's password hashing asks for 2^{m} KiB of memory, above the 2 GiB rpgp will allocate"
        )));
    }
    let work = u64::from(t) * (1u64 << m);
    if work > MAX_ARGON2_WORK {
        let mib = (1u64 << m) / 1024;
        return Err(Error::invalid(format!(
            "this key's password hashing asks for {mib} MiB of memory hashed {t} times over, more work than rpgp will spend"
        )));
    }
    Ok(())
}

/// Whether `secret` is key material this process could ever use, as opposed to
/// a placeholder standing where key material is not.
///
/// GnuPG writes a stub wherever an export carries no key material: `gnu-dummy`
/// for the primary that `gpg --export-secret-subkeys` deliberately leaves out,
/// and `divert-to-card` for a key that lives on a smartcard, whose secret half
/// gpg could not export even if asked to. Both are secret-key packets with the
/// private S2K type 101, so sequoia parses them as an encrypted secret and
/// `has_secret` — and therefore `Cert::is_tsk` — is true of them. No passphrase
/// opens either. Ask this instead of `has_secret` wherever the answer decides
/// whether an operation can proceed, or which of two copies of a key to keep.
///
/// Encryption alone is not the question, which is why this is not
/// `!is_encrypted`: an ordinary passphrase-protected key is real material that
/// the user can open. The test is [`S2K::is_supported`], not a match on the
/// variants, because `S2K` is `#[non_exhaustive]` and `is_supported` is false
/// for exactly the two kinds that carry no derivation sequoia can run,
/// `Private` and `Unknown`.
///
/// [`S2K::is_supported`]: sequoia_openpgp::crypto::S2K::is_supported
pub fn is_usable(secret: &SecretKeyMaterial) -> bool {
    match secret {
        SecretKeyMaterial::Unencrypted(_) => true,
        SecretKeyMaterial::Encrypted(encrypted) => encrypted.s2k().is_supported(),
    }
}

/// The curve name if `key` is an elliptic-curve key whose curve this build
/// does not support (such as Brainpool or an unknown curve OID).
pub(crate) fn unsupported_curve<P: KeyParts, R: KeyRole>(key: &Key<P, R>) -> Option<String> {
    match key.mpis() {
        mpi::PublicKey::EdDSA { curve, .. }
        | mpi::PublicKey::ECDSA { curve, .. }
        | mpi::PublicKey::ECDH { curve, .. }
            if !curve.is_supported() =>
        {
            Some(curve.to_string())
        }
        _ => None,
    }
}

/// Whether this build supports both `key`'s public-key algorithm and (for ECC
/// keys) its elliptic curve.
pub(crate) fn key_is_supported<P: KeyParts, R: KeyRole>(key: &Key<P, R>) -> bool {
    key.pk_algo().is_supported() && unsupported_curve(key).is_none()
}

/// Whether `key` carries usable local secret key material.
///
/// Like [`is_usable`], plus for unencrypted secrets on supported algorithms and
/// curves it checks [`belongs_to`] so forged or dummy plaintext MPIs cannot
/// masquerade as usable local secrets or block fallback to gpg-agent.
pub(crate) fn is_usable_key<P: KeyParts, R: KeyRole>(key: &Key<P, R>) -> bool {
    match key.optional_secret() {
        Some(SecretKeyMaterial::Unencrypted(unencrypted)) => {
            !key_is_supported(key) || belongs_to(key, unencrypted)
        }
        Some(other) => is_usable(other),
        None => false,
    }
}

/// Whether this process can sign with `key` itself, without gpg-agent: its
/// secret half is here as key material rather than a stub ([`is_usable_key`]),
/// and its algorithm and curve are ones this build supports.
///
/// Asked of the primary key by [`crate::certify::certify`], which goes to the
/// agent for the primary when the answer is no, and by what tells the Certify
/// button which keys the store can certify with, `primary_secret` on
/// [`crate::CertSummary`], so that the two cannot come apart.
pub fn can_sign_here<P: KeyParts, R: KeyRole>(key: &Key<P, R>) -> bool {
    key_is_supported(key) && is_usable_key(key)
}

/// Decrypt `key` if it is passphrase-protected, otherwise hand it back as-is.
///
/// A missing passphrase is an error rather than an attempt with an empty one:
/// the caller has a key it cannot use, and saying so beats a decrypt failure
/// that reads like a wrong passphrase.
///
/// Generic over the key's role, and that is load-bearing rather than tidiness.
/// An RFC 9580 key's secret is AEAD-protected, and the packet tag that goes
/// into the AEAD schedule depends on whether the key is a primary or a subkey.
/// A key whose role has been erased with `role_into_unspecified` cannot supply
/// that tag, and sequoia refuses it: *cannot decrypt key with unspecified
/// role*. RFC 4880 keys use CFB, never consult the role, and so hide the
/// problem. Take the caller's role and give it back rather than flattening it.
///
/// A secret that sequoia decrypts or refuses is still checked before it is
/// handed back. From 2.3 on, GnuPG protects an elliptic-curve secret for
/// export with a length that counts every bit of the bytes it stores it in,
/// leading zero bits included, where OpenPGP counts from the first bit set.
/// Since 2.5.0, sequoia parses secret MPIs leniently (`MPI::from_wire`), so it
/// opens those keys natively — but it also preserves the non-canonical bit
/// count on the returned `ProtectedMPI` and skips checks on unused leading
/// bits, scalar length against the curve's field, curve support, and whether
/// the decrypted scalar actually belongs to the public key.
///
/// So [`validate_unlocked`] checks what sequoia decrypted:
///
/// - A well-formed secret on a supported curve is handed back as-is (checking
///   scalar length against the curve's field and reporting unsupported curves
///   such as Brainpool as [`Error::KeyUnusable`]).
/// - A non-canonical elliptic-curve secret whose declared length only
///   overstates it (GnuPG's shape) under version 4 CFB with an iterated S2K,
///   within the curve's field size, is canonicalized (`ProtectedMPI::new`) and
///   handed back only once [`belongs_to`] confirms it matches the public key.
/// - Anything else that was authenticated (AEAD or SHA-1 checksum) — an
///   understated MPI length with non-zero unused bits, a scalar longer than
///   its curve's field, a non-canonical MPI under AEAD, or a secret that does
///   not belong to the public key — is [`Error::KeyUnusable`]: the passphrase
///   is right, and the key is damaged (or on an unsupported curve).
/// - Under a 16-bit checksum, anything short of a secret proven to be the
///   key's is still refused as a wrong passphrase: one wrong passphrase in
///   65,536 passes a 16-bit sum, which is too often to call a key damaged.
///
/// When sequoia itself refuses `encrypted`, [`recover`] checks whether the
/// passphrase was actually right (an AEAD secret that failed after
/// authenticating, or a version 4 CFB / iterated-S2K secret whose SHA-1
/// checksum holds over unparseable bytes) and reports [`Error::KeyUnusable`]
/// instead of a wrong passphrase.
///
/// None of this writes anything. The secret key file stays as GnuPG wrote it.
pub fn unlock<R: KeyRole>(
    key: Key<SecretParts, R>,
    password: Option<&str>,
) -> Result<Key<SecretParts, R>> {
    let SecretKeyMaterial::Encrypted(encrypted) = key.secret() else {
        // Saying nothing here would be worse than pedantic. The operation
        // succeeds either way, so a passphrase typed against a key that has
        // none looks accepted — and the next time it is typed wrongly against
        // a key that *is* protected, the failure is a surprise. It usually
        // means the wrong key is selected.
        if password.is_some_and(|p| !p.is_empty()) {
            return Err(Error::invalid(
                "this key has no passphrase; leave the passphrase field empty",
            ));
        }
        if let SecretKeyMaterial::Unencrypted(unencrypted) = key.secret() {
            if let Some(curve) = unsupported_curve(&key) {
                return Err(Error::KeyUnusable {
                    name: key.fingerprint().to_hex(),
                    why: Unusable::Unsupported(curve),
                });
            }
            if key_is_supported(&key) && !belongs_to(&key, unencrypted) {
                return Err(Error::KeyUnusable {
                    name: key.fingerprint().to_hex(),
                    why: Unusable::Damaged,
                });
            }
        }
        return Ok(key);
    };
    let password: Password = password
        .filter(|p| !p.is_empty())
        .ok_or_else(|| Error::invalid("this key is passphrase-protected"))?
        .into();
    check_argon2(encrypted.s2k())?;
    // Sequoia's AEAD secret-key parser accepts truncated ciphertexts shorter
    // than the AEAD authentication tag, which triggers `debug_assert_eq!` in
    // the RustCrypto AEAD backend during `Encrypted::decrypt`. Refuse those
    // before entering `decrypt`.
    if let Some(aead) = encrypted.aead_algo()
        && let Ok(digest_size) = aead.digest_size()
        && encrypted
            .ciphertext()
            .is_ok_and(|ct| ct.len() < digest_size)
    {
        return Err(Error::OpenPgp(
            sequoia_openpgp::Error::InvalidArgument("Failed to decrypt secret key".into()).into(),
        ));
    }
    // What `Key::decrypt_secret` does, taken apart so that both what sequoia
    // leniently accepts and what it refuses can be validated before returning.
    let secret = match encrypted.decrypt(&key, &password) {
        Ok(secret) => validate_unlocked(&key, encrypted, secret)?,
        Err(refused) => recover(&key, encrypted, &password, refused)?,
    };
    Ok(key.add_secret(secret.into()).0)
}

/// [`unlock`], for a caller working through a list of candidate keys.
///
/// `Ok(None)` where [`unlock`] would return an error, because a key that cannot
/// be opened is a reason to try the next one rather than to give up. The
/// decryption path needs this: a message may name several recipients, and only
/// one of them has to work.
///
/// That includes [`unlock`]'s objection to a passphrase supplied for a key that
/// has none. There the caller named one key and one passphrase, so a mismatch
/// is worth reporting; here the same secret is tried against every candidate
/// key and against the message's own passwords, so it carries no such claim.
///
/// It does not include [`Error::KeyUnusable`], whose reason comes back as the
/// error. That key did open, so there is no point offering it the other
/// candidates, and passing over it in silence is what left the user to be told
/// that the passphrase entered does not unlock it.
pub fn try_unlock<R: KeyRole>(
    key: Key<SecretParts, R>,
    password: Option<&str>,
) -> std::result::Result<Option<Key<SecretParts, R>>, Unusable> {
    match unlock(key, password) {
        Ok(key) => Ok(Some(key)),
        Err(Error::KeyUnusable { why, .. }) => Err(why),
        Err(_) => Ok(None),
    }
}

/// Validate and canonicalize secret key material that sequoia decrypted.
///
/// Since sequoia 2.5.0, `ProtectedMPI::parse` accepts non-canonical MPIs
/// leniently (`MPI::from_wire`), including leading zero bits (GnuPG's export
/// format), non-zero unused bits, scalars longer than the curve's field, and
/// secrets on unsupported curves. This enforces rPGP's stricter contract on
/// what sequoia hands back; see [`unlock`].
fn validate_unlocked<R: KeyRole>(
    key: &Key<SecretParts, R>,
    encrypted: &Encrypted,
    secret: Unencrypted,
) -> Result<Unencrypted> {
    let unusable = |why| Error::KeyUnusable {
        name: key.fingerprint().to_hex(),
        why,
    };
    let authenticated =
        encrypted.aead_algo().is_some() || encrypted.checksum() == Some(SecretKeyChecksum::SHA1);
    let gnupg_protection = encrypted.aead_algo().is_none()
        && key.version() == 4
        && encrypted.checksum().is_some()
        && matches!(encrypted.s2k(), S2K::Iterated { .. });
    let wrong_passphrase = || {
        Error::OpenPgp(
            sequoia_openpgp::Error::InvalidArgument("Failed to decrypt secret key".into()).into(),
        )
    };
    let reject = |why: Unusable| -> Error {
        if authenticated {
            unusable(why)
        } else {
            wrong_passphrase()
        }
    };

    enum EcCheck {
        NotEc {
            well_formed: bool,
        },
        Ec {
            overstated: bool,
            understated: bool,
            overlong: bool,
            unsupported: Option<String>,
            canonical: Option<Unencrypted>,
        },
    }

    let check = secret.map(|mpis| match (mpis, key.mpis()) {
        (mpi::SecretKeyMaterial::EdDSA { scalar }, mpi::PublicKey::EdDSA { curve, .. })
        | (mpi::SecretKeyMaterial::ECDSA { scalar }, mpi::PublicKey::ECDSA { curve, .. })
        | (mpi::SecretKeyMaterial::ECDH { scalar }, mpi::PublicKey::ECDH { curve, .. }) => {
            let wire_bits = scalar.wire_bits();
            let bits = scalar.bits();
            let understated = bits > wire_bits;
            let overstated = wire_bits > bits;
            let overlong = curve
                .field_size()
                .is_ok_and(|size| scalar.value().len() > size);
            let unsupported = (!curve.is_supported()).then(|| curve.to_string());
            let canonical = if overstated && !overlong && unsupported.is_none() {
                let clean = ProtectedMPI::new(scalar.value());
                let material = match mpis {
                    mpi::SecretKeyMaterial::EdDSA { .. } => {
                        mpi::SecretKeyMaterial::EdDSA { scalar: clean }
                    }
                    mpi::SecretKeyMaterial::ECDSA { .. } => {
                        mpi::SecretKeyMaterial::ECDSA { scalar: clean }
                    }
                    mpi::SecretKeyMaterial::ECDH { .. } => {
                        mpi::SecretKeyMaterial::ECDH { scalar: clean }
                    }
                    _ => unreachable!(),
                };
                Some(Unencrypted::from(material))
            } else {
                None
            };
            EcCheck::Ec {
                overstated,
                understated,
                overlong,
                unsupported,
                canonical,
            }
        }
        (mpi::SecretKeyMaterial::RSA { d, p, q, u }, _) => EcCheck::NotEc {
            well_formed: d.well_formed() && p.well_formed() && q.well_formed() && u.well_formed(),
        },
        (mpi::SecretKeyMaterial::DSA { x }, _) | (mpi::SecretKeyMaterial::ElGamal { x }, _) => {
            EcCheck::NotEc {
                well_formed: x.well_formed(),
            }
        }
        _ => EcCheck::NotEc { well_formed: true },
    });

    match check {
        EcCheck::NotEc { well_formed: true } => Ok(secret),
        EcCheck::NotEc { well_formed: false } => Err(reject(Unusable::Damaged)),
        EcCheck::Ec {
            overstated,
            understated,
            overlong,
            unsupported,
            canonical,
        } => {
            // Length / format damage is reported ahead of an unsupported curve:
            // a curve's field size is known whether or not its arithmetic is.
            if understated || overlong {
                return Err(reject(Unusable::Damaged));
            }
            if overstated && !gnupg_protection {
                return Err(if encrypted.aead_algo().is_some() {
                    unusable(Unusable::Damaged)
                } else {
                    wrong_passphrase()
                });
            }
            if let Some(curve) = unsupported {
                return Err(reject(Unusable::Unsupported(curve)));
            }
            if let Some(canonical) = canonical {
                if belongs_to(key, &canonical) {
                    return Ok(canonical);
                }
                return Err(reject(Unusable::Damaged));
            }
            Ok(secret)
        }
    }
}

/// What [`unlock`]'s passphrase really met when sequoia refused `encrypted`.
/// [`unlock`] says what comes back for what.
fn recover<R: KeyRole>(
    key: &Key<SecretParts, R>,
    encrypted: &Encrypted,
    password: &Password,
    refused: anyhow::Error,
) -> Result<Unencrypted> {
    let unusable = |why| Error::KeyUnusable {
        name: key.fingerprint().to_hex(),
        why,
    };

    if encrypted.aead_algo().is_some() {
        return Err(if parsed_after_authenticating(&refused) {
            unusable(Unusable::Damaged)
        } else {
            refused.into()
        });
    }

    // A version 4 CFB secret under an iterated S2K whose SHA-1 checksum holds
    // over bytes sequoia still could not parse (e.g. a truncated MPI or
    // trailing bytes) was opened by the right passphrase, so report it as
    // damaged rather than a wrong passphrase.
    let (4, Some(SecretKeyChecksum::SHA1), S2K::Iterated { .. }) =
        (key.version(), encrypted.checksum(), encrypted.s2k())
    else {
        return Err(refused.into());
    };
    let Some(plaintext) = cfb_plaintext(encrypted, password) else {
        return Err(refused.into());
    };
    if checksummed(&plaintext, SecretKeyChecksum::SHA1).is_some() {
        return Err(unusable(Unusable::Damaged));
    }
    Err(refused.into())
}

/// Whether an AEAD-protected secret was refused only after it had been
/// authenticated, which a wrong passphrase cannot get past.
///
/// In sequoia 2.5.x `Encrypted::decrypt` decrypts and authenticates the whole
/// secret before it parses any of it. A failed authentication is
/// `ManipulatedMessage` from EAX, and the AEAD crate's own error from OCB and
/// GCM; what the parse refuses is a malformed MPI, or the end of the secret
/// reached before a length it declares, and nothing ahead of the parse
/// returns either.
fn parsed_after_authenticating(refused: &anyhow::Error) -> bool {
    matches!(
        refused.downcast_ref::<sequoia_openpgp::Error>(),
        Some(sequoia_openpgp::Error::MalformedMPI(_))
    ) || refused
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
}

/// `encrypted`, decrypted with the key `password` derives, as sequoia's own
/// `Encrypted::decrypt` decrypts CFB: with a zero IV, and the first block,
/// which is the real IV encrypted, dropped.
///
/// Sequoia offers CFB only through `symmetric::Decryptor`, which feeds the
/// decryption through an ordinary buffered reader, so a copy of the secret is
/// left in memory that is freed without being cleared, where sequoia's own
/// path leaves at most a partial block of it. What this function keeps is all
/// in `Protected`. The copy it cannot reach is the price of reading a key
/// sequoia will not, and a key that sequoia does read never comes here with
/// the right passphrase.
fn cfb_plaintext(encrypted: &Encrypted, password: &Password) -> Option<Protected> {
    let algo = encrypted.algo();
    let block = algo.block_size().ok()?;
    let ciphertext = encrypted.ciphertext().ok()?;
    let mut plaintext = Protected::new(ciphertext.len().checked_sub(block)?);
    let derived = encrypted
        .s2k()
        .derive_key_with_policy(
            password,
            algo.key_size().ok()?,
            &crate::policy(),
            S2KContext::Key,
        )
        .ok()?;
    let mut decryptor = symmetric::Decryptor::new(
        algo,
        BlockCipherMode::CFB,
        UnpaddingMode::None,
        &derived,
        None,
        buffered_reader::Memory::with_cookie(ciphertext, Cookie::default()),
    )
    .ok()?;
    decryptor.read_exact(&mut Protected::new(block)).ok()?;
    decryptor.read_exact(&mut plaintext).ok()?;
    Some(plaintext)
}

/// The secret's MPIs, the front of `plaintext`, if the checksum that ends it
/// is right over them as they were written, whatever lengths they declare.
fn checksummed(plaintext: &[u8], checksum: SecretKeyChecksum) -> Option<&[u8]> {
    let length = match checksum {
        SecretKeyChecksum::SHA1 => 20,
        SecretKeyChecksum::Sum16 => 2,
    };
    let (mpis, sum) = plaintext.split_at(plaintext.len().checked_sub(length)?);
    let right = match checksum {
        SecretKeyChecksum::SHA1 => {
            let mut hash = HashAlgorithm::SHA1.context().ok()?.for_digest();
            hash.update(mpis);
            let mut digest = [0; 20];
            hash.digest(&mut digest).ok()?;
            digest[..] == *sum
        }
        SecretKeyChecksum::Sum16 => {
            let total = mpis.iter().fold(0u16, |t, &b| t.wrapping_add(b.into()));
            total.to_be_bytes()[..] == *sum
        }
    };
    right.then_some(mpis)
}

/// Whether `secret` is the secret half of `key`: whether what it signs, the
/// public key verifies, or what the public key encrypts, it opens.
///
/// Asked by using the secret, because using it is what this build can do on
/// every curve it supports. That is also the question that matters, since a
/// secret that answers it is one the operation after this can use. On
/// Curve25519 it answers up to the bits X25519 sets and clears in a scalar
/// before using it, as sequoia's own path does for a canonical secret.
pub(crate) fn belongs_to<P: KeyParts, R: KeyRole>(key: &Key<P, R>, secret: &Unencrypted) -> bool {
    let public = key.parts_as_public();
    let Ok(mut pair) = KeyPair::new(public.clone().role_into_unspecified(), secret.clone()) else {
        return false;
    };
    #[allow(deprecated)]
    match key.pk_algo() {
        PublicKeyAlgorithm::EdDSA
        | PublicKeyAlgorithm::Ed25519
        | PublicKeyAlgorithm::Ed448
        | PublicKeyAlgorithm::ECDSA
        | PublicKeyAlgorithm::DSA
        | PublicKeyAlgorithm::RSAEncryptSign
        | PublicKeyAlgorithm::RSASign
        | PublicKeyAlgorithm::MLDSA65_Ed25519
        | PublicKeyAlgorithm::MLDSA87_Ed448
        | PublicKeyAlgorithm::SLHDSA128s
        | PublicKeyAlgorithm::SLHDSA128f
        | PublicKeyAlgorithm::SLHDSA256s => {
            let (hash, digest): (HashAlgorithm, &[u8]) = match key.pk_algo() {
                PublicKeyAlgorithm::MLDSA87_Ed448 | PublicKeyAlgorithm::SLHDSA256s => {
                    (HashAlgorithm::SHA512, &[0x5a; 64])
                }
                _ => (HashAlgorithm::SHA256, &[0x5a; 32]),
            };
            pair.sign(hash, digest)
                .and_then(|signature| public.verify(&signature, hash, digest))
                .is_ok()
        }
        PublicKeyAlgorithm::ECDH
        | PublicKeyAlgorithm::X25519
        | PublicKeyAlgorithm::X448
        | PublicKeyAlgorithm::RSAEncrypt
        | PublicKeyAlgorithm::MLKEM768_X25519
        | PublicKeyAlgorithm::MLKEM1024_X448 => SessionKey::new(32)
            .and_then(|sent| {
                let opened = pair.decrypt(&public.encrypt(&sent)?, Some(sent.len()))?;
                Ok(opened == sent)
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Unlock a key and turn it into a keypair.
pub fn keypair<R: KeyRole>(key: Key<SecretParts, R>, password: Option<&str>) -> Result<KeyPair> {
    Ok(unlock(key, password)?.into_keypair()?)
}

/// Unlock a key and box it as a signer.
///
/// The boxed form is what the callers that may instead fall back to gpg-agent
/// need, since an agent-backed signer is a different concrete type.
pub fn signer<R: KeyRole>(
    key: Key<SecretParts, R>,
    password: Option<&str>,
) -> Result<Box<dyn Signer + Send + Sync>> {
    Ok(Box::new(keypair(key, password)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{KeyGenRequest, generate};
    use sequoia_openpgp::crypto::symmetric::{Encryptor, PaddingMode};
    use sequoia_openpgp::packet::key::{Key4, Key6, SubordinateRole};
    use sequoia_openpgp::types::{AEADAlgorithm, Curve, SymmetricAlgorithm};
    use std::io::Write;

    fn primary(
        request: &KeyGenRequest,
    ) -> Key<SecretParts, sequoia_openpgp::packet::key::PrimaryRole> {
        generate(request)
            .unwrap()
            .cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
    }

    /// Encryption is not what makes a secret unusable; being a placeholder is.
    ///
    /// Stated directly as well as through the store, because [`is_usable`]
    /// decides what a caller may attempt, and the three answers belong in one
    /// place: unprotected material is usable, passphrase-protected material is
    /// usable once the passphrase is supplied, and a stub never is.
    #[test]
    fn a_protected_secret_is_usable_material_and_a_stub_is_not() {
        let unprotected = primary(&KeyGenRequest::new("Alice <alice@example.org>"));
        assert!(is_usable(unprotected.secret()));

        let mut request = KeyGenRequest::new("Alice <alice@example.org>");
        request.password = Some("correct horse".to_string().into());
        let protected = primary(&request);
        assert!(protected.secret().is_encrypted());
        assert!(
            is_usable(protected.secret()),
            "a passphrase-protected secret is material the user can open"
        );

        // A `gnu-dummy` stub: the private S2K type 101, whose parameters are a
        // hash-algorithm byte, `GNU`, and the mode, with no key material
        // behind it. `tests/gnupg_stubs.rs` pins this shape against a real gpg
        // export; what matters here is only that the S2K is the private kind.
        let stub = SecretKeyMaterial::Encrypted(Encrypted::new(
            S2K::Private {
                tag: 101,
                parameters: Some(vec![0, b'G', b'N', b'U', 1].into()),
            },
            0.into(),
            Some(mpi::SecretKeyChecksum::Sum16),
            Vec::new().into(),
        ));
        assert!(
            stub.is_encrypted(),
            "which is why `is_encrypted` cannot answer this question"
        );
        assert!(!is_usable(&stub));
    }

    #[test]
    fn an_unprotected_key_needs_no_passphrase() {
        let key = primary(&KeyGenRequest::new("Alice <alice@example.org>"));
        assert!(!key.secret().is_encrypted());
        assert!(unlock(key.clone(), None).is_ok());
        assert!(unlock(key.clone(), Some("")).is_ok());

        // A passphrase for a key that has none is refused rather than ignored:
        // silently accepting it makes the field look checked when it is not.
        assert!(unlock(key.clone(), Some("hunter2")).is_err());
        // But not when walking candidates, where the same secret is offered to
        // every key and to the message's own passwords.
        assert!(matches!(try_unlock(key, Some("hunter2")), Ok(None)));
    }

    #[test]
    fn a_protected_key_round_trips() {
        let mut request = KeyGenRequest::new("Alice <alice@example.org>");
        request.password = Some("correct horse".to_string().into());
        let key = primary(&request);
        assert!(key.secret().is_encrypted());

        assert!(keypair(key.clone(), Some("correct horse")).is_ok());

        // The three ways it can go wrong all have to fail, and `try_unlock`
        // has to report them as "skip this key" rather than propagating.
        for wrong in [None, Some(""), Some("hunter2")] {
            assert!(
                unlock(key.clone(), wrong).is_err(),
                "{wrong:?} should not unlock"
            );
            assert!(
                matches!(try_unlock(key.clone(), wrong), Ok(None)),
                "{wrong:?} should be skipped"
            );
        }
    }

    /// No request that carries a passphrase prints it when formatted.
    ///
    /// Certify's and Revoke's used to derive `Debug`, which went through
    /// `Zeroizing`'s own and printed the passphrase in full, while the key
    /// generation request beside them had already been written out not to.
    /// Everything else in each still prints, so the output is not simply blank.
    #[test]
    fn no_request_prints_the_passphrase_it_carries() {
        use crate::certify::CertifyRequest;
        use crate::revoke::RevokeRequest;

        const PASSPHRASE: &str = "correct horse battery staple";
        let passphrase = || Some(Zeroizing::new(PASSPHRASE.to_string()));

        let mut keygen = KeyGenRequest::new("Alice <alice@example.org>");
        keygen.password = passphrase();
        let mut certify = CertifyRequest::new("CERTIFIER", "TARGET");
        certify.password = passphrase();
        let mut revoke = RevokeRequest::new("FINGERPRINT");
        revoke.message = "moved to a new key".to_string();
        revoke.password = passphrase();

        for (printed, shown) in [
            (format!("{keygen:?}"), "Alice <alice@example.org>"),
            (format!("{certify:?}"), "TARGET"),
            (format!("{revoke:?}"), "moved to a new key"),
        ] {
            assert!(
                !printed.contains(PASSPHRASE),
                "a request printed its passphrase: {printed}"
            );
            assert!(printed.contains("<redacted>"), "{printed}");
            assert!(printed.contains(shown), "{printed}");
        }

        certify.password = None;
        assert!(
            !format!("{certify:?}").contains("<redacted>"),
            "a request with no passphrase should not claim to hide one"
        );
    }

    /// What the keys below are protected with.
    const PASSWORD: &str = "correct horse";

    /// A fresh key of every elliptic-curve shape this build can use.
    ///
    /// The P-521 ones are drawn again until their scalar fills all 66 bytes
    /// of the curve's field, as about half do. That is a secret as long as
    /// its curve allows, which `repaired` has to take, where one byte more is
    /// one it has to refuse; left to chance, half the runs would not ask.
    fn every_curve() -> Vec<Key<SecretParts, SubordinateRole>> {
        [
            (true, Curve::Ed25519),
            (false, Curve::Cv25519),
            (true, Curve::NistP256),
            (false, Curve::NistP256),
            (true, Curve::NistP384),
            (false, Curve::NistP384),
            (true, Curve::NistP521),
            (false, Curve::NistP521),
        ]
        .into_iter()
        .map(|(for_signing, curve)| {
            std::iter::repeat_with(|| -> Key<SecretParts, SubordinateRole> {
                Key4::generate_ecc(for_signing, curve.clone())
                    .unwrap()
                    .into()
            })
            .find(|key| curve != Curve::NistP521 || scalar(key).len() == 66)
            .unwrap()
        })
        .collect()
    }

    /// Which of [`every_curve`] `key` is, for a failure to name.
    fn shape<R: KeyRole>(key: &Key<SecretParts, R>) -> String {
        match key.mpis() {
            mpi::PublicKey::EdDSA { curve, .. }
            | mpi::PublicKey::ECDSA { curve, .. }
            | mpi::PublicKey::ECDH { curve, .. } => format!("{} on {curve}", key.pk_algo()),
            _ => key.pk_algo().to_string(),
        }
    }

    /// The scalar that is the whole of `key`'s unprotected secret.
    fn scalar<R: KeyRole>(key: &Key<SecretParts, R>) -> Protected {
        let SecretKeyMaterial::Unencrypted(secret) = key.secret() else {
            panic!("the key is protected");
        };
        secret.map(|secret| match secret {
            mpi::SecretKeyMaterial::EdDSA { scalar }
            | mpi::SecretKeyMaterial::ECDSA { scalar }
            | mpi::SecretKeyMaterial::ECDH { scalar } => scalar.value().into(),
            other => panic!("not an elliptic-curve secret: {:?}", other.algo()),
        })
    }

    /// `value` as a secret MPI that declares `bits`, whatever `value` holds.
    fn declaring(bits: u16, value: &[u8]) -> Protected {
        let mut mpis = Protected::new(2 + value.len());
        mpis[..2].copy_from_slice(&bits.to_be_bytes());
        mpis[2..].copy_from_slice(value);
        mpis
    }

    /// `key`'s secret in GnuPG's form taken one zero byte further: a zero byte
    /// ahead of the scalar, and eight bits declared for every byte. That is
    /// what GnuPG writes for an Ed25519 seed that begins with a zero byte, and
    /// one byte more than it writes for a scalar that fills its field. The
    /// extra byte is what makes sequoia refuse every one of these, where it
    /// refuses about half of what GnuPG writes on most curves;
    /// `tests/gnupg_protected.rs` has those, as GnuPG wrote them.
    fn as_gnupg_writes<R: KeyRole>(key: &Key<SecretParts, R>) -> Protected {
        let scalar = scalar(key);
        let mut value = Protected::new(1 + scalar.len());
        value[1..].copy_from_slice(&scalar);
        declaring(u16::try_from(8 * value.len()).unwrap(), &value)
    }

    /// `key` with `mpis` for its secret, protected under [`PASSWORD`] as GnuPG
    /// protects an export: CFB after an iterated S2K, and `checksum` over
    /// `mpis` exactly as they are written. By hand, because sequoia writes a
    /// secret only as it is in canonical form, and only with a SHA-1 checksum.
    fn protected<R: KeyRole>(
        key: Key<SecretParts, R>,
        mpis: &[u8],
        checksum: SecretKeyChecksum,
    ) -> Key<SecretParts, R> {
        let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 1024).unwrap();
        protected_under(key, s2k, mpis, checksum)
    }

    /// [`protected`], with the key derived by `s2k` instead.
    fn protected_under<R: KeyRole>(
        key: Key<SecretParts, R>,
        s2k: S2K,
        mpis: &[u8],
        checksum: SecretKeyChecksum,
    ) -> Key<SecretParts, R> {
        let algo = SymmetricAlgorithm::AES128;
        let derived = s2k
            .derive_key_with_policy(
                &PASSWORD.into(),
                algo.key_size().unwrap(),
                &crate::policy(),
                S2KContext::Key,
            )
            .unwrap();
        let sum = match checksum {
            SecretKeyChecksum::SHA1 => {
                let mut hash = HashAlgorithm::SHA1.context().unwrap().for_digest();
                hash.update(mpis);
                hash.into_digest().unwrap()
            }
            SecretKeyChecksum::Sum16 => mpis
                .iter()
                .fold(0u16, |t, &b| t.wrapping_add(b.into()))
                .to_be_bytes()
                .to_vec(),
        };
        let mut ciphertext = Vec::new();
        let mut encryptor = Encryptor::new(
            algo,
            BlockCipherMode::CFB,
            PaddingMode::None,
            &derived,
            None,
            &mut ciphertext,
        )
        .unwrap();
        // The block ahead of the secret, whose ciphertext is the IV the rest
        // is encrypted under.
        encryptor.write_all(&[0; 16]).unwrap();
        encryptor.write_all(mpis).unwrap();
        encryptor.write_all(&sum).unwrap();
        encryptor.finalize().unwrap();
        let encrypted = Encrypted::new(s2k, algo, Some(checksum), ciphertext.into());
        key.add_secret(encrypted.into()).0
    }

    /// What `key` gets from sequoia alone, as [`unlock`] used to pass it on.
    fn sequoia_says<R: KeyRole>(key: &Key<SecretParts, R>, password: &str) -> String {
        match key.clone().decrypt_secret(&password.into()) {
            Ok(_) => "unlocked".to_string(),
            Err(refused) => Error::from(refused).to_string(),
        }
    }

    /// A secret written as GnuPG writes it opens, on every curve this build
    /// has, to the very secret it is, where sequoia alone refuses it; a wrong
    /// passphrase is still refused exactly as sequoia refuses it; and the same
    /// secret written as sequoia writes it opens exactly as sequoia opens it.
    #[test]
    fn a_secret_gnupg_wrote_opens_on_every_curve_this_build_has() {
        for key in every_curve() {
            let shape = shape(&key);
            let SecretKeyMaterial::Unencrypted(secret) = key.secret() else {
                unreachable!("generated unprotected");
            };

            let canonical = secret
                .encrypt_with(
                    &key,
                    S2K::new_iterated(HashAlgorithm::SHA256, 1024).unwrap(),
                    SymmetricAlgorithm::AES128,
                    None,
                    &PASSWORD.into(),
                )
                .unwrap();
            let canonical = key.clone().add_secret(canonical.into()).0;
            let opened = unlock(canonical.clone(), Some(PASSWORD)).unwrap();
            let by_sequoia = canonical.decrypt_secret(&PASSWORD.into()).unwrap();
            assert!(
                opened.secret() == key.secret() && opened.secret() == by_sequoia.secret(),
                "{shape}: a canonical secret opened differently"
            );

            let gnupg = protected(key.clone(), &as_gnupg_writes(&key), SecretKeyChecksum::SHA1);
            let raw_by_sequoia = gnupg.clone().decrypt_secret(&PASSWORD.into()).unwrap();
            assert!(
                raw_by_sequoia.secret() != key.secret(),
                "{shape}: premise, sequoia preserves GnuPG's non-canonical bit count"
            );
            let opened = unlock(gnupg.clone(), Some(PASSWORD))
                .unwrap_or_else(|e| panic!("{shape}: the right passphrase was refused: {e}"));
            assert!(
                opened.secret() == key.secret(),
                "{shape}: opened to a secret that is not the key's canonical form"
            );

            let refused = unlock(gnupg.clone(), Some("hunter2")).expect_err(&shape);
            assert_eq!(
                refused.to_string(),
                sequoia_says(&gnupg, "hunter2"),
                "{shape}"
            );
            assert!(
                matches!(try_unlock(gnupg, Some("hunter2")), Ok(None)),
                "{shape}: a wrong passphrase should be skipped"
            );
        }
    }

    /// A SHA-1 checksum that holds over another key's secret is a damaged key,
    /// not a wrong passphrase: no wrong passphrase gets one past it, and it is
    /// only the check against the public key that finds the secret is not this
    /// key's.
    #[test]
    fn a_checksum_that_holds_over_another_keys_secret_is_damage_and_not_a_wrong_passphrase() {
        for (key, other) in every_curve().into_iter().zip(every_curve()) {
            let shape = shape(&key);
            let swapped = protected(
                key.clone(),
                &as_gnupg_writes(&other),
                SecretKeyChecksum::SHA1,
            );
            let refused = unlock(swapped.clone(), Some(PASSWORD))
                .expect_err("opened to another key's secret");
            assert!(
                matches!(
                    &refused,
                    Error::KeyUnusable { name, why: Unusable::Damaged }
                        if *name == key.fingerprint().to_hex()
                ),
                "{shape}: {refused:?}"
            );
            assert!(
                refused.to_string().starts_with("the passphrase is right"),
                "{refused}"
            );
            assert_eq!(
                try_unlock(swapped, Some(PASSWORD)).map(|_| ()),
                Err(Unusable::Damaged),
                "{shape}"
            );
        }
    }

    /// A SHA-1 checksum that holds over something that is not one MPI in
    /// GnuPG's shape is a damaged key too, however far from that shape it is.
    #[test]
    fn a_checksummed_secret_that_will_not_parse_even_loosely_is_damage() {
        let key: Key<SecretParts, SubordinateRole> =
            Key4::generate_ecc(false, Curve::Cv25519).unwrap().into();
        let value = scalar(&key);
        let mut understated = Protected::new(value.len());
        understated.copy_from_slice(&value);
        understated[0] |= 0x80;
        let mut trailing = Protected::new(value.len() + 1);
        trailing[..value.len()].copy_from_slice(&value);

        for (what, mpis) in [
            ("a length short of the value", declaring(255, &understated)),
            ("a byte after the value", declaring(256, &trailing)),
            ("a length that runs past the end", declaring(512, &value)),
            ("a length far short of the value", declaring(8, &value)),
            ("no length at all", Protected::new(1)),
        ] {
            let broken = protected(key.clone(), &mpis, SecretKeyChecksum::SHA1);
            let refused = unlock(broken, Some(PASSWORD)).expect_err(what);
            assert!(
                matches!(
                    refused,
                    Error::KeyUnusable {
                        why: Unusable::Damaged,
                        ..
                    }
                ),
                "{what}: {refused:?}"
            );
        }
    }

    /// A scalar with a byte after the key's own is longer than its curve
    /// allows, and is a damaged key, although it signs and decrypts as the key
    /// does: sequoia's backends keep the leading bytes of a scalar too long for
    /// them and drop the rest, so the check against the public key alone would
    /// take it. What would come back is not the key's secret in canonical form.
    #[test]
    fn a_secret_longer_than_its_curve_allows_is_damage_even_where_it_would_work() {
        for key in every_curve() {
            let shape = shape(&key);
            let scalar = scalar(&key);
            let mut value = Protected::new(1 + scalar.len() + 1);
            value[1..=scalar.len()].copy_from_slice(&scalar);
            let mpis = declaring(u16::try_from(8 * value.len()).unwrap(), &value);
            let long = protected(key.clone(), &mpis, SecretKeyChecksum::SHA1);

            let refused = unlock(long.clone(), Some(PASSWORD)).expect_err(&shape);
            assert!(
                matches!(
                    refused,
                    Error::KeyUnusable {
                        why: Unusable::Damaged,
                        ..
                    }
                ),
                "{shape}: {refused:?}"
            );
            assert_eq!(
                try_unlock(long, Some(PASSWORD)).map(|_| ()),
                Err(Unusable::Damaged),
                "{shape}"
            );
        }
    }

    /// A 16-bit checksum passes for one wrong passphrase in 65,536, so where it
    /// holds and the secret does not prove to be the key's, the passphrase is
    /// refused as sequoia refuses it, and not reported as damage. Where the
    /// secret does prove to be the key's, it opens: only the claim of damage
    /// needs more than the checksum.
    #[test]
    fn a_sixteen_bit_checksum_is_too_weak_to_call_a_key_damaged() {
        for (key, other) in every_curve().into_iter().zip(every_curve()) {
            let shape = shape(&key);
            let own = protected(
                key.clone(),
                &as_gnupg_writes(&key),
                SecretKeyChecksum::Sum16,
            );
            assert!(
                unlock(own, Some(PASSWORD)).is_ok_and(|opened| opened.secret() == key.secret()),
                "{shape}: the key's own secret did not open"
            );

            let swapped = protected(
                key.clone(),
                &as_gnupg_writes(&other),
                SecretKeyChecksum::Sum16,
            );
            let refused = unlock(swapped.clone(), Some(PASSWORD)).expect_err(&shape);
            assert!(
                !matches!(refused, Error::KeyUnusable { .. }),
                "{shape}: reported as more than a wrong passphrase: {refused:?}"
            );
            assert!(
                matches!(try_unlock(swapped, Some(PASSWORD)), Ok(None)),
                "{shape}: reported as more than a wrong passphrase"
            );
        }
    }

    /// The second look reads GnuPG's lengths under the protection GnuPG exports
    /// with, and nowhere else. The same secret, written the same way under the
    /// right passphrase and a SHA-1 checksum that holds, opens on a version 4
    /// key under an iterated S2K, and is refused exactly as sequoia refuses it
    /// under a salted or a simple S2K, which GnuPG does not export with, and on
    /// a version 6 key, whose MPIs RFC 9580 has rejected when they declare more
    /// bits than they hold.
    #[test]
    fn gnupgs_lengths_are_read_under_gnupgs_protection_and_nowhere_else() {
        #[allow(deprecated)]
        let older = [
            (
                S2K::Salted {
                    hash: HashAlgorithm::SHA256,
                    salt: [7; 8],
                },
                "a salted S2K",
            ),
            (
                S2K::Simple {
                    hash: HashAlgorithm::SHA256,
                },
                "a simple S2K",
            ),
        ];
        for key in every_curve() {
            let shape = shape(&key);
            let mpis = as_gnupg_writes(&key);
            let gnupg = protected(key.clone(), &mpis, SecretKeyChecksum::SHA1);
            assert!(
                unlock(gnupg, Some(PASSWORD)).is_ok_and(|opened| opened.secret() == key.secret()),
                "{shape}: did not open under GnuPG's own protection"
            );

            let mut elsewhere: Vec<_> = older
                .clone()
                .into_iter()
                .map(|(s2k, under)| {
                    let sealed = protected_under(key.clone(), s2k, &mpis, SecretKeyChecksum::SHA1);
                    (sealed, under)
                })
                .collect();
            // Version 6 keys have Ed25519 and X25519 algorithms of their own,
            // and RFC 9580 keeps the legacy Curve25519 ones to version 4 keys,
            // so only the NIST keys are made again as version 6 ones.
            if let mpi::PublicKey::ECDSA { .. }
            | mpi::PublicKey::ECDH {
                curve: Curve::NistP256 | Curve::NistP384 | Curve::NistP521,
                ..
            } = key.mpis()
            {
                let SecretKeyMaterial::Unencrypted(secret) = key.secret() else {
                    unreachable!("generated unprotected");
                };
                let version_6: Key<SecretParts, SubordinateRole> = Key6::with_secret(
                    key.creation_time(),
                    key.pk_algo(),
                    key.mpis().clone(),
                    secret.clone().into(),
                )
                .unwrap()
                .into();
                let sealed = protected(version_6, &mpis, SecretKeyChecksum::SHA1);
                elsewhere.push((sealed, "version 6"));
            }

            for (sealed, what) in elsewhere {
                let refused = unlock(sealed.clone(), Some(PASSWORD))
                    .expect_err(&format!("{shape}, {what}: should not accept GnuPG lengths"));
                assert!(
                    !matches!(refused, Error::KeyUnusable { .. }),
                    "{shape}, {what}: reported as more than a wrong passphrase: {refused:?}"
                );
                assert!(
                    matches!(try_unlock(sealed, Some(PASSWORD)), Ok(None)),
                    "{shape}, {what}: reported as more than a wrong passphrase"
                );
            }
        }
    }

    /// Sequoia authenticates an AEAD-protected secret before it reads any of
    /// it, so one that authenticates and then does not parse was opened by the
    /// right passphrase, and is a damaged key. A wrong passphrase fails the
    /// authentication, and is refused as sequoia refuses it.
    #[test]
    fn an_aead_secret_that_authenticates_and_does_not_parse_is_damage() {
        let key: Key<SecretParts, SubordinateRole> =
            Key4::generate_ecc(false, Curve::Cv25519).unwrap().into();
        let value = scalar(&key);
        for (what, mpis) in [
            ("GnuPG's lengths", as_gnupg_writes(&key)),
            ("a length that runs past the end", declaring(512, &value)),
        ] {
            // An unknown algorithm's secret is written out byte for byte,
            // which is the one way to have sequoia seal bytes it would not
            // write itself.
            let raw = Unencrypted::from(mpi::SecretKeyMaterial::Unknown {
                mpis: Vec::new().into_boxed_slice(),
                rest: mpis,
            });
            let sealed = raw
                .encrypt_with(
                    &key,
                    S2K::new_iterated(HashAlgorithm::SHA256, 1024).unwrap(),
                    SymmetricAlgorithm::AES128,
                    Some(AEADAlgorithm::OCB),
                    &PASSWORD.into(),
                )
                .unwrap();
            let sealed = key.clone().add_secret(sealed.into()).0;

            let refused = unlock(sealed.clone(), Some(PASSWORD)).expect_err(what);
            assert!(
                matches!(
                    refused,
                    Error::KeyUnusable {
                        why: Unusable::Damaged,
                        ..
                    }
                ),
                "{what}: {refused:?}"
            );
            let refused = unlock(sealed.clone(), Some("hunter2")).expect_err(what);
            assert_eq!(
                refused.to_string(),
                sequoia_says(&sealed, "hunter2"),
                "{what}"
            );
        }
    }

    #[test]
    fn unlock_refuses_argon2_secret_keys_past_memory_or_work_ceiling() {
        let key: Key<SecretParts, SubordinateRole> =
            Key4::generate_ecc(false, Curve::Cv25519).unwrap().into();
        let make = |t: u8, p: u8, m: u8| {
            let s2k = S2K::Argon2 {
                salt: [0x22; 16],
                t,
                p,
                m,
            };
            let enc = Encrypted::new(
                s2k,
                SymmetricAlgorithm::AES256,
                Some(SecretKeyChecksum::SHA1),
                vec![0xAA; 48].into_boxed_slice(),
            );
            key.clone().add_secret(enc.into()).0
        };

        for (label, t, p, m) in [
            ("memory over 2 GiB (m=22)", 1, 4, 22),
            ("huge memory exponent (m=64)", 1, 4, 64),
            ("work over ceiling (t=2, m=21)", 2, 4, 21),
            ("zero passes (t=0)", 0, 4, 16),
            ("zero parallelism (p=0)", 1, 0, 16),
        ] {
            let capped = make(t, p, m);
            let err = unlock(capped.clone(), Some(PASSWORD)).expect_err(label);
            assert!(
                matches!(err, Error::Invalid(_)),
                "{label}: expected Error::Invalid, got {err:?}"
            );
            assert!(
                matches!(try_unlock(capped, Some(PASSWORD)), Ok(None)),
                "{label}: try_unlock must skip over-cap Argon2 keys without allocating"
            );
        }
    }

    #[test]
    fn unlock_and_is_usable_key_reject_forged_unencrypted_secret_mpis() {
        let key = primary(&KeyGenRequest::new("Alice <alice@example.org>"));
        let other = primary(&KeyGenRequest::new("Bob <bob@example.org>"));
        let forged = key.clone().add_secret(other.secret().clone()).0;

        assert!(
            !is_usable_key(&forged),
            "unencrypted secret from another key must not report usable"
        );
        assert!(
            !can_sign_here(&forged),
            "can_sign_here must reject forged unencrypted secret MPIs"
        );
        let err = unlock(forged, None).expect_err("unlock must reject mismatched unencrypted MPIs");
        assert!(
            matches!(
                err,
                Error::KeyUnusable {
                    why: Unusable::Damaged,
                    ..
                }
            ),
            "expected KeyUnusable::Damaged, got {err:?}"
        );
    }
}
