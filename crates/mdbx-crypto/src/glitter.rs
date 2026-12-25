//! Glitter's ML-KEM-1024 vault-key envelope. The external key file stays
//! portable. Neither the decapsulation key nor its seed is stored in the vault.
use fips203::ml_kem_1024::{CipherText, DecapsKey, EncapsKey, CT_LEN, KG};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::aead;
use crate::error::{CryptoError, CryptoResult};

const MAGIC: &[u8; 8] = b"MDBXGQ1\0";
const SEED_INFO: &[u8] = b"mdbx:glitter:ml-kem-1024:seed:v1";
const KEK_INFO: &[u8] = b"mdbx:glitter:ml-kem-1024:kek:v1";
const AAD: &[u8] = b"mdbx-vault-key-wrap:glitter-ml-kem-1024-v1";
const PREFIX_LEN: usize = MAGIC.len() + CT_LEN;
pub const WRAPPED_KEY_LEN: usize = PREFIX_LEN + aead::COMMITTED_KEY_LEN;

/// Reject alternate envelope formats before running a KDF or decapsulation.
pub fn is_wrapped_key(bytes: &[u8]) -> bool {
    bytes.len() == WRAPPED_KEY_LEN
        && bytes.starts_with(MAGIC)
        && aead::is_committed_key(&bytes[PREFIX_LEN..])
}

/// The vault salt and identity separate uses of the same key file across vaults.
fn recipient(
    key_file: &[u8],
    salt: &[u8],
    vault_id: &[u8],
) -> CryptoResult<(EncapsKey, DecapsKey)> {
    if key_file.len() < 32 || !(16..=64).contains(&salt.len()) {
        return Err(CryptoError::InvalidParameter(
            "invalid Glitter key file or salt".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha512>::new(Some(salt), key_file)
        .expand_multi_info(&[SEED_INFO, vault_id], seed.as_mut())
        .map_err(|_| CryptoError::KeyDerivation("Glitter recipient seed".into()))?;
    let (d, z) = seed.split_at(32);
    Ok(KG::keygen_from_seed(
        d.try_into().expect("32-byte d"),
        z.try_into().expect("32-byte z"),
    ))
}

/// The existing password + key-file Argon2id output is required alongside
/// the encapsulated secret. Bind the complete fixed-size KEM ciphertext.
fn wrapping_key(
    unlock_key: &[u8],
    shared: fips203::SharedSecretKey,
    ciphertext: &[u8],
    vault_id: &[u8],
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    if unlock_key.len() != 32 {
        return Err(CryptoError::InvalidParameter(
            "invalid Glitter unlock key".into(),
        ));
    }
    let shared = Zeroizing::new(shared.into_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(unlock_key), shared.as_ref())
        .expand_multi_info(&[KEK_INFO, ciphertext, vault_id], key.as_mut())
        .map_err(|_| CryptoError::KeyDerivation("Glitter wrapping key".into()))?;
    Ok(key)
}

pub fn wrap(
    unlock_key: &[u8],
    key_file: &[u8],
    salt: &[u8],
    vault_id: &[u8],
    vault_key: &[u8],
) -> CryptoResult<Vec<u8>> {
    if vault_key.len() != 32 {
        return Err(CryptoError::InvalidParameter(
            "invalid Glitter vault key".into(),
        ));
    }
    let (public, _) = recipient(key_file, salt, vault_id)?;
    let (shared, ciphertext) = public
        .try_encaps_with_rng(&mut OsRng)
        .map_err(|_| CryptoError::RngError("ML-KEM-1024 encapsulation failed".into()))?;
    let ciphertext = ciphertext.into_bytes();
    let key = wrapping_key(unlock_key, shared, &ciphertext, vault_id)?;
    let encrypted = aead::encrypt(key.as_ref(), vault_key, AAD)?;
    let mut envelope = Vec::with_capacity(WRAPPED_KEY_LEN);
    envelope.extend_from_slice(MAGIC);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(&encrypted);
    Ok(envelope)
}

pub fn unwrap_slots<'a>(
    unlock_key: &[u8],
    key_file: &[u8],
    salt: &[u8],
    vault_id: &[u8],
    envelopes: impl IntoIterator<Item = &'a [u8]>,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (_, private) = recipient(key_file, salt, vault_id)?;
    for envelope in envelopes {
        if !is_wrapped_key(envelope) {
            return Err(CryptoError::AuthenticationFailed);
        }
        let ciphertext = &envelope[MAGIC.len()..PREFIX_LEN];
        let ct =
            CipherText::try_from_bytes(ciphertext.try_into().expect("checked ML-KEM-1024 length"))
                .map_err(|_| CryptoError::AuthenticationFailed)?;
        let shared = private
            .try_decaps(&ct)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let key = wrapping_key(unlock_key, shared, ciphertext, vault_id)?;
        match aead::decrypt(key.as_ref(), &envelope[PREFIX_LEN..], AAD) {
            Ok(key) => return Ok(Zeroizing::new(key)),
            Err(CryptoError::AuthenticationFailed) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(CryptoError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glitter_ml_kem_requires_both_inputs_and_binds_vault_salt_and_ciphertexts() {
        let unlock = [1; 32];
        let file = [2; 48];
        let salt = [3; 16];
        let vault = [4; 32];
        let sealed = wrap(&unlock, &file, &salt, b"a", &vault).unwrap();
        let other = wrap(&unlock, &file, &salt, b"a", &vault).unwrap();
        assert_eq!(sealed.len(), 1688);
        assert_ne!(sealed[..PREFIX_LEN], other[..PREFIX_LEN]);
        let open = |bytes: &[u8]| unwrap_slots(&unlock, &file, &salt, b"a", [bytes]);
        assert_eq!(open(&sealed).unwrap().as_slice(), vault);
        let envelopes = [sealed.as_slice()];
        assert!(unwrap_slots(&[5; 32], &file, &salt, b"a", envelopes).is_err());
        assert!(unwrap_slots(&unlock, &[6; 48], &salt, b"a", envelopes).is_err());
        assert!(unwrap_slots(&unlock, &file, &[7; 16], b"a", envelopes).is_err());
        assert!(unwrap_slots(&unlock, &file, &salt, b"b", envelopes).is_err());
        for index in [
            0,
            MAGIC.len(),
            PREFIX_LEN - 1,
            PREFIX_LEN,
            WRAPPED_KEY_LEN - 1,
        ] {
            let mut changed = sealed.clone();
            changed[index] ^= 1;
            assert!(open(&changed).is_err());
        }
        assert!(open(&sealed[1..]).is_err());
        assert!(open(&sealed[PREFIX_LEN..]).is_err());
        assert!(open(&[sealed.as_slice(), &[0]].concat()).is_err());
    }
}
