use super::*;
use crate::key_epoch::KeyEpochService;
use mdbx_core::tiga::DeviceContext;
use mdbx_crypto::error::CryptoError;
use mdbx_crypto::glitter as kem;

pub(super) const GLITTER_KDF_PROFILE: &str = "glitter-argon2id-ml-kem-1024-v1";

impl UnlockService {
    // A vault has one random Argon2id salt and independently randomized KEM
    // ciphertexts. Every credential attempt pays the same single KDF cost.
    pub(super) fn glitter_params(slots: &[UnlockMethod]) -> StorageResult<Option<KdfParams>> {
        let mut common: Option<KdfParams> = None;
        for slot in slots {
            let params = KdfParams::from_json_bytes(&slot.kdf_params_ct)
                .map_err(StorageError::Validation)?;
            if slot.method_type != UnlockMethodType::PasswordSecurityKey
                || slot.kdf_profile_id != GLITTER_KDF_PROFILE
                || !kem::is_wrapped_key(&slot.wrapped_vault_key_ct)
                || !params.is_supported_glitter_kdf()
                || common
                    .as_ref()
                    .is_some_and(|first| first.salt != params.salt)
            {
                return Err(StorageError::Validation(
                    "Glitter contains a weak or unsupported unlock wrapper".into(),
                ));
            }
            common = Some(params);
        }
        Ok(common)
    }

    pub(super) fn glitter_slots(
        conn: &VaultConnection,
    ) -> StorageResult<(Vec<u8>, Vec<UnlockMethod>)> {
        conn.with_read_transaction(|| {
            if !Self::is_glitter(conn)? {
                return Err(StorageError::Validation("Glitter profile changed".into()));
            }
            let slots = Self::list_glitter_methods_bounded(conn)?;
            Ok((Self::read_vault_context(conn)?, slots))
        })
    }

    fn glitter_unlock_key(
        password: &str,
        key_file: &[u8],
        params: &KdfParams,
    ) -> StorageResult<Zeroizing<Vec<u8>>> {
        Self::validate_password(password)?;
        if key_file.len() < 32 {
            return Err(StorageError::Validation(
                "Glitter security-key material must contain at least 32 bytes".into(),
            ));
        }
        let normalized = Zeroizing::new(Self::normalize_unicode(password));
        let combined = Zeroizing::new(Self::combine_password_and_security_key(
            normalized.as_bytes(),
            key_file,
        ));
        Self::derive_key(&combined, params)
    }

    pub(super) fn setup_glitter(
        conn: &mut VaultConnection,
        password: &str,
        key_file: &[u8],
    ) -> StorageResult<UnlockMethod> {
        let snapshot = Self::glitter_slots(conn)?;
        let (vault_id, slots) = &snapshot;
        if slots.len() >= GLITTER_MAX_UNLOCK_METHODS {
            return Err(StorageError::Validation(
                "Glitter supports at most eight combined unlock wrappers".into(),
            ));
        }
        let bootstrap = slots.is_empty();
        if bootstrap != conn.keyring().is_none() || (!bootstrap && conn.active_session().is_none())
        {
            return Err(StorageError::Validation(
                "Glitter credential state changed".into(),
            ));
        }
        let params = match Self::glitter_params(slots)? {
            Some(params) => params,
            None => {
                let mut params = KdfParams::for_password_with_mode(TigaMode::Glitter);
                params.salt = kdf::generate_salt(32)?;
                params
            }
        };
        let unlock_key = Self::glitter_unlock_key(password, key_file, &params)?;
        let vault_key = Self::get_or_generate_vault_key(conn)?;
        let wrapped = kem::wrap(&unlock_key, key_file, &params.salt, vault_id, &vault_key)?;
        let result = conn.with_immediate_transaction_mut(|conn| {
            if Self::glitter_slots(conn)? != snapshot {
                return Err(StorageError::Validation(
                    "Glitter credentials changed during enrollment".into(),
                ));
            }
            if bootstrap {
                let epoch_id = Self::validate_active_key_epoch_with_vault_key(conn, None)?;
                let epoch = KeyEpochService::new_wrapped_epoch(&vault_key, vault_id, &epoch_id)?;
                let changed = conn.inner().execute(
                    "UPDATE key_epochs SET wrapped_epoch_key_ct = ?1, kdf_profile_id = ?2
                     WHERE key_epoch_id = ?3 AND kdf_profile_id = ?4 AND status = 'active'",
                    rusqlite::params![
                        epoch,
                        RANDOM_KEY_EPOCH_PROFILE_ID,
                        epoch_id,
                        INIT_KEY_EPOCH_PROFILE_ID
                    ],
                )?;
                if changed != 1 {
                    return Err(StorageError::Validation(
                        "expected a fresh Glitter key epoch".into(),
                    ));
                }
                Self::attach_verified_keyring(conn, &vault_key)?;
            } else {
                conn.check_runtime_authentication()?;
            }
            // Adding a credential must preserve the current epoch and session lifetime.
            let method = Self::store_method(
                conn,
                UnlockMethodType::PasswordSecurityKey,
                &params,
                &wrapped,
                None,
            )?;
            if bootstrap {
                Self::create_and_attach_session(conn, UnlockMethodType::PasswordSecurityKey)?;
            }
            Self::refresh_tiga_compliance(conn)?;
            Ok(method)
        });
        if bootstrap && result.is_err() {
            conn.clear_session();
        }
        result
    }

    pub(super) fn unlock_glitter(
        conn: &mut VaultConnection,
        password: &str,
        key_file: &[u8],
        device: &DeviceContext,
    ) -> StorageResult<VaultSession> {
        Self::validate_glitter_device(device)?;
        let snapshot = Self::glitter_slots(conn)?;
        let (vault_id, slots) = &snapshot;
        let params = Self::glitter_params(slots)?.ok_or_else(|| {
            StorageError::Validation("no combined unlock wrapper available".into())
        })?;
        let unlock_key = Self::glitter_unlock_key(password, key_file, &params)?;
        let vault_key = kem::unwrap_slots(
            &unlock_key,
            key_file,
            &params.salt,
            vault_id,
            slots
                .iter()
                .map(|slot| slot.wrapped_vault_key_ct.as_slice()),
        )
        .map_err(|error| match error {
            CryptoError::AuthenticationFailed => {
                StorageError::Validation("incorrect credential".into())
            }
            other => StorageError::Crypto(other),
        })?;
        // Do not hold a SQLite write lock during Argon2. Recheck enrollment
        // and the profile under one transaction before publishing the session.
        let result = conn.with_immediate_transaction_mut(|conn| {
            if Self::glitter_slots(conn)? != snapshot {
                return Err(StorageError::Validation(
                    "Glitter credentials changed during unlock".into(),
                ));
            }
            Self::attach_verified_keyring(conn, &vault_key)?;
            let session =
                Self::create_and_attach_session(conn, UnlockMethodType::PasswordSecurityKey)?;
            conn.bind_authenticated_device_context(device.clone())?;
            Ok(session)
        });
        if result.is_err() {
            conn.clear_session();
        }
        result
    }
}
