package org.matrix.TEESimulator.interception.keystore.shim

import android.hardware.security.keymint.Algorithm
import android.hardware.security.keymint.BlockMode
import android.hardware.security.keymint.Digest
import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyPurpose
import android.hardware.security.keymint.PaddingMode
import android.hardware.security.keymint.Tag
import org.matrix.TEESimulator.attestation.KeyMintAttestation

object AuthorizeCreate {

    fun check(
        keyParams: KeyMintAttestation?,
        opParams: KeyMintAttestation,
        rawOpParams: Array<KeyParameter>? = null,
    ): Int? {
        if (keyParams == null) return null
        val purpose = opParams.purpose.firstOrNull() ?: return null
        // Algorithm-level rejection runs before purpose-list check (AOSP HAL behavior)
        return checkAlgorithmPurpose(keyParams, purpose)
            ?: checkPurpose(keyParams, purpose)
            ?: checkOperationAuthorizations(keyParams, opParams)
            ?: checkTemporalValidity(keyParams, purpose)
            ?: checkCallerNonce(keyParams, purpose, rawOpParams)
    }

    private fun checkAlgorithmPurpose(keyParams: KeyMintAttestation, purpose: Int): Int? {
        val algo = keyParams.algorithm
        if (
            (algo == Algorithm.EC || algo == Algorithm.RSA) &&
                (purpose == KeyPurpose.VERIFY || purpose == KeyPurpose.ENCRYPT)
        ) {
            return KeystoreErrorCodes.unsupportedPurpose
        }
        if (algo == Algorithm.RSA && purpose == KeyPurpose.AGREE_KEY)
            return KeystoreErrorCodes.unsupportedPurpose
        return null
    }

    private fun checkPurpose(keyParams: KeyMintAttestation, purpose: Int): Int? {
        if (purpose == KeyPurpose.WRAP_KEY) return KeystoreErrorCodes.incompatiblePurpose
        if (purpose !in keyParams.purpose) return KeystoreErrorCodes.incompatiblePurpose
        return null
    }

    private fun checkOperationAuthorizations(
        keyParams: KeyMintAttestation,
        opParams: KeyMintAttestation,
    ): Int? {
        if (opParams.blockMode.any { it !in keyParams.blockMode }) {
            return KeystoreErrorCodes.incompatibleBlockMode
        }
        if (opParams.padding.any { it !in keyParams.padding }) {
            return KeystoreErrorCodes.incompatiblePaddingMode
        }
        if (opParams.digest.any { it !in keyParams.digest }) {
            return KeystoreErrorCodes.incompatibleDigest
        }
        if (opParams.rsaOaepMgfDigest.any { it !in keyParams.rsaOaepMgfDigest }) {
            // KeyMint 3+ VTS asserts the exact MGF rejection codes: Digest.NONE (and unknown
            // digests) must be UNSUPPORTED_MGF_DIGEST, any other unauthorized digest is
            // INCOMPATIBLE_MGF_DIGEST. Plain INCOMPATIBLE_DIGEST (-13) fails
            // Duck-Detector's raw keystore2 MGF1 rejection probes.
            return if (opParams.rsaOaepMgfDigest.any { it == Digest.NONE }) {
                KeystoreErrorCodes.unsupportedMgfDigest
            } else {
                KeystoreErrorCodes.incompatibleMgfDigest
            }
        }

        // When a key was generated with explicit RSA_OAEP_MGF_DIGEST authorizations, an
        // operation that omits the MGF digest defaults to MGF1-SHA1 (KeyMintTest.cpp
        // RsaOaepMGFDigestDefaultFail): reject when SHA1 is not among the authorized set.
        // The probe may omit the PADDING tag entirely (createRsaOaepDecryptOperationParameters
        // sends digest + mgfDigest only), so an OAEP op is also inferred when the request
        // carries no padding but the key is OAEP-only. Keys generated WITHOUT MGF
        // authorizations keep the legacy behavior (effectiveParams fallback below), so
        // ordinary apps are unaffected. Pure PKCS#1 operations never involve MGF and skip this.
        val oaepOperation =
            opParams.padding.contains(PaddingMode.RSA_OAEP) ||
                (opParams.padding.isEmpty() && keyParams.padding.contains(PaddingMode.RSA_OAEP))
        if (
            keyParams.algorithm == Algorithm.RSA &&
                oaepOperation &&
                keyParams.rsaOaepMgfDigest.isNotEmpty() &&
                opParams.rsaOaepMgfDigest.isEmpty() &&
                Digest.SHA1 !in keyParams.rsaOaepMgfDigest
        ) {
            return KeystoreErrorCodes.incompatibleMgfDigest
        }

        if (keyParams.algorithm == Algorithm.AES && opParams.blockMode.contains(BlockMode.GCM)) {
            val requestedMacLength = opParams.minMacLength
            val keyMinMacLength = keyParams.minMacLength
            if (
                requestedMacLength != null &&
                    keyMinMacLength != null &&
                    requestedMacLength < keyMinMacLength
            ) {
                return KeystoreErrorCodes.invalidMacLength
            }
        }

        if (
            keyParams.algorithm == Algorithm.RSA &&
                opParams.padding.contains(PaddingMode.RSA_OAEP) &&
                opParams.digest.isEmpty()
        ) {
            return KeystoreErrorCodes.incompatibleDigest
        }

        return null
    }

    private fun checkTemporalValidity(keyParams: KeyMintAttestation, purpose: Int): Int? {
        val now = System.currentTimeMillis()

        keyParams.activeDateTime?.let { activeDate ->
            if (now < activeDate.time) return KeystoreErrorCodes.keyNotYetValid
        }

        keyParams.originationExpireDateTime?.let { expireDate ->
            if (purpose == KeyPurpose.SIGN || purpose == KeyPurpose.ENCRYPT) {
                if (now > expireDate.time) return KeystoreErrorCodes.keyExpired
            }
        }

        keyParams.usageExpireDateTime?.let { expireDate ->
            if (purpose == KeyPurpose.VERIFY || purpose == KeyPurpose.DECRYPT) {
                if (now > expireDate.time) return KeystoreErrorCodes.keyExpired
            }
        }

        return null
    }

    private fun checkCallerNonce(
        keyParams: KeyMintAttestation,
        purpose: Int,
        rawOpParams: Array<KeyParameter>?,
    ): Int? {
        if (purpose != KeyPurpose.SIGN && purpose != KeyPurpose.ENCRYPT) return null
        if (keyParams.callerNonce == true) return null
        if (rawOpParams?.any { it.tag == Tag.NONCE } == true)
            return KeystoreErrorCodes.callerNonceProhibited
        return null
    }
}
