/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "tpm_quote_verify.h"
#include "internal/libspdm_lib_config.h"

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT

#include "library/spdm_crypt_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_requester_lib.h"
#include "library/spdm_crypt_ext_lib.h"
#include "library/spdm_tpm_pcr.h"
#include "hal/library/cryptlib.h"
#include "hal/library/cryptlib_ext.h"
#include "industry_standard/spdm.h"
#include "hal/library/memlib.h"
#include "hal/library/debuglib.h"
#include <stdlib.h>
#include <string.h>

#ifdef LIBSPDM_MAX_CERT_CHAIN_SIZE
#define SPDM_TPM_PEER_CERT_CHAIN_MAX_SIZE LIBSPDM_MAX_CERT_CHAIN_SIZE
#else
#define SPDM_TPM_PEER_CERT_CHAIN_MAX_SIZE SPDM_MAX_CERTIFICATE_CHAIN_SIZE
#endif

#define SPDM_TPM_CN_MAX_SIZE 128

/* Set once the peer of the current connection advertises the IAK slot or returns a verified
 * Quote. A later DIGESTS response cannot clear it; a new connection does. */
static bool m_spdm_tpm_quote_expected;

static uint32_t spdm_tpm_get_connection_u32(void *spdm_context, libspdm_data_type_t type)
{
    libspdm_data_parameter_t parameter;
    uint32_t value;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    value = 0;
    data_size = sizeof(value);
    if (LIBSPDM_STATUS_IS_ERROR(libspdm_get_data(spdm_context, type, &parameter, &value,
                                                 &data_size))) {
        return 0;
    }
    return value;
}

static spdm_version_number_t spdm_tpm_get_connection_version(void *spdm_context)
{
    libspdm_data_parameter_t parameter;
    spdm_version_number_t version;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    version = 0;
    data_size = sizeof(version);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_SPDM_VERSION, &parameter, &version, &data_size);
    return version;
}

static uint8_t spdm_tpm_get_connection_u8(void *spdm_context, libspdm_data_type_t type,
                                          uint8_t slot_id)
{
    libspdm_data_parameter_t parameter;
    uint8_t value;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    parameter.additional_data[0] = slot_id;
    value = 0;
    data_size = sizeof(value);
    libspdm_get_data(spdm_context, type, &parameter, &value, &data_size);
    return value;
}

static bool spdm_tpm_quote_negotiated(void *spdm_context)
{
    libspdm_data_parameter_t parameter;
    bool multi_key_conn_rsp;
    size_t data_size;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    multi_key_conn_rsp = false;
    data_size = sizeof(multi_key_conn_rsp);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_MULTI_KEY_CONN_RSP, &parameter,
                     &multi_key_conn_rsp, &data_size);
    return libspdm_tpm_quote_profile_negotiated(
        multi_key_conn_rsp, spdm_tpm_get_connection_version(spdm_context),
        spdm_tpm_get_connection_u8(spdm_context, LIBSPDM_DATA_OTHER_PARAMS_SUPPORT, 0));
}

/* TPM identity of each peer slot leaf certificate, recorded from GET_CERTIFICATE.
 * The CA binds the IDevID and IAK to the same TPM during enrollment and records the
 * TPM identity in hardwareModuleName (TCG DevID sec. 8.1). */
typedef struct {
    bool valid;
    uint8_t hw_module_name[LIBSPDM_TPM_HW_MODULE_NAME_MAX_SIZE];
    size_t hw_module_name_size;
    char cn_serial[SPDM_TPM_CN_MAX_SIZE];
    size_t cn_serial_size;
    uint32_t policy_flags;
    uint32_t public_key_algo;
    void *public_key;
    uint8_t chain_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t chain_hash_size;
} spdm_tpm_peer_identity_t;

static spdm_tpm_peer_identity_t m_spdm_tpm_peer_identity[SPDM_MAX_SLOT_COUNT];
/* Emulator hosts one active Quote verification context at a time. Bind the cache
 * to that context so a second context or missed reset cannot reuse another peer. */
static void *m_spdm_tpm_peer_identity_owner;

static void spdm_get_tpm_cn_serial(const uint8_t *leaf, size_t leaf_size, bool iak,
                                   spdm_tpm_peer_identity_t *identity)
{
    const spdm_tpm_cn_serial_policy_t *policy = &m_spdm_tpm_cn_serial_policy;
    char cn[SPDM_TPM_CN_MAX_SIZE];
    size_t cn_size = sizeof(cn);
    const char *prefix;
    size_t prefix_size;
    size_t index;

    identity->cn_serial_size = 0;
    if ((policy->issuer == NULL) ||
        !libspdm_tpm_get_issuer_bound_common_name(leaf, leaf_size, policy->issuer,
                                                policy->issuer_size, cn, &cn_size)) {
        return;
    }
    prefix = iak ? policy->iak_prefix : policy->idevid_prefix;
    prefix_size = strlen(prefix);
    if ((prefix_size >= cn_size) || (memcmp(cn, prefix, prefix_size) != 0)) {
        return;
    }
    for (index = prefix_size; index < cn_size; index++) {
        if ((cn[index] < 0x21) || (cn[index] > 0x7e)) {
            return;
        }
    }
    identity->cn_serial_size = cn_size - prefix_size;
    libspdm_copy_mem(identity->cn_serial, sizeof(identity->cn_serial),
                     cn + prefix_size, identity->cn_serial_size);
}

static bool spdm_get_leaf_tpm_identity(uint32_t base_hash_algo, const uint8_t *cert_chain,
                                       size_t cert_chain_size, bool iak,
                                       spdm_tpm_peer_identity_t *identity)
{
    size_t header_size;
    const uint8_t *leaf_cert;
    size_t leaf_cert_size;

    header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(base_hash_algo);
    if (cert_chain_size <= header_size) {
        return false;
    }
    if (!libspdm_x509_get_cert_from_cert_chain(cert_chain + header_size,
                                               cert_chain_size - header_size, -1,
                                               &leaf_cert, &leaf_cert_size)) {
        return false;
    }
    identity->hw_module_name_size = sizeof(identity->hw_module_name);
    if (!libspdm_tpm_get_cert_device_identity(leaf_cert, leaf_cert_size,
                                               identity->hw_module_name,
                                               &identity->hw_module_name_size,
                                               &identity->policy_flags)) {
        return false;
    }
    spdm_get_tpm_cn_serial(leaf_cert, leaf_cert_size, iak, identity);
    if ((identity->hw_module_name_size == 0) && (identity->cn_serial_size == 0)) {
        return false;
    }
    /* Only the IAK key verifies anything (the Quote); the signing slot key is libspdm's. */
    if (!iak) {
        return true;
    }
    return libspdm_tpm_get_public_key_from_cert(leaf_cert, leaf_cert_size,
                                                &identity->public_key_algo,
                                                &identity->public_key);
}

static void spdm_clear_peer_identity_slot(spdm_tpm_peer_identity_t *identity);

/* IAK certificates authenticate TPM evidence, not SPDM transcripts. Validate their actual
 * public-key algorithm while retaining certificate-chain and provisioned-root checks. */
static bool spdm_verify_iak_cert_chain(void *spdm_context, uint8_t slot_id,
                                       size_t cert_chain_size, const void *cert_chain,
                                       const void **trust_anchor, size_t *trust_anchor_size)
{
    spdm_tpm_peer_identity_t *identity;
    uint32_t base_hash_algo;
    bool result;

    if (slot_id != SPDM_TPM_IAK_CERT_SLOT_ID) {
        return false;
    }
    /* The leaf is parsed once, here, into the IAK cache that spdm_fetch_peer_identity completes.
     * libspdm_verify_peer_cert_chain_authority below fails when no root is provisioned. */
    identity = &m_spdm_tpm_peer_identity[SPDM_TPM_IAK_CERT_SLOT_ID];
    spdm_clear_peer_identity_slot(identity);
    base_hash_algo = spdm_tpm_get_connection_u32(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO);
    if (!spdm_get_leaf_tpm_identity(base_hash_algo, cert_chain, cert_chain_size, true, identity)) {
        spdm_clear_peer_identity_slot(identity);
        return false;
    }
    result = ((identity->policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) != 0) &&
             libspdm_verify_certificate_chain_buffer(
        (uint8_t)(spdm_tpm_get_connection_version(spdm_context) >> SPDM_VERSION_NUMBER_SHIFT_BIT),
        base_hash_algo,
        identity->public_key_algo, 0, cert_chain, cert_chain_size,
        false, SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) &&
             libspdm_verify_peer_cert_chain_authority(
        spdm_context, cert_chain, cert_chain_size, trust_anchor, trust_anchor_size);
    if (!result) {
        spdm_clear_peer_identity_slot(identity);
    }
    return result;
}

/* Digest of the certificate chain libspdm holds for slot_id: the chain whose leaf key verified
 * the last response signed with that slot. */
static bool spdm_get_used_cert_chain_hash(void *spdm_context, uint8_t slot_id,
                                          uint32_t base_hash_algo, uint8_t *hash,
                                          size_t *hash_size)
{
    (void)base_hash_algo;
    *hash_size = LIBSPDM_MAX_HASH_SIZE;
    return libspdm_get_peer_used_cert_chain_hash(spdm_context, slot_id, hash, hash_size);
}

static void spdm_tpm_peer_identity_bind_context(void *spdm_context)
{
    if (m_spdm_tpm_peer_identity_owner != spdm_context) {
        spdm_tpm_quote_reset_peer_identity();
        m_spdm_tpm_peer_identity_owner = spdm_context;
    }
}

static void spdm_clear_peer_identity_slot(spdm_tpm_peer_identity_t *identity)
{
    if (identity->public_key != NULL) {
        libspdm_asym_free(identity->public_key_algo, identity->public_key);
    }
    libspdm_zero_mem(identity, sizeof(*identity));
}

static bool spdm_fetch_peer_identity(void *spdm_context, const uint32_t *session_id,
                                     uint8_t slot_id, uint32_t base_hash_algo)
{
    libspdm_return_t status;
    uint8_t *cert_chain;
    size_t cert_chain_size;
    spdm_tpm_peer_identity_t *identity;
    bool result;
    libspdm_verify_spdm_cert_chain_func verify_cert_chain;
    uint8_t used_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t used_hash_size;
    bool signing_slot;

    if ((spdm_context == NULL) || (slot_id >= SPDM_MAX_SLOT_COUNT)) {
        return false;
    }
    spdm_tpm_peer_identity_bind_context(spdm_context);
    identity = &m_spdm_tpm_peer_identity[slot_id];
    /* The signing slot identity must come from the chain that verified the signature,
     * not from a chain the responder returns afterwards. */
    signing_slot = (slot_id != SPDM_TPM_IAK_CERT_SLOT_ID);
    if (signing_slot &&
        !spdm_get_used_cert_chain_hash(spdm_context, slot_id, base_hash_algo, used_hash,
                                       &used_hash_size)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "slot %d has no verified certificate chain\n",
                       slot_id));
        return false;
    }
    if (identity->valid) {
        /* Reuse only when libspdm still holds the same chain (hash the transcript buffer when
         * LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is enabled). For a signing slot that is the
         * chain that verified the last signature, so a changed chain is fetched again. The IAK
         * chain is the one fetched here; it is kept for the connection and dropped by
         * spdm_tpm_quote_reset_peer_identity() when a new connection starts. */
        if ((signing_slot ||
             spdm_get_used_cert_chain_hash(spdm_context, slot_id, base_hash_algo, used_hash,
                                           &used_hash_size)) &&
            (identity->chain_hash_size == used_hash_size) &&
            libspdm_consttime_is_mem_equal(identity->chain_hash, used_hash, used_hash_size)) {
            return true;
        }
        spdm_clear_peer_identity_slot(identity);
    }

    cert_chain = malloc(SPDM_TPM_PEER_CERT_CHAIN_MAX_SIZE);
    if (cert_chain == NULL) {
        return false;
    }
    cert_chain_size = SPDM_TPM_PEER_CERT_CHAIN_MAX_SIZE;
    /* Quote policy needs the IAK verifier even when a requester registered a general hook;
     * restore that hook after GET_CERTIFICATE. */
    verify_cert_chain = libspdm_get_verify_spdm_cert_chain_func(spdm_context);
    if (slot_id == SPDM_TPM_IAK_CERT_SLOT_ID) {
        libspdm_register_verify_spdm_cert_chain_func(spdm_context, spdm_verify_iak_cert_chain);
    }
    status = libspdm_get_certificate(spdm_context, session_id, slot_id, &cert_chain_size,
                                     cert_chain);
    libspdm_register_verify_spdm_cert_chain_func(spdm_context, verify_cert_chain);
    /* The identity binding trusts the CA that issued the IDevID and IAK certificates, so the
     * chain must also verify against a provisioned root. libspdm reports a chain that is
     * well formed but not issued by a trusted root as LIBSPDM_STATUS_VERIF_NO_AUTHORITY,
     * which is only a warning; reject it here. */
    result = LIBSPDM_STATUS_IS_SUCCESS(status);
    if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "slot %d certificate chain is not issued by a trusted root\n", slot_id));
    } else if (!result) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "GET_CERTIFICATE slot %d failed - 0x%x\n",
                       slot_id, (uint32_t)status));
    } else {
        identity->chain_hash_size = libspdm_get_hash_size(base_hash_algo);
        result = libspdm_hash_all(base_hash_algo, cert_chain, cert_chain_size,
                                  identity->chain_hash);
        if (result && signing_slot &&
            ((identity->chain_hash_size != used_hash_size) ||
             !libspdm_consttime_is_mem_equal(identity->chain_hash, used_hash, used_hash_size))) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "slot %d certificate chain differs from the one that verified the signature\n",
                           slot_id));
            free(cert_chain);
            return false;
        }
        /* The IAK verifier already parsed the IAK leaf into this cache entry. */
        result = result && (signing_slot ?
                            spdm_get_leaf_tpm_identity(base_hash_algo, cert_chain,
                                                       cert_chain_size, false, identity) :
                            (identity->public_key != NULL));
        if (!result) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "slot %d leaf certificate has no permitted TPM identity\n",
                           slot_id));
        }
        identity->valid = result;
    }
    if (!result) {
        spdm_clear_peer_identity_slot(identity);
    }
    free(cert_chain);
    return result;
}

bool spdm_tpm_quote_prepare_peer_identity(void *spdm_context, const uint32_t *session_id,
                                          uint8_t signing_slot_id)
{
    libspdm_data_parameter_t parameter;
    libspdm_return_t status;
    uint32_t base_hash_algo;
    size_t data_size;

    if ((spdm_context == NULL) || (signing_slot_id >= SPDM_MAX_SLOT_COUNT) ||
        (signing_slot_id == SPDM_TPM_IAK_CERT_SLOT_ID)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "TPM Quote needs a certificate signing slot other than IAK slot %d\n",
                       SPDM_TPM_IAK_CERT_SLOT_ID));
        return false;
    }

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_size = sizeof(base_hash_algo);
    base_hash_algo = 0;
    status = libspdm_get_data(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO, &parameter,
                              &base_hash_algo, &data_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return false;
    }

    if (!spdm_fetch_peer_identity(spdm_context, session_id, SPDM_TPM_IAK_CERT_SLOT_ID,
                                  base_hash_algo)) {
        return false;
    }
    return spdm_fetch_peer_identity(spdm_context, session_id, signing_slot_id, base_hash_algo);
}

void spdm_tpm_quote_reset_peer_identity(void)
{
    size_t slot;

    for (slot = 0; slot < SPDM_MAX_SLOT_COUNT; slot++) {
        spdm_clear_peer_identity_slot(&m_spdm_tpm_peer_identity[slot]);
    }
    m_spdm_tpm_peer_identity_owner = NULL;
    m_spdm_tpm_quote_expected = false;
}

/* Record that the peer of this connection is held to the Quote profile (see
 * m_spdm_tpm_quote_expected). Only DIGESTS discovery and Quote verification call it. */
static void spdm_tpm_mark_quote_expected(void *spdm_context)
{
    spdm_tpm_peer_identity_bind_context(spdm_context);
    m_spdm_tpm_quote_expected = true;
}

static bool spdm_verify_iak_identity_binding(uint8_t signing_slot_id)
{
    const spdm_tpm_peer_identity_t *device_identity;
    const spdm_tpm_peer_identity_t *iak_identity;

    if (signing_slot_id >= SPDM_MAX_SLOT_COUNT) {
        return false;
    }
    device_identity = &m_spdm_tpm_peer_identity[signing_slot_id];
    iak_identity = &m_spdm_tpm_peer_identity[SPDM_TPM_IAK_CERT_SLOT_ID];
    if (!device_identity->valid || !iak_identity->valid) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "IAK / device identity not recorded\n"));
        return false;
    }
    /* TCG DevID sec. 8.2: a relying party evaluating TPM internal data MUST check for
     * tcg-cap-verifiedTPMRestricted in the IAK certificate. An IDevID must not assert it. */
    if ((iak_identity->policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) == 0) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK certificate lacks tcg-cap-verifiedTPMRestricted\n"));
        return false;
    }
    if ((device_identity->policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) != 0) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "SPDM signing certificate asserts a restricted TPM key\n"));
        return false;
    }
    /* If either leaf carries hardwareModuleName, both must match; do not fall back to CN. */
    if ((device_identity->hw_module_name_size != 0) || (iak_identity->hw_module_name_size != 0)) {
        if ((device_identity->hw_module_name_size != 0) &&
            (device_identity->hw_module_name_size == iak_identity->hw_module_name_size) &&
            libspdm_consttime_is_mem_equal(device_identity->hw_module_name,
                                          iak_identity->hw_module_name,
                                          iak_identity->hw_module_name_size)) {
            return true;
        }
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK and IDevID hardwareModuleName missing or differ\n"));
        return false;
    }
    /* CN-serial binding only when both leaves lack hardwareModuleName (needs --tpm_cn_serial). */
    if ((device_identity->cn_serial_size != 0) &&
        (device_identity->cn_serial_size == iak_identity->cn_serial_size) &&
        libspdm_consttime_is_mem_equal(device_identity->cn_serial, iak_identity->cn_serial,
                                      iak_identity->cn_serial_size)) {
        return true;
    }
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "IAK and IDevID have no matching permitted CN serial\n"));
    return false;
}

/* Fetch the IAK and signing certificates before a measurement sequence, so that GET_CERTIFICATE
 * is not sent between GET_MEASUREMENTS requests. A signing slot without a verified chain (no
 * CERT step) is left to the first Quote, which then fails the identity check as before. */
static libspdm_return_t spdm_tpm_prefetch_peer_identity(void *spdm_context,
                                                        const uint32_t *session_id,
                                                        uint8_t signing_slot_id)
{
    uint8_t used_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t used_hash_size;

    if ((signing_slot_id >= SPDM_MAX_SLOT_COUNT) ||
        (signing_slot_id == SPDM_TPM_IAK_CERT_SLOT_ID) ||
        !spdm_tpm_quote_required(spdm_context) ||
        !spdm_get_used_cert_chain_hash(
            spdm_context, signing_slot_id,
            spdm_tpm_get_connection_u32(spdm_context, LIBSPDM_DATA_BASE_HASH_ALGO),
            used_hash, &used_hash_size)) {
        return LIBSPDM_STATUS_SUCCESS;
    }
    return spdm_tpm_quote_prepare_peer_identity(spdm_context, session_id, signing_slot_id) ?
           LIBSPDM_STATUS_SUCCESS : LIBSPDM_STATUS_INVALID_STATE_PEER;
}

libspdm_return_t spdm_tpm_discover_peer_slots(void *spdm_context, const uint32_t *session_id,
                                              uint8_t signing_slot_id)
{
    libspdm_return_t status;

    if (spdm_context == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (((spdm_tpm_get_connection_u32(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS) &
          SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP) == 0) ||
        !spdm_tpm_quote_negotiated(spdm_context)) {
        return LIBSPDM_STATUS_SUCCESS;
    }

    /* Skip DIGESTS only when the IAK slot metadata is complete. A mask without the IAK bit
     * may be stale (--load_state, or DIGESTS from before the IAK was provisioned), and a
     * partial restore (CertInfo or KeyUsage alone) is incomplete: refresh both.
     * GET_DIGESTS records the slot metadata even when the caller discards the digests. */
    if (!spdm_tpm_peer_expects_quote(spdm_context)) {
        status = libspdm_get_digest(spdm_context, session_id, NULL, NULL);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    }
    if (spdm_tpm_peer_expects_quote(spdm_context)) {
        spdm_tpm_mark_quote_expected(spdm_context);
    }
    return spdm_tpm_prefetch_peer_identity(spdm_context, session_id, signing_slot_id);
}

/* The sample advertises its IAK as GenericCert with StandardsKeyUse only. */
bool spdm_tpm_peer_expects_quote(void *spdm_context)
{
    libspdm_data_parameter_t parameter;
    spdm_key_usage_bit_mask_t key_usage;
    size_t data_size;
    const uint8_t slot = SPDM_TPM_IAK_CERT_SLOT_ID;

    if ((spdm_context == NULL) || !spdm_tpm_quote_negotiated(spdm_context) ||
        ((spdm_tpm_get_connection_u8(spdm_context, LIBSPDM_DATA_PEER_PROVISIONED_SLOT_MASK, 0) &
          (1u << slot)) == 0) ||
        ((spdm_tpm_get_connection_u8(spdm_context, LIBSPDM_DATA_PEER_CERT_INFO, slot) &
          SPDM_CERTIFICATE_INFO_CERT_MODEL_MASK) !=
         SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT)) {
        return false;
    }
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    parameter.additional_data[0] = slot;
    key_usage = 0;
    data_size = sizeof(key_usage);
    libspdm_get_data(spdm_context, LIBSPDM_DATA_PEER_KEY_USAGE_BIT_MASK, &parameter,
                     &key_usage, &data_size);
    return key_usage == SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE;
}

bool spdm_tpm_quote_required(void *spdm_context)
{
    /* The latch applies only while the connection still negotiates the Quote profile, so a
     * renegotiated ordinary connection is never held to it. */
    return m_spdm_tpm_require_quote || spdm_tpm_peer_expects_quote(spdm_context) ||
           (m_spdm_tpm_quote_expected && (m_spdm_tpm_peer_identity_owner == spdm_context) &&
            spdm_tpm_quote_negotiated(spdm_context));
}

static bool spdm_verify_tpm_quote_measurement(
    void *spdm_context,
    uint8_t signing_slot_id,
    uint32_t measurement_hash_algo,
    const uint8_t *measurement_record,
    uint32_t measurement_record_length,
    const uint8_t *request_nonce,
    bool quote_present,
    uint8_t iak_slot_id,
    const void *quote,
    size_t quote_size)
{
    static const uint8_t pcr_profile[] = LIBSPDM_TPM_PCR_MEASUREMENT_INDICES;
    void *iak_public_key;
    bool result;

    if (!quote_present) {
        size_t offset;
        size_t block_size;

        /* Unsigned measurements need no Quote. Peers outside the TPM Quote profile need none
         * unless the local policy requires one: DIGESTS alone cannot waive the Quote, since
         * outside a session the measurement signature does not cover it. */
        if (request_nonce == NULL) {
            return true;
        }
        if (!spdm_tpm_quote_required(spdm_context)) {
            return true;
        }
        /* An empty record contains no PCR blocks requiring a Quote. */
        if (measurement_record_length == 0) {
            return true;
        }
        if (measurement_record == NULL) {
            return false;
        }
        /* Parse SPDM block boundaries only; TPM evidence parsing stays in libspdm. */
        for (offset = 0; offset < measurement_record_length; offset += block_size) {
            if (measurement_record_length - offset <
                sizeof(spdm_measurement_block_common_header_t)) {
                return false;
            }
            block_size = sizeof(spdm_measurement_block_common_header_t) +
                         libspdm_read_uint16(measurement_record + offset + 2);
            if (block_size > measurement_record_length - offset) {
                return false;
            }
            if (libspdm_tpm_measurement_pcr_index(measurement_record[offset]) <
                LIBSPDM_TPM_PCR_COUNT) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "signed PCR measurement has no TPM Quote\n"));
                return false;
            }
        }
        return true;
    }

    /* The Quote names its IAK slot; it must be the configured IAK slot, which is never the
     * slot that signed MEASUREMENTS. */
    if ((iak_slot_id != SPDM_TPM_IAK_CERT_SLOT_ID) || (iak_slot_id == signing_slot_id)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "TPM Quote iak_slot_id %d invalid (IAK slot %d, signing slot %d)\n",
                       iak_slot_id, SPDM_TPM_IAK_CERT_SLOT_ID, signing_slot_id));
        return false;
    }
    if (request_nonce == NULL) {
        return false;
    }

    if (!spdm_verify_iak_identity_binding(signing_slot_id)) {
        return false;
    }

    iak_public_key = m_spdm_tpm_peer_identity[SPDM_TPM_IAK_CERT_SLOT_ID].public_key;
    if (iak_public_key == NULL) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "IAK public key (slot %d) not provisioned\n",
                       SPDM_TPM_IAK_CERT_SLOT_ID));
        return false;
    }
    /* The Quote must attest exactly the PCRs reported in measurement_record. */
    result = libspdm_tpm_verify_quote_measurement_record(
        iak_public_key, quote, quote_size, request_nonce, SPDM_NONCE_SIZE,
        measurement_hash_algo, pcr_profile, sizeof(pcr_profile),
        measurement_record, measurement_record_length);
    if (!result) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "TPM Quote does not attest the measurement record PCRs\n"));
    }
    return result;
}

libspdm_return_t spdm_tpm_verify_signed_measurement(
    void *spdm_context, const uint32_t *session_id, uint8_t signing_slot_id,
    const uint8_t *measurement_record, uint32_t measurement_record_length,
    const uint8_t *request_nonce, const uint8_t *opaque_data, size_t opaque_data_size,
    bool *quote_verified)
{
    libspdm_data_parameter_t parameter;
    libspdm_return_t status;
    uint32_t measurement_hash_algo;
    size_t data_size;
    uint8_t iak_slot_id;
    const void *quote;
    size_t quote_size;
    bool quote_present;

    if (quote_verified != NULL) {
        *quote_verified = false;
    }
    if (spdm_context == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    /* Fmt1 Quote parsing applies only when OpaqueDataFmt1 was negotiated. Pre-1.2
     * peers may carry other opaque layouts that must not be treated as a bad Quote. */
    quote_present = false;
    iak_slot_id = 0;
    quote = NULL;
    quote_size = 0;
    {
        if (libspdm_tpm_quote_opaque_format_supported(
                spdm_tpm_get_connection_version(spdm_context),
                spdm_tpm_get_connection_u8(spdm_context, LIBSPDM_DATA_OTHER_PARAMS_SUPPORT, 0))) {
            switch (libspdm_tpm_quote_opaque_parse(opaque_data, opaque_data_size,
                                                   &iak_slot_id, &quote, &quote_size)) {
            case LIBSPDM_TPM_QUOTE_OPAQUE_VALID:
                quote_present = true;
                break;
            case LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT:
                break;
            case LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED:
            default:
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "malformed TPM Quote opaque element\n"));
                return LIBSPDM_STATUS_INVALID_STATE_PEER;
            }
        }
    }

    if (quote_present &&
        !spdm_tpm_quote_prepare_peer_identity(spdm_context, session_id, signing_slot_id)) {
        return LIBSPDM_STATUS_INVALID_STATE_PEER;
    }
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_size = sizeof(measurement_hash_algo);
    status = libspdm_get_data(spdm_context, LIBSPDM_DATA_MEASUREMENT_HASH_ALGO, &parameter,
                              &measurement_hash_algo, &data_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return status;
    }
    if (!spdm_verify_tpm_quote_measurement(spdm_context, signing_slot_id,
                                           measurement_hash_algo,
                                           measurement_record, measurement_record_length,
                                           request_nonce, quote_present,
                                           iak_slot_id, quote, quote_size)) {
        return LIBSPDM_STATUS_INVALID_STATE_PEER;
    }
    if (quote_present) {
        /* A peer that returned a verified Quote keeps requiring one for this connection. */
        spdm_tpm_mark_quote_expected(spdm_context);
    }
    if (quote_verified != NULL) {
        *quote_verified = quote_present;
    }
    return LIBSPDM_STATUS_SUCCESS;
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT */
