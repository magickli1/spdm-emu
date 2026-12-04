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
#include "internal/libspdm_common_lib.h"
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
    return libspdm_tpm_get_public_key_from_cert(leaf_cert, leaf_cert_size,
                                                &identity->public_key_algo,
                                                &identity->public_key);
}

/* IAK certificates authenticate TPM evidence, not SPDM transcripts. Validate their actual
 * public-key algorithm while retaining certificate-chain and provisioned-root checks. */
static bool spdm_verify_iak_cert_chain(void *spdm_context, uint8_t slot_id,
                                       size_t cert_chain_size, const void *cert_chain,
                                       const void **trust_anchor, size_t *trust_anchor_size)
{
    libspdm_context_t *context;
    spdm_tpm_peer_identity_t identity;
    uint32_t base_hash_algo;
    bool result;

    context = spdm_context;
    if (slot_id != SPDM_TPM_IAK_CERT_SLOT_ID) {
        return false;
    }
    /* Accept any provisioned peer root; authority verify walks the same table. */
    {
        size_t root_index;
        bool has_root;

        has_root = false;
        for (root_index = 0; root_index < LIBSPDM_MAX_ROOT_CERT_SUPPORT; root_index++) {
            if ((context->local_context.peer_root_cert_provision[root_index] != NULL) &&
                (context->local_context.peer_root_cert_provision_size[root_index] != 0)) {
                has_root = true;
                break;
            }
        }
        if (!has_root) {
            return false;
        }
    }
    base_hash_algo = context->connection_info.algorithm.base_hash_algo;
    libspdm_zero_mem(&identity, sizeof(identity));
    if (!spdm_get_leaf_tpm_identity(base_hash_algo, cert_chain, cert_chain_size, true, &identity)) {
        return false;
    }
    result = ((identity.policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) != 0) &&
             libspdm_verify_certificate_chain_buffer(
        libspdm_get_connection_version(context), base_hash_algo,
        identity.public_key_algo, 0, cert_chain, cert_chain_size,
        false, SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) &&
             libspdm_verify_peer_cert_chain_buffer_authority(
        context, cert_chain, cert_chain_size, trust_anchor, trust_anchor_size);
    libspdm_asym_free(identity.public_key_algo, identity.public_key);
    return result;
}

/* Digest of the certificate chain libspdm holds for slot_id: the chain whose leaf key verified
 * the last response signed with that slot. */
static bool spdm_get_used_cert_chain_hash(const libspdm_context_t *context, uint8_t slot_id,
                                          uint32_t base_hash_algo, uint8_t *hash,
                                          size_t *hash_size)
{
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    if (context->connection_info.peer_used_cert_chain[slot_id].buffer_size == 0) {
        return false;
    }
    *hash_size = libspdm_get_hash_size(base_hash_algo);
    return libspdm_hash_all(base_hash_algo,
                            context->connection_info.peer_used_cert_chain[slot_id].buffer,
                            context->connection_info.peer_used_cert_chain[slot_id].buffer_size,
                            hash);
#else
    *hash_size = context->connection_info.peer_used_cert_chain[slot_id].buffer_hash_size;
    if (*hash_size == 0) {
        return false;
    }
    libspdm_copy_mem(hash, LIBSPDM_MAX_HASH_SIZE,
                     context->connection_info.peer_used_cert_chain[slot_id].buffer_hash,
                     *hash_size);
    return true;
#endif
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
    libspdm_context_t *context;
    libspdm_verify_spdm_cert_chain_func verify_cert_chain;
    uint8_t used_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t used_hash_size;
    bool signing_slot;

    if ((spdm_context == NULL) || (slot_id >= SPDM_MAX_SLOT_COUNT)) {
        return false;
    }
    spdm_tpm_peer_identity_bind_context(spdm_context);
    context = spdm_context;
    identity = &m_spdm_tpm_peer_identity[slot_id];
    /* The signing slot identity must come from the chain that verified the signature,
     * not from a chain the responder returns afterwards. */
    signing_slot = (slot_id != SPDM_TPM_IAK_CERT_SLOT_ID);
    if (signing_slot &&
        !spdm_get_used_cert_chain_hash(context, slot_id, base_hash_algo, used_hash,
                                       &used_hash_size)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "slot %d has no verified certificate chain\n",
                       slot_id));
        return false;
    }
    if (identity->valid) {
        if (signing_slot) {
            return (identity->chain_hash_size == used_hash_size) &&
                   libspdm_consttime_is_mem_equal(identity->chain_hash, used_hash,
                                                  used_hash_size);
        }
        /* IAK: reuse only when libspdm still holds the same chain (hash the transcript
         * buffer when LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is enabled). */
        if (spdm_get_used_cert_chain_hash(context, slot_id, base_hash_algo, used_hash,
                                          &used_hash_size) &&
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
    verify_cert_chain = context->local_context.verify_peer_spdm_cert_chain;
    /* Quote policy needs the IAK verifier even when a requester already registered a
     * general hook; restore the prior hook after GET_CERTIFICATE. */
    if (slot_id == SPDM_TPM_IAK_CERT_SLOT_ID) {
        libspdm_register_verify_spdm_cert_chain_func(context, spdm_verify_iak_cert_chain);
    }
    status = libspdm_get_certificate(spdm_context, session_id, slot_id, &cert_chain_size,
                                     cert_chain);
    libspdm_register_verify_spdm_cert_chain_func(context, verify_cert_chain);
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
        result = result && spdm_get_leaf_tpm_identity(base_hash_algo, cert_chain,
                                                      cert_chain_size, !signing_slot, identity);
        if (!result) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "slot %d leaf certificate has no permitted TPM identity\n",
                           slot_id));
        }
        identity->valid = result;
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

static bool spdm_tpm_quote_negotiated(const libspdm_connection_info_t *connection)
{
    return libspdm_tpm_quote_profile_negotiated(
        connection->multi_key_conn_rsp, connection->version,
        connection->algorithm.other_params_support);
}

libspdm_return_t spdm_tpm_discover_peer_slots(void *spdm_context, const uint32_t *session_id)
{
    libspdm_context_t *context;
    const uint8_t iak_slot = SPDM_TPM_IAK_CERT_SLOT_ID;
    uint8_t slot_mask;

    context = spdm_context;
    if (context == NULL) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    if (((context->connection_info.capability.flags &
          SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP) == 0) ||
        !spdm_tpm_quote_negotiated(&context->connection_info)) {
        return LIBSPDM_STATUS_SUCCESS;
    }

    slot_mask = context->connection_info.peer_provisioned_slot_mask;
    /* Skip DIGESTS only when Quote policy can already decide from full IAK metadata.
     * Partial restore (CertInfo or KeyUsage alone) must refresh DIGESTS. */
    if (slot_mask != 0) {
        if (((slot_mask & (1u << iak_slot)) == 0) ||
            (((context->connection_info.peer_cert_info[iak_slot] &
               SPDM_CERTIFICATE_INFO_CERT_MODEL_MASK) ==
              SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) &&
             (context->connection_info.peer_key_usage_bit_mask[iak_slot] ==
              SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE))) {
            return LIBSPDM_STATUS_SUCCESS;
        }
    }

    /* GET_DIGESTS records the slot metadata even when the caller discards the digests. */
    return libspdm_get_digest(context, session_id, NULL, NULL);
}

/* The sample advertises its IAK as GenericCert with StandardsKeyUse only. */
bool spdm_tpm_peer_expects_quote(void *spdm_context)
{
    const libspdm_context_t *context;
    const uint8_t slot = SPDM_TPM_IAK_CERT_SLOT_ID;

    context = spdm_context;
    return (context != NULL) && spdm_tpm_quote_negotiated(&context->connection_info) &&
           ((context->connection_info.peer_provisioned_slot_mask & (1u << slot)) != 0) &&
           ((context->connection_info.peer_cert_info[slot] &
             SPDM_CERTIFICATE_INFO_CERT_MODEL_MASK) ==
            SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) &&
           (context->connection_info.peer_key_usage_bit_mask[slot] ==
            SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE);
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

        /* Unsigned measurements and peers outside the TPM Quote profile need no Quote. */
        if (request_nonce == NULL) {
            return true;
        }
        if (!spdm_tpm_peer_expects_quote(spdm_context)) {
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
        const libspdm_context_t *context;

        context = spdm_context;
        if (libspdm_tpm_quote_opaque_format_supported(
                context->connection_info.version,
                context->connection_info.algorithm.other_params_support)) {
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
    if (quote_verified != NULL) {
        *quote_verified = quote_present;
    }
    return LIBSPDM_STATUS_SUCCESS;
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT */
