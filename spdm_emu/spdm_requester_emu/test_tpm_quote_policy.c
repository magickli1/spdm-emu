/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

/* Seed the verifier cache as if GET_CERTIFICATE had succeeded. Stub only the final Quote check. */
#define libspdm_tpm_verify_quote_measurement_record test_verify_quote_measurement_record
#include "tpm_quote_verify.c"
#undef libspdm_tpm_verify_quote_measurement_record

/* The test builds libspdm contexts directly, so it needs the internal context layout. */
#include "internal/libspdm_common_lib.h"

#include <stdio.h>

spdm_tpm_cn_serial_policy_t m_spdm_tpm_cn_serial_policy;
bool m_spdm_tpm_require_quote;
bool m_verbose;
uint32_t m_use_cert_buf_size;
uint32_t m_use_cert_block_len;

static unsigned int m_quote_checks;

bool test_verify_quote_measurement_record(
    const void *pub_key_context, const void *quote_buffer, size_t quote_buffer_size,
    const uint8_t *expected_nonce, size_t expected_nonce_size, uint32_t measurement_hash_algo,
    const uint8_t *pcr_measurement_indices, size_t pcr_count, const void *measurement_record,
    size_t measurement_record_length)
{
    m_quote_checks++;
    return true;
}

static bool cache_peer_identity(libspdm_context_t *context, uint8_t slot, bool restricted)
{
    spdm_tpm_peer_identity_t *identity = &m_spdm_tpm_peer_identity[slot];
    const uint32_t hash_algo = context->connection_info.algorithm.base_hash_algo;

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    context->connection_info.peer_used_cert_chain[slot].buffer_size = 1;
    context->connection_info.peer_used_cert_chain[slot].buffer[0] = slot;
#else
    context->connection_info.peer_used_cert_chain[slot].buffer_hash_size =
        libspdm_get_hash_size(hash_algo);
    context->connection_info.peer_used_cert_chain[slot].buffer_hash[0] = slot;
    /* A chain hash counts only with its extracted leaf key. The context is never freed, so a
     * placeholder suffices. */
    context->connection_info.peer_used_cert_chain[slot].leaf_cert_public_key = identity;
#endif
    identity->valid = true;
    identity->hw_module_name[0] = 1;
    identity->hw_module_name_size = 1;
    identity->policy_flags = restricted ? LIBSPDM_TPM_CERT_POLICY_RESTRICTED : 0;
    identity->chain_hash_size = sizeof(identity->chain_hash);
    return libspdm_get_peer_used_cert_chain_hash(context, slot, identity->chain_hash,
                                                 &identity->chain_hash_size);
}

int main(void)
{
    static libspdm_context_t context;
    const uint8_t iak_slot = LIBSPDM_TPM_IAK_SLOT_ID;
    spdm_tpm_peer_identity_t *iak = &m_spdm_tpm_peer_identity[iak_slot];
    uint8_t record[sizeof(spdm_measurement_block_dmtf_t) + 32] = {0};
    uint8_t nonce[SPDM_NONCE_SIZE] = {0};
    /* The real opaque codec wraps this placeholder for the stubbed TPM verification. */
    const uint8_t quote[] = {0, 1, 0, 0};
    uint8_t opaque[SPDM_MAX_OPAQUE_DATA_SIZE];
    size_t opaque_size = sizeof(opaque);
    bool quote_verified;
    libspdm_return_t status;
    uint8_t first_pcr;

    /* An IAK must have the key type of the negotiated BaseAsymAlgo: same-size RSA schemes share
     * one, each ECDSA curve is its own. */
    if ((spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048) !=
         spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048)) ||
        (spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256) ==
         spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384)) ||
        (spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048) ==
         spdm_tpm_asym_key_type(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072))) {
        fprintf(stderr, "IAK key type does not follow the negotiated BaseAsymAlgo rules\n");
        return EXIT_FAILURE;
    }

    context.connection_info.version = SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    context.connection_info.multi_key_conn_rsp = true;
    context.connection_info.algorithm.other_params_support = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    context.connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    context.connection_info.algorithm.measurement_hash_algo =
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    context.connection_info.peer_provisioned_slot_mask = (uint8_t)(1u << iak_slot);
    context.connection_info.peer_cert_info[iak_slot] =
        SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    context.connection_info.peer_key_usage_bit_mask[iak_slot] =
        SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE;
    /* The record reports the first PCR of LIBSPDM_TPM_PCRS. */
    for (first_pcr = 0; !libspdm_tpm_is_pcr_reported(first_pcr); first_pcr++) {
    }
    record[0] = libspdm_tpm_pcr_measurement_index(first_pcr);
    record[1] = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    libspdm_write_uint16(record + 2,
                         sizeof(record) - sizeof(spdm_measurement_block_common_header_t));
    record[4] = SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT;
    libspdm_write_uint16(record + 5, 32);

    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, NULL, 0, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified || (m_quote_checks != 0)) {
        fprintf(stderr, "Signed PCR without a required TPM Quote was not rejected\n");
        return EXIT_FAILURE;
    }
    if (!spdm_tpm_quote_rejected()) {
        fprintf(stderr, "A rejected TPM Quote was not recorded for the connection\n");
        return EXIT_FAILURE;
    }
    /* A PCR outside the local LIBSPDM_TPM_PCRS is still a PCR that needs the Quote. */
    {
        uint8_t unreported_pcr_record[sizeof(record)];
        uint8_t unreported_pcr;

        for (unreported_pcr = 0;
             (unreported_pcr < LIBSPDM_TPM_PCR_COUNT) && libspdm_tpm_is_pcr_reported(unreported_pcr);
             unreported_pcr++) {
        }
        if (unreported_pcr < LIBSPDM_TPM_PCR_COUNT) {
            libspdm_copy_mem(unreported_pcr_record, sizeof(unreported_pcr_record), record, sizeof(record));
            unreported_pcr_record[0] = libspdm_tpm_pcr_measurement_index(unreported_pcr);
            status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, unreported_pcr_record,
                                                        sizeof(unreported_pcr_record), nonce, NULL, 0,
                                                        &quote_verified);
            if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified) {
                fprintf(stderr,
                        "Signed PCR outside LIBSPDM_TPM_PCRS was accepted without a Quote\n");
                return EXIT_FAILURE;
            }
        }
    }

    spdm_tpm_peer_identity_bind_context(&context);
    if (!cache_peer_identity(&context, 0, false) || !cache_peer_identity(&context, iak_slot,
                                                                         true) ||
        !libspdm_tpm_quote_opaque_encode(iak_slot, quote, sizeof(quote), opaque, &opaque_size)) {
        fprintf(stderr, "Could not initialize the TPM Quote policy fixture\n");
        return EXIT_FAILURE;
    }
    /* The stub only observes whether the verifier reached the cryptographic check. */
    iak->public_key = iak;
    /* A signed count has no MeasurementRecord to bind a Quote to. */
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, NULL, 0,
                                                nonce, NULL, 0, &quote_verified);
    if ((status != LIBSPDM_STATUS_SUCCESS) || quote_verified) {
        fprintf(stderr, "Signed measurement count without a Quote was rejected\n");
        return EXIT_FAILURE;
    }
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, NULL, 0,
                                                nonce, opaque, opaque_size, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified || (m_quote_checks != 0)) {
        fprintf(stderr, "Signed measurement count allowed an unbound Quote\n");
        return EXIT_FAILURE;
    }
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, opaque, opaque_size, &quote_verified);
    if ((status != LIBSPDM_STATUS_SUCCESS) || !quote_verified || (m_quote_checks != 1)) {
        fprintf(stderr, "Matching device identities did not reach Quote verification\n");
        return EXIT_FAILURE;
    }

    /* --tpm_require_quote needs the Quote to cover every reported PCR, not only the PCRs of the
     * record. The record of the test reports the first reported PCR only. */
    {
        static uint8_t full_record[LIBSPDM_TPM_PCR_COUNT * sizeof(record)];
        const unsigned int saved_quote_checks = m_quote_checks;
        size_t full_record_size;
        uint8_t pcr;

        m_spdm_tpm_require_quote = true;
        status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                    nonce, opaque, opaque_size, &quote_verified);
        if ((LIBSPDM_TPM_PCR_MASK & (LIBSPDM_TPM_PCR_MASK - 1)) != 0) {
            if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified) {
                fprintf(stderr, "--tpm_require_quote accepted a Quote over a partial PCR set\n");
                return EXIT_FAILURE;
            }
        }
        full_record_size = 0;
        for (pcr = 0; pcr < LIBSPDM_TPM_PCR_COUNT; pcr++) {
            if (!libspdm_tpm_is_pcr_reported(pcr)) {
                continue;
            }
            libspdm_copy_mem(full_record + full_record_size,
                             sizeof(full_record) - full_record_size, record, sizeof(record));
            full_record[full_record_size] = libspdm_tpm_pcr_measurement_index(pcr);
            full_record_size += sizeof(record);
        }
        status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, full_record,
                                                    full_record_size, nonce, opaque,
                                                    opaque_size, &quote_verified);
        if ((status != LIBSPDM_STATUS_SUCCESS) || !quote_verified) {
            fprintf(stderr, "--tpm_require_quote rejected a Quote over the reported PCRs\n");
            return EXIT_FAILURE;
        }
        m_spdm_tpm_require_quote = false;
        m_quote_checks = saved_quote_checks;
    }

    iak->hw_module_name[0] = 2;
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, opaque, opaque_size, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified || (m_quote_checks != 1)) {
        fprintf(stderr, "TPM Quote from a different device identity was not rejected\n");
        return EXIT_FAILURE;
    }
    iak->hw_module_name[0] = 1;

    /* A new signing slot chain must drop the cached identity instead of failing forever.
     * The zeroed context cannot send GET_CERTIFICATE, so the refetch itself fails here. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    context.connection_info.peer_used_cert_chain[0].buffer[0] ^= 0xFF;
#else
    context.connection_info.peer_used_cert_chain[0].buffer_hash[0] ^= 0xFF;
#endif
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, opaque, opaque_size, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified ||
        m_spdm_tpm_peer_identity[0].valid) {
        fprintf(stderr, "Stale signing slot identity was not cleared after a chain change\n");
        return EXIT_FAILURE;
    }

    /* A slot mask without the IAK bit may be stale: GET_DIGESTS must be attempted.
     * Slot 0xF skips certificate prefetch, so only the DIGESTS refresh can fail here. */
    context.connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
    context.connection_info.peer_provisioned_slot_mask = (uint8_t)(0x13 & ~(1u << iak_slot));
    if (spdm_tpm_discover_peer_slots(&context, NULL, 0xF) == LIBSPDM_STATUS_SUCCESS) {
        fprintf(stderr, "Slot mask without the IAK slot skipped the DIGESTS refresh\n");
        return EXIT_FAILURE;
    }

    /* The Quote verified above keeps this connection requiring one, whatever DIGESTS says. */
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, NULL, 0, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified) {
        fprintf(stderr, "A peer that returned a Quote omitted it later without rejection\n");
        return EXIT_FAILURE;
    }

    /* A new connection starts without that expectation. The placeholder IAK key is not a
     * real key context, so detach it before the reset frees the cached identities. */
    iak->public_key = NULL;
    spdm_tpm_quote_reset_peer_identity();
    if (spdm_tpm_quote_rejected()) {
        fprintf(stderr, "A new connection kept the rejected TPM Quote of the last one\n");
        return EXIT_FAILURE;
    }
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, NULL, 0, &quote_verified);
    if (status != LIBSPDM_STATUS_SUCCESS) {
        fprintf(stderr, "Peer outside the Quote profile was rejected without local policy\n");
        return EXIT_FAILURE;
    }

    /* Once DIGESTS advertises the IAK slot, a later DIGESTS without it cannot waive the Quote. */
    context.connection_info.peer_provisioned_slot_mask = (uint8_t)(0x01 | (1u << iak_slot));
    context.connection_info.peer_cert_info[iak_slot] =
        SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    context.connection_info.peer_key_usage_bit_mask[iak_slot] =
        SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE;
    if (!spdm_tpm_quote_required(&context)) {
        fprintf(stderr, "Advertised IAK slot did not require a Quote\n");
        return EXIT_FAILURE;
    }
    /* Asking does not latch; discovery does (slot 0xF skips the certificate prefetch). */
    context.connection_info.peer_provisioned_slot_mask = 0x01;
    if (spdm_tpm_quote_required(&context)) {
        fprintf(stderr, "spdm_tpm_quote_required changed the Quote policy state\n");
        return EXIT_FAILURE;
    }
    context.connection_info.peer_provisioned_slot_mask = (uint8_t)(0x01 | (1u << iak_slot));
    if (spdm_tpm_discover_peer_slots(&context, NULL, 0xF) != LIBSPDM_STATUS_SUCCESS) {
        fprintf(stderr, "DIGESTS discovery failed with complete IAK slot metadata\n");
        return EXIT_FAILURE;
    }
    context.connection_info.peer_provisioned_slot_mask = 0x01;
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, NULL, 0, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified) {
        fprintf(stderr, "Withdrawing the IAK slot from DIGESTS waived the Quote\n");
        return EXIT_FAILURE;
    }
    spdm_tpm_quote_reset_peer_identity();

    /* A malformed Quote (non-zero table reserved byte) rejected before the context is first
     * bound stays rejected when discovery then binds it. */
    opaque[1] = 1;
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, opaque, opaque_size, &quote_verified);
    opaque[1] = 0;
    context.connection_info.peer_provisioned_slot_mask = (uint8_t)(0x01 | (1u << iak_slot));
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) ||
        (spdm_tpm_discover_peer_slots(&context, NULL, 0xF) != LIBSPDM_STATUS_SUCCESS) ||
        !spdm_tpm_quote_rejected()) {
        fprintf(stderr, "Binding the context cleared a rejected TPM Quote\n");
        return EXIT_FAILURE;
    }
    spdm_tpm_quote_reset_peer_identity();
    context.connection_info.peer_provisioned_slot_mask = 0x01;

    /* With the local policy, a peer that hides its IAK slot cannot waive the Quote. */
    m_spdm_tpm_require_quote = true;
    status = spdm_tpm_verify_signed_measurement(&context, NULL, 0, record, sizeof(record),
                                                nonce, NULL, 0, &quote_verified);
    if ((status != LIBSPDM_STATUS_INVALID_STATE_PEER) || quote_verified) {
        fprintf(stderr, "--tpm_require_quote accepted a signed PCR without a Quote\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
