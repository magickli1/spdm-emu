/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#ifndef TPM_QUOTE_VERIFY_H
#define TPM_QUOTE_VERIFY_H

#include "hal/base.h"
#include "library/spdm_return_status.h"
#include "internal/libspdm_lib_config.h"
#if LIBSPDM_TPM_SUPPORT
#include "library/spdm_tpm_quote_opaque.h"
#endif

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT

#include "library/spdm_common_lib.h"

typedef struct {
    const uint8_t *issuer;
    size_t issuer_size;
    const char *idevid_prefix;
    const char *iak_prefix;
} spdm_tpm_cn_serial_policy_t;

extern spdm_tpm_cn_serial_policy_t m_spdm_tpm_cn_serial_policy;

/* Local policy (--tpm_require_quote): one signed ALL request collects the measurements, and
 * its verified TPM Quote must cover the reported PCRs (LIBSPDM_TPM_PCRS), whatever the peer
 * advertises in DIGESTS. */
extern bool m_spdm_tpm_require_quote;

/* Discover the peer slots before requesting signed measurements unless the IAK slot
 * metadata is already complete. When a Quote is required, also fetch the IAK and
 * signing_slot_id certificates now, before the measurement sequence starts. */
libspdm_return_t spdm_tpm_discover_peer_slots(void *spdm_context, const uint32_t *session_id,
                                              uint8_t signing_slot_id);

/* Call after each successful GET_DIGESTS: once DIGESTS advertises the IAK slot, the connection
 * keeps requiring a Quote even if a later DIGESTS response withdraws it. */
void spdm_tpm_quote_note_digests(void *spdm_context);

/**
 * True when the connection uses multi-key and OpaqueDataFmt1 and DIGESTS advertises the
 * configured IAK slot as GenericCert with StandardsKeyUse only.
 */
bool spdm_tpm_peer_expects_quote(void *spdm_context);

/**
 * True when a signed PCR measurement must carry a TPM Quote: the local policy requires it
 * (m_spdm_tpm_require_quote), DIGESTS advertises the IAK slot, or earlier in this connection
 * DIGESTS discovery saw the IAK slot or a Quote verified. A later DIGESTS response does not
 * clear the latter. This query does not change any state.
 */
bool spdm_tpm_quote_required(void *spdm_context);

/**
 * Verify a signed MEASUREMENTS response according to the TPM Quote profile.
 * The response must already have passed SPDM transcript signature verification.
 * For a Quote, this checks the certificate binding, IAK signature, freshness and PCRs.
 *
 * @param[out] quote_verified  Optional. True only when a TPM Quote was verified.
 *
 * @return LIBSPDM_STATUS_SUCCESS if verification succeeds or the policy requires no Quote.
 */
libspdm_return_t spdm_tpm_verify_signed_measurement(
    void *spdm_context, const uint32_t *session_id, uint8_t signing_slot_id,
    const uint8_t *measurement_record, uint32_t measurement_record_length,
    const uint8_t *request_nonce, const uint8_t *opaque_data, size_t opaque_data_size,
    bool *quote_verified);

/**
 * Fetch (GET_CERTIFICATE) the IAK slot and signing slot certificate chains if needed and record
 * the TPM identity and certificatePolicies of each leaf, for the
 * IAK / IDevID same-TPM binding check. Each chain must verify against a provisioned root
 * (LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT): a chain libspdm reports as
 * LIBSPDM_STATUS_VERIF_NO_AUTHORITY is rejected. The signing slot chain must be the chain
 * that verified the signed response; call this after that verification.
 *
 * @retval true   Both identities recorded.
 * @retval false  A chain could not be fetched, is not issued by a trusted root, lacks a
 *                permitted TPM identity, the signing slot chain differs
 *                from the verified one, or signing_slot_id is not a certificate slot distinct
 *                from the IAK slot.
 */
bool spdm_tpm_quote_prepare_peer_identity(void *spdm_context, const uint32_t *session_id,
                                          uint8_t signing_slot_id);

/* Forget recorded peer identities, e.g. on a new connection. */
void spdm_tpm_quote_reset_peer_identity(void);

/* True once this connection verified a TPM Quote that covers every reported PCR
 * (LIBSPDM_TPM_PCRS) under --tpm_require_quote. A run that skips measurements, for example
 * because the peer lacks MEAS_CAP, never sets it. */
bool spdm_tpm_quote_requirement_met(void);

/* True once a signed measurement of this connection failed TPM Quote verification, or the IAK or
 * signing certificate fetched before the measurements was rejected, for example inside a
 * session, whose routine only logs errors. The requester then fails at exit. */
bool spdm_tpm_quote_rejected(void);

/* Check a certificate chain exported for the IAK slot against the IAK chain that this
 * connection verified for its Quote, so that exported evidence matches the verified binding.
 *
 * @retval true   cert_chain hashes to the verified IAK chain, or no IAK chain was verified.
 * @retval false  An IAK chain was verified and cert_chain is missing or differs from it.
 */
bool spdm_tpm_quote_iak_chain_matches(void *spdm_context, const void *cert_chain,
                                      size_t cert_chain_size);

#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT */

#endif /* TPM_QUOTE_VERIFY_H */
