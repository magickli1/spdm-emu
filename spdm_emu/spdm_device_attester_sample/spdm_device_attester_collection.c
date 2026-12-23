/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_device_attester_sample.h"
#include "tpm_quote_verify.h"
#include <errno.h>

/* device_cert_chain_<slot>.bin: the slot digit follows the prefix. */
#define SPDM_ATTESTER_CERT_CHAIN_PREFIX "device_cert_chain_"
#define SPDM_ATTESTER_CERT_CHAIN_FILE SPDM_ATTESTER_CERT_CHAIN_PREFIX "0.bin"
#define SPDM_ATTESTER_CERT_CHAIN_SLOT_CHAR (sizeof(SPDM_ATTESTER_CERT_CHAIN_PREFIX) - 1)
#define SPDM_ATTESTER_MEASUREMENT_FILE "device_measurement.bin"

bool
spdm_device_evidence_clear (void)
{
    char cert_chain_name[] = SPDM_ATTESTER_CERT_CHAIN_FILE;
    uint8_t slot_id;
    bool cleared = true;

    if ((remove(SPDM_ATTESTER_MEASUREMENT_FILE) != 0) && (errno != ENOENT)) {
        printf("cannot remove %s\n", SPDM_ATTESTER_MEASUREMENT_FILE);
        cleared = false;
    }
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        cert_chain_name[SPDM_ATTESTER_CERT_CHAIN_SLOT_CHAR] = (char)(slot_id + '0');
        if ((remove(cert_chain_name) != 0) && (errno != ENOENT)) {
            printf("cannot remove %s\n", cert_chain_name);
            cleared = false;
        }
    }
    return cleared;
}

libspdm_return_t
spdm_device_evidence_collection (void *spdm_context)
{
    libspdm_return_t status;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    spdm_attester_cert_chain_struct_t cert_chain;
    uint8_t slot_id;
    uint32_t session_id;
    char cert_chain_name[] = SPDM_ATTESTER_CERT_CHAIN_FILE;
    char measurement_name[] = SPDM_ATTESTER_MEASUREMENT_FILE;

    /* get cert_chain 0 */
    slot_id = 0;
    cert_chain.cert_chain_size = sizeof(cert_chain.cert_chain);
    libspdm_zero_mem (cert_chain.cert_chain, sizeof(cert_chain.cert_chain));
    status = libspdm_get_certificate (spdm_context, NULL, slot_id,
                                      &cert_chain.cert_chain_size,
                                      cert_chain.cert_chain);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        printf("libspdm_get_certificate (slot=%d) - %x\n", slot_id, (uint32_t)status);
        return status;
    }
    if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
        printf("Slot %d: certificate chain matches no provisioned root "
               "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", slot_id);
    }
    cert_chain_name[SPDM_ATTESTER_CERT_CHAIN_SLOT_CHAR] = slot_id + '0';
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "write file - %s\n", cert_chain_name));
    if (!libspdm_write_output_file (cert_chain_name,
                                    cert_chain.cert_chain,
                                    cert_chain.cert_chain_size)) {
        printf("cannot write %s\n", cert_chain_name);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    /* setup session based on slot 0 */
    status = libspdm_start_session(
        spdm_context, false, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        0,
        SPDM_KEY_EXCHANGE_REQUEST_SESSION_POLICY_TERMINATION_POLICY_RUNTIME_UPDATE,
        &session_id,
        NULL, NULL);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        printf("libspdm_start_session - %x\n", (uint32_t)status);
        return status;
    }

    /* get measurement */
    measurement_record_length = sizeof(measurement_record);
    status = spdm_send_receive_get_measurement (spdm_context, &session_id, 0,
                                                measurement_record,
                                                &measurement_record_length);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        printf("spdm_send_receive_get_measurement - %x\n", (uint32_t)status);
        return status;
    }

    /* get cert_chain 1 ~ 7 */
    for (slot_id = 1; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        cert_chain.cert_chain_size = sizeof(cert_chain.cert_chain);
        libspdm_zero_mem (cert_chain.cert_chain, sizeof(cert_chain.cert_chain));
        status = libspdm_get_certificate_ex(
            spdm_context, &session_id, slot_id, 0,
            &cert_chain.cert_chain_size,
            cert_chain.cert_chain,
            NULL, 0);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            printf("libspdm_get_certificate (slot=%d) - %x\n", slot_id, (uint32_t)status);
            cert_chain.cert_chain_size = 0;
        }
        if (status == LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
            printf("Slot %d: certificate chain matches no provisioned root "
                   "(LIBSPDM_STATUS_VERIF_NO_AUTHORITY), continuing\n", slot_id);
        }
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT
        /* The exported IAK chain must be the one that verified the Quote. */
        if ((slot_id == LIBSPDM_TPM_IAK_SLOT_ID) &&
            !spdm_tpm_quote_iak_chain_matches(spdm_context, cert_chain.cert_chain,
                                              cert_chain.cert_chain_size)) {
            printf("Slot %d: certificate chain differs from the IAK chain that verified "
                   "the TPM Quote\n", slot_id);
            return LIBSPDM_STATUS_VERIF_FAIL;
        }
#endif
        cert_chain_name[SPDM_ATTESTER_CERT_CHAIN_SLOT_CHAR] = slot_id + '0';
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "write file - %s\n", cert_chain_name));
        if (!libspdm_write_output_file (cert_chain_name,
                                        cert_chain.cert_chain,
                                        cert_chain.cert_chain_size)) {
            printf("cannot write %s\n", cert_chain_name);
            return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
        }
    }

    /* stop session */
    status = libspdm_stop_session(spdm_context, session_id, 0);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        printf("libspdm_stop_session - %x\n", (uint32_t)status);
        return status;
    }

    /* Publish the measurement only after all certificate checks and session cleanup. */
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "write file - %s\n", measurement_name));
    if (!libspdm_write_output_file (measurement_name,
                                    measurement_record, measurement_record_length)) {
        printf("cannot write %s\n", measurement_name);
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }
    return LIBSPDM_STATUS_SUCCESS;
}
