/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_measurement.h"

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
#include "library/spdm_requester_lib.h"

#if LIBSPDM_TPM_SUPPORT
#include "spdm_emu.h"
#include "tpm_quote_verify.h"
#endif

libspdm_return_t spdm_emu_get_measurement(
    void *spdm_context, const uint32_t *session_id, uint8_t request_attribute,
    uint8_t index, uint8_t slot_id, const void *requester_context, uint8_t *number_of_blocks,
    uint32_t *record_length, void *record, libspdm_return_t *quote_status)
{
    bool count_only = index ==
                      SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS;

    if ((number_of_blocks == NULL) || (quote_status == NULL) ||
        (!count_only && ((record_length == NULL) || (record == NULL)))) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }
    *quote_status = LIBSPDM_STATUS_SUCCESS;

#if LIBSPDM_TPM_SUPPORT
    if ((request_attribute & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) != 0) {
        uint8_t requester_nonce[SPDM_NONCE_SIZE];
        uint8_t opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];
        size_t opaque_data_size;
        bool quote_verified;
        libspdm_return_t status;

        opaque_data_size = sizeof(opaque_data);
        status = libspdm_get_measurement_ex2(
            spdm_context, session_id, request_attribute, index, slot_id, requester_context,
            NULL, number_of_blocks, record_length, record,
            NULL, requester_nonce, NULL, opaque_data, &opaque_data_size);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }

        *quote_status = spdm_tpm_verify_signed_measurement(
            spdm_context, session_id, slot_id, count_only ? NULL : record,
            count_only ? 0 : *record_length, requester_nonce,
            opaque_data, opaque_data_size, &quote_verified);
        if (LIBSPDM_STATUS_IS_ERROR(*quote_status)) {
            EMU_ERR("TPM Quote verification failed\n");
            return *quote_status;
        }
        if (quote_verified) {
            EMU_INFO("TPM Quote verification passed (IAK slot %d)\n", LIBSPDM_TPM_IAK_SLOT_ID);
        }
        return status;
    }
#endif

    return libspdm_get_measurement_ex2(
        spdm_context, session_id, request_attribute, index, slot_id, requester_context,
        NULL, number_of_blocks, record_length, record, NULL, NULL, NULL, NULL, NULL);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */
