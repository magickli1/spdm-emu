/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#ifndef SPDM_EMU_MEASUREMENT_H
#define SPDM_EMU_MEASUREMENT_H

#include "hal/base.h"
#include "internal/libspdm_lib_config.h"
#include "library/spdm_return_status.h"

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/* Fetch the measurement count, an individual record or ALL records.
 * number_of_blocks and quote_status are required. Count-only requests may omit
 * record_length and record.
 * On signed TPM paths, Quote verification failure is returned as the primary status and in
 * quote_status; GET_MEASUREMENTS success with a verified or absent-but-allowed Quote returns
 * success in both. */
libspdm_return_t spdm_emu_get_measurement(
    void *spdm_context, const uint32_t *session_id, uint8_t request_attribute,
    uint8_t index, uint8_t slot_id, const void *requester_context, uint8_t *number_of_blocks,
    uint32_t *record_length, void *record, libspdm_return_t *quote_status);
#endif

#endif /* SPDM_EMU_MEASUREMENT_H */
