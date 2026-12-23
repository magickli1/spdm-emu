/**
 *  Copyright Notice:
 *  Copyright 2021-2022 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/spdm-emu/blob/main/LICENSE.md
 **/

#include "spdm_device_attester_sample.h"
#include "tpm_quote_verify.h"

uint8_t m_receive_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

extern SOCKET m_socket;

extern void *m_spdm_context;
extern void *m_scratch_buffer;

void *spdm_client_init(void);

libspdm_return_t pci_doe_init_request(void);

bool communicate_platform_data(SOCKET socket, uint32_t command,
                               const uint8_t *send_buffer, size_t bytes_to_send,
                               uint32_t *response,
                               size_t *bytes_to_receive,
                               uint8_t *receive_buffer);

/* Set only when evidence collection completes, so that any other outcome (no connection,
 * transport or SPDM setup failure, collection error) gives a failing process exit status. */
static bool m_evidence_collected;

bool platform_client_routine(uint16_t port_number)
{
    SOCKET platform_socket;
    bool result;
    uint32_t response;
    size_t response_size;
    libspdm_return_t status;

    result = init_client(&platform_socket, port_number);
    if (!result) {
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }

    m_socket = platform_socket;

    if (m_use_transport_layer != SOCKET_TRANSPORT_TYPE_NONE) {
        response_size = sizeof(m_receive_buffer);
        result = communicate_platform_data(
            platform_socket,
            SOCKET_SPDM_COMMAND_TEST,
            (uint8_t *)"Client Hello!",
            sizeof("Client Hello!"), &response,
            &response_size, m_receive_buffer);
        if (!result) {
            goto done;
        }
    }

    if (m_use_transport_layer == SOCKET_TRANSPORT_TYPE_PCI_DOE) {
        status = pci_doe_init_request ();
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            printf("pci_doe_init_request - %x\n", (uint32_t)status);
            goto done;
        }
    }

    /* Do test - begin*/

    m_spdm_context = spdm_client_init ();
    if (m_spdm_context != NULL) {
        status = spdm_device_evidence_collection (m_spdm_context);
        m_evidence_collected = !LIBSPDM_STATUS_IS_ERROR(status);
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_TPM_SUPPORT
        if (m_evidence_collected && m_spdm_tpm_require_quote &&
            !spdm_tpm_quote_requirement_met()) {
            printf("--tpm_require_quote: no verified TPM Quote covers LIBSPDM_TPM_PCRS\n");
            m_evidence_collected = false;
        }
#endif
        if (!m_evidence_collected) {
            spdm_device_evidence_clear();
        }
        free(m_spdm_context);
    }

    /* Do test - end*/

done:
    response_size = 0;
    result = communicate_platform_data(
        platform_socket, SOCKET_SPDM_COMMAND_SHUTDOWN - m_exe_mode,
        NULL, 0, &response, &response_size, NULL);

    closesocket(platform_socket);

#ifdef _WIN32
    WSACleanup();
#endif

    return true;
}

int main(int argc, char *argv[])
{
    printf("%s version 0.1\n", "spdm_device_attester_sample");
    srand((unsigned int)time(NULL));

    process_args("spdm_device_attester_sample", argc, argv);

    /* Use custom port if provided, otherwise default to 2323 */
    const uint16_t port = (m_custom_port != 0) ? m_custom_port : DEFAULT_SPDM_PLATFORM_PORT;
    /* Evidence of an earlier run must never pass for this run's. */
    if (!spdm_device_evidence_clear()) {
        close_pcap_packet_file();
        return 1;
    }
    platform_client_routine(port);
    printf("Client stopped\n");

    close_pcap_packet_file();
    return m_evidence_collected ? 0 : 1;
}
