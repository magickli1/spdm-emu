# TPM Support

## Overview

This implementation enables a Trusted Platform Module (TPM) to serve as the **Root of Trust** for SPDM flows by:
- Storing device private keys securely
- Performing cryptographic signing operations
- Providing certificates and measurement data
- Attesting the PCR measurements with a TPM2_Quote signed by a restricted IAK

Testing is performed using a **software TPM (`swtpm`)**, enabling full validation without requiring physical TPM hardware.

---

## Supported SPDM Flows

- GET_CERTIFICATE
- CHALLENGE_AUTH
- GET_MEASUREMENTS
- KEY_EXCHANGE

![TPM in SPDM FLOW](assets/tpm-in-flow.png)

---

## Implementation

TPM-backed functionality is implemented in `libspdm` under:

```
os_stub/spdm_device_secret_lib_tpm/
```

### Components

- `read_pub_cert.c` – Retrieves certificates from TPM NV storage
- `meas.c` – Provides PCR measurements (`LIBSPDM_TPM_PCRS`, default 0..14) and, for signed
  multi-key requests with Quote
  support enabled (OpaqueDataFmt1), a TPM2_Quote of them in MEASUREMENTS.OpaqueData
- `sign.c` – Performs SPDM transcript signing, including CHALLENGE_AUTH, using TPM-resident keys

---

Optional:

```
# For Debian/Ubuntu
export OPENSSL_MODULES=/usr/lib/$(uname -m)-linux-gnu/ossl-modules

# For RHL/Fedora
export OPENSSL_MODULES=/usr/lib64/ossl-modules

# For ArchLinux
export OPENSSL_MODULES=/usr/lib/ossl-modules
```

---

## TPM Setup

**Do not run this script with root permissions**

```
export TPM2TOOLS_TCTI=swtpm:port=2321
export TPM2OPENSSL_TCTI=swtpm:port=2321
cd build/bin
../../script/setup-tpm.sh --cleanup --start-swtpm
```

The script retains the existing Requester parent/child key layout and creates
separate IDevID and restricted IAK Primary keys in the Endorsement Hierarchy. It
uses `script/tpm-devid.sh` for enrollment and certificate binding checks. Options:

- `--start-swtpm` starts a swtpm and points both TPM consumers at it for provisioning.
  `--wait-swtpm` waits for it.
- `--cleanup` removes previously provisioned objects first.
- When migrating a private simulator from the previous sample, use
  `--cleanup --cleanup-legacy-responder` only if the old responder owns handles
  `0x81000020` and `0x81000021` and NV indices `0x01500020` and `0x01500021`.
  This also deletes those four objects.
- `--device-serial=<hex>` sets the IDevID / IAK Subject serialNumber (random by default).
- `--key-algorithm=` / `--hash-algorithm=` select the key template.

If reusing a build directory configured with the former `0x81000021` responder
key, clear the cached responder slot, handle and certificate-chain overrides from the
repository root before rebuilding, or use a new build directory:

```sh
cmake -S . -B build -U LIBSPDM_TPM_RESPONDER_SLOT_IDS -U LIBSPDM_TPM_RESPONDER_HANDLES \
    -U LIBSPDM_TPM_RESPONDER_CERTCHAINS
```

With `--key-algorithm=ecc`, hash 256/384 selects a P-256/P-384 responder
IDevID and IAK; the default is P-384 (H-3), used with `--asym ECDSA_P384 --hash SHA_384`.
The requester key remains P-256, so use `--req_asym ECDSA_P256`.
The RSA profile uses `--key-algorithm=rsa --hash-algorithm=256`: the identity
key supports RSASSA/RSAPSS, and the IAK uses RSA-PSS with SHA-256.

In SPDM 1.3/1.4 multi-key connections the IAK certificate must still match the negotiated
`BaseAsymAlgo` (DIGESTS/CERTIFICATE slot rules). Provision matching IDevID/IAK algorithms
with the setup script (for example RSA IDevID with RSA-PSS IAK under the same RSA size, or
matching ECC curves). The Requester verifies the Quote with the IAK public key from that
certificate; the trust anchor and TPM identity binding remain required. A custom certificate
verification callback, if registered, remains responsible for accepting the IAK chain.

These are the supported TCG sec. 7.4.4 templates: H-1 (RSA2048/SHA256),
H-2 (P-256/SHA256), and H-3 (P-384/SHA384). Other algorithm/hash combinations
are rejected before TPM provisioning. Enrollment checks the exact H-0 attributes,
algorithm parameters and PolicyIDevIDKey against the exported TPM public areas.

`setup-tpm.sh` handles provisioning; `tpm-devid.sh` implements the policy,
template checks, certificate fields and Certify proof verification. It issues the
certificates with `openssl x509` and an extension configuration for the TPM
identifiers and role-specific policies.

### System libspdm

With `-DUSE_SYSTEM_LIBSPDM=ON`, the installed libspdm decides TPM support and the reported
PCRs, which its pkg-config file exports; a TPM device library (`DEVICE=tpm`) also exports its
IAK slot and Responder slots. Build it with the handles and indices that `setup-tpm.sh`
provisions and slot 0 as the only authentication slot; CMake rejects an installed TPM device
library with the IAK disabled or with other authentication slots. With an installed sample
device library, `LIBSPDM_TPM_IAK_SLOT_ID` is set as for the bundled libspdm.

```sh
cmake -B build -DCRYPTO=openssl -DDEVICE=tpm -DLIBSPDM_TPM_SUPPORT=ON \
    -DBUILD_LINUX_SHARED_LIB=ON -DLIBSPDM_TPM_RESPONDER_SLOT_IDS="0" \
    -DLIBSPDM_TPM_RESPONDER_HANDLES="0x81020000" \
    -DLIBSPDM_TPM_RESPONDER_CERTCHAINS="0x01C90200"
```

### TCTI Configuration

```
export TPM2TOOLS_TCTI="swtpm:port=2321"
export TPM2OPENSSL_TCTI="swtpm:port=2321"
```

---

## TPM Provisioned Objects

### Persistent Handles

| Name     | Handle     |
|----------|-----------|
| ROOT_CTX | 0x81000000 |
| ROOT_KEY | 0x81000001 |
| REQU_CTX | 0x81000010 |
| REQU_KEY | 0x81000011 |
| IDEVID_KEY | 0x81020000 |
| IAK_KEY | 0x81020001 |

---

### NV Indices

| Name              | Index       |
|-------------------|------------|
| ROOT_CERT         | 0x01500000 |
| REQU_CERT         | 0x01500010 |
| REQU_CERT_CHAIN   | 0x01500011 |
| IDEVID_CERT_CHAIN | 0x01C90200 |
| IAK_CERT_CHAIN    | 0x01C90100 |

`ROOT_CERT` at `0x01500000` is the original sample's storage convention, not a
TCG-assigned Root CA index. `LIBSPDM_TPM_ROOT_CERT` lets the backend read this
separately stored certificate when assembling SPDM chains. The sample uses the
same Root CA for IDevID and IAK. The requester provisions its trusted root locally;
receiving a Root CA in the peer's chain does not make that Root CA trusted.

The IDevID (`0x81020000`, chain `0x01C90200`) replaces the former `RESP_KEY`
for SPDM transcript signatures. It is created directly as an Endorsement Primary
key with the DevID template, policy and unique field; no responder parent key is
provisioned. Its certificate is the only authentication certificate and is served on
slot 0. Like most TPMs, the sample holds no second identity key.

The IAK (`0x81020001`, chain `0x01C90100`) is a separate restricted key used only
for TPM2_Quote. Its chain is served on slot 5 (`LIBSPDM_TPM_IAK_SLOT_ID`), which
is never used for SPDM signing. Enrollment binds the IDevID and IAK certificates
to the same TPM through their TCG `hardwareModuleName`.

The key handles and certificate-chain indices follow TCG "TPM 2.0 Keys for Device
Identity and Attestation" v1.10r9, sec. 7.3.1 Table 2 and sec. 7.3.2 Table 4
([specification](https://medias.cdn.trustedcomputinggroup.org/production/TPM_2_0_Keys_for_Device_Identity_and_Attestation_v1_10r9_pub_cc6dfc7b0c.pdf)).
Both chains store DER certificates without the Root CA; libspdm adds the separately
stored Root CA when constructing SPDM certificate chains.

The certificates are X.509v3, with a positive 127-bit certificate serial number,
the device serial number in the Subject. IEEE 802.1AR recommends that DevID certificates
never expire (`notAfter=99991231235959Z`); these test certificates are valid for one year.
`script/tpm-devid.sh` issues them with `openssl x509` from the DevID public key, since a
restricted IAK cannot sign a certificate request.
Both contain digitalSignature KeyUsage, non-critical hardwareModuleName and
PermanentIdentifier SAN entries, and non-critical TCG certificate policies.
The IDevID asserts verifiedTPMFixed/intendedUseDevID and includes clientAuth and
SPDM responder EKUs; the IAK asserts verifiedTPMRestricted. The two policies are
kept separate: the sample certificates never combine verifiedTPMFixed and
verifiedTPMRestricted, although a verifier accepts an IAK certificate that asserts both.
The generated chains must pass OpenSSL strict verification.

Without an EK certificate, the TPM identifiers use EK public-key digests. With
an EK certificate, hardwareModuleName uses the vendor ID, EK authority key ID and
EK certificate serial number; PermanentIdentifier uses the EK certificate digest
(TCG sec. 8.1). The script prefers an RSA EK certificate when both types exist and
checks that its public key matches the EK used for credential activation. It
supports the low-range RSA2048/P256 EK certificate indices `0x01C00002` and
`0x01C0000A`; other provisioned EK certificate profiles are rejected explicitly.

---

## Running the Responder and the Requester

TPM builds support both ordinary and multi-key connections. SPDM 1.3+ negotiates
multi-key by default when both peers support it. The TPM backend assigns contiguous
KeyPairIDs to distinct configured handles and reads their algorithms from the actual
public keys. With the default CMake mapping, slot 0 uses identity KeyPairID 1; slot 5 uses
IAK KeyPairID 2 and advertises only `StandardsKeyUse` with `GenericCert`. The IAK ID and
unknown IDs are rejected by the SPDM signing path.

Identity-key certificate associations can change only within their configured
signing slots. An active multi-key connection must keep its published authentication key
for its negotiated algorithms. IAK associations and usages are fixed,
and SPDM cannot generate or erase the provisioned keys. The Requester checks key-pair
capabilities before its CHANGE/ERASE sample and skips keys that do not support both operations.

The Responder advertises multi-key capability only when every configured signing algorithm
(`--asym`) has a usable TPM key with a matching certificate chain in slot 0, for every
configured base hash. Slot 0 is the only authentication certificate; the IAK in slot 5 is
evidence-only. CMake rejects other Responder authentication slots. The IAK slot stays
configurable with
`LIBSPDM_TPM_IAK_SLOT_ID` (default 5). The IAK is the second key pair of the multi-key
connection. As DSP0274 KeyUsageMask provides, its slot sets only `StandardsKeyUse` (usage defined
by a standard other than DMTF specifications, here TCG TPM attestation), so it signs Quotes and
never authenticates the Responder. A TPM key may fix its signing scheme and hash (the TCG DevID
templates do), so the Responder offers only the `--asym` / `--hash` values that the slot 0 key and
certificate serve, and exits when none does. Ordinary connections (including SPDM 1.2) use the configured algorithm masks and publish certificate
slots that match the default signing key. They support signed measurements without an IAK slot or Quote.

The Responder offers the IAK slot for Quote evidence when a multi-key connection negotiates
OpaqueDataFmt1 and successfully provisions the IAK certificate. Multi-key DIGESTS carries
CertInfo/KeyUsage so the slot can be marked evidence-only under the DSP0274 DIGESTS slot rules.
The leaf must match the negotiated `BaseAsymAlgo` and the TPM IAK public
key; a mismatched or stale certificate is not published. Each negotiation recomputes
`libspdm_tpm_set_quote_support()` on that context from the slot state so a later multi-key connection can
re-enable Quotes after an earlier missing-certificate failure. At SPDM 1.3+, PCR 6 and 8..14
use `HASH_EXTEND_MEASUREMENT`; before 1.3 those digests use `MUTABLE_FIRMWARE` (`0x08` is
reserved in DSP0274 1.2). Without Quote enablement, signed measurements still provide SPDM
transcript authentication alone.
`--other_param OPAQUE_FMT_1` explicitly selects an ordinary connection; SPDM 1.3+ can use
`OPAQUE_FMT_1,MULTI_KEY_CONN`. Use one TPM per side, for example two swtpm instances with
copies of the provisioned state:

```
TPM2TOOLS_TCTI=swtpm:port=2321 TPM2OPENSSL_TCTI=swtpm:port=2321 \
  ./spdm_responder_emu --ver 1.3 --hash SHA_384 --meas_hash SHA_384 --asym ECDSA_P384 \
  --req_asym ECDSA_P256 --other_param OPAQUE_FMT_1,MULTI_KEY_CONN

TPM2TOOLS_TCTI=swtpm:port=2331 TPM2OPENSSL_TCTI=swtpm:port=2331 \
  ./spdm_requester_emu --ver 1.3 --hash SHA_384 --meas_hash SHA_384 --asym ECDSA_P384 \
  --req_asym ECDSA_P256 --other_param OPAQUE_FMT_1,MULTI_KEY_CONN --exe_conn DIGEST,CERT,CHAL,MEAS
```

Use `--save_state` with a separate file for each endpoint and `--load_state` with the
corresponding file to restore the connection. Version 2 files record both negotiated
multi-key modes. For SPDM 1.3 or later, if either endpoint advertised multi-key capability,
renegotiate and save new files before restoring a connection originally saved in version 1.

Run `tpm2_shutdown` before stopping a swtpm; otherwise the next start can hit the TPM lockout.

---

## Validation Procedure

### GET_CERTIFICATE
Retrieves certificates from TPM NV storage

### CHALLENGE_AUTH
TPM signs challenge using private key

### GET_MEASUREMENTS
Returns the PCRs of `LIBSPDM_TPM_PCRS` (default PCR 0..14) as measurement blocks at index 1..15
(PCR n at index n + 1); for example `-DLIBSPDM_TPM_PCRS="0-7;14"` reports PCR 0..7 and 14 only.
Responder and Requester builds must use the same list. At SPDM 1.3+,
PCR 6 and 8..14 are typed `HASH_EXTEND_MEASUREMENT`; before 1.3 those use `MUTABLE_FIRMWARE`.
Index 0x10 (SVN) is always present; index 0x11 (HEM) is included only at SPDM 1.3+ (`0x08` is
reserved before 1.3). PCR 15 is not reported yet. For a signed PCR request with Quote support
enabled, the Responder reads the reported PCRs in one snapshot, quotes the same PCRs with the IAK
(qualifying data = requester nonce), checks that the Quote matches the snapshot, and returns it in
MEASUREMENTS.OpaqueData. MEASUREMENTS.Signature is still made with the IDevID.

The sample Requester requires a Quote on signed PCR measurements when the connection uses
multi-key and OpaqueDataFmt1 and DIGESTS advertises the configured IAK slot as `GenericCert`
with only `StandardsKeyUse`. These fields select the sample's Quote policy. The Requester
verifies the IAK certificate and its binding to the signing certificate when it checks a Quote.
On eligible connections the requester and attester fetch DIGESTS before signed measurements
if they have not yet discovered the peer's slots.
In `ONE_BY_ONE` mode the requester signs, as upstream, every request after the last probe of the
index list, so each PCR block carries a Quote over that PCR; `--meas_op ALL` gives one Quote over
every PCR from one snapshot.

For every signed MEASUREMENTS with a Quote, the Requester (`tpm_quote_verify.c`, built with
`LIBSPDM_TPM_SUPPORT`) checks, with the libspdm TPM API:

- the Quote names the IAK slot, not the slot that signed MEASUREMENTS;
- both certificates assert TPM protection through a TCG residency, fixed, or restricted policy;
  malformed identity fields and conflicting TCG policies are rejected;
- the IAK certificate asserts `tcg-cap-verifiedTPMRestricted`. By default, both leaves must carry
  matching TPM 2.0 `hardwareModuleName` values;
- the SPDM signing certificate does not assert `tcg-cap-verifiedTPMRestricted`, and its chain is
  the one that verified the MEASUREMENTS signature;
- the Quote signature (IAK), its nonce, and that it attests exactly the PCR blocks of the record.

Under the TPM Quote profile with an advertised IAK slot, a signed PCR response without a
Quote is rejected. Unsigned measurements, non-PCR blocks, and peers outside that profile
may omit Quote evidence. DIGESTS comes from the peer and, outside a session, is not covered
by the measurement signature, so a verifier that needs TPM evidence should pass
`--tpm_require_quote`: the measurements must then come from one signed ALL request whose
verified Quote covers every PCR of `LIBSPDM_TPM_PCRS`, whatever DIGESTS advertises. The Requester refuses the option
with `--meas_op ONE_BY_ONE` or with a Responder that cannot sign measurements. The attester
sample applies the same verification, provisions the Responder root CA that the IAK and IDevID
chains must chain to, and fails its one-by-one fallback under that option.

The requester logs `TPM Quote verification passed (IAK slot 5)` after verifying a Quote.
Quote verification covers PCR values.

Scope and limitations:

- The Quote covers PCR blocks only (the PCRs of `LIBSPDM_TPM_PCRS`). SVN, HEM, manifest and
  device-mode blocks are covered by the MEASUREMENTS signature alone.
- Only a signed request carries a Quote, because its nonce is the Quote's qualifying data. In
  `ONE_BY_ONE` mode each signed PCR request carries a Quote over its own PCR, from separate
  snapshots; one Quote over every PCR from one snapshot needs `--meas_op ALL`.
- Quote evidence needs a certificate signing slot. `--slot_id 0xFF` (a provisioned raw public
  key) has no certificate to bind to the IAK and cannot carry Quotes.
- The Quote element format is implementation-defined. Its TCG vendor ID
  (`LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID`) defaults to the sample value 0x0000, and both peers must
  use the same value.
- An IAK certificate may assert `tcg-cap-verifiedTPMFixed` together with
  `tcg-cap-verifiedTPMRestricted`. The provisioning script issues residency and restricted.

#### Vendor certificates that carry a serial number in the Subject CN

If a vendor omits `hardwareModuleName` from both leaves, the TPM-enabled requester emulator
and attester sample can use a vendor-specific CN policy. If only one leaf carries
`hardwareModuleName`, verification fails closed instead of falling back to CN.
Supply the DER certificate of the CA
that **directly issues both leaves**, followed by the literal CN prefixes for IDevID and IAK.
For example, for CNs `IDevID SN=AB-12345` and `IAK SN=AB-12345`, add these arguments.

```sh
--tpm_cn_serial vendor-issuing-ca.der 'IDevID SN=' 'IAK SN='
```

Use an empty prefix (`''`) for a CN consisting entirely of the serial. The remainder must be
nonempty printable ASCII without spaces and is compared byte-for-byte. Each leaf must contain
a single CN and verify directly under the designated CA as well as through normal SPDM chain
validation. Enable this only if that CA enforces serial uniqueness and verifies that the two
keys reside in the same TPM during issuance. TPM certificate policy and Quote checks still apply.
When both leaves carry `hardwareModuleName`, their values must match.

### KEY_EXCHANGE
TPM signs key exchange messages

---

## Security Considerations

- Private keys never leave TPM
- All signing operations are TPM-backed
- Certificates stored in TPM NV memory
- The IAK is a restricted TPM key: it signs only TPM-generated attestation data, so it cannot be
  used to sign SPDM transcripts

---

## TPM Unit Tests

The existing `libspdm/unit_test/test_spdm_tpm` suite covers PCR collection,
Quote encoding, nonce/PCR verification, TPM key metadata and RSA-PSS IAKs.
Build the `test_spdm_tpm` target in a standalone TPM-enabled libspdm build.
With TCTI variables unset, the binary runs only checks that do not require a live TPM:

```sh
env -u TPM2TOOLS_TCTI -u TPM2OPENSSL_TCTI <libspdm-build>/bin/test_spdm_tpm
```

The existing `libspdm/unit_test/test_spdm_tpm/run_tpm_test.sh` helper accepts that
binary path and provisions a private swtpm for the full suite, including TPM-backed
RSASSA/RSAPSS transcript signatures and a restricted IAK. It requires no Python.
Emulator integration continues through the original
`spdm_responder_emu` and `spdm_requester_emu` commands in TPM CI.


---
