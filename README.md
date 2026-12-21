# VMC

A Node.js library for parsing and validating VMC (Verified Mark Certificate) and CMC (Common Mark Certificate) logo files used in BIMI (Brand Indicators for Message Identification) email authentication.

## Installation

```bash
npm install @postalsys/vmc
```

## Usage

```javascript
const { vmc, RootStore } = require('@postalsys/vmc');
const fs = require('fs');

// Load a PEM certificate bundle (leaf cert + intermediates)
const pemBundle = fs.readFileSync('certificate.pem');

// Parse and validate the VMC
const logo = await vmc(pemBundle);

console.log(logo.type); // 'VMC' or 'CMC'
console.log(logo.mediaType); // 'image/svg+xml'
console.log(logo.validHash); // true if logo hash matches
console.log(logo.logoFile); // Base64-encoded SVG logo
console.log(logo.certificate); // Certificate details
```

### Using a Custom Root Store

```javascript
const { vmc, RootStore } = require('@postalsys/vmc');

// Create a custom root store
const rootStore = RootStore.create();

// Optionally add additional trusted root certificates
rootStore.addCert(customRootPem);

const logo = await vmc(pemBundle, { rootStore });
```

### Validating at a Specific Time

```javascript
// Useful for testing with certificates that may have expired
const logo = await vmc(pemBundle, { now: new Date('2024-01-15') });
```

## API

### vmc(pem, [options])

Parses and validates a VMC/CMC certificate bundle.

**Parameters:**

- `pem` (Buffer|string) - PEM-encoded certificate bundle, ordered from the leaf certificate to the root. The root itself may be left out. Non-certificate PEM blocks are ignored.
- `options` (object, optional)
    - `rootStore` (RootStore) - Custom root store for certificate validation. Defaults to built-in VMC root certificates.
    - `now` (Date) - Date to use for certificate validity checks. Defaults to current time.

**Returns:** Promise resolving to an object:

```javascript
{
  type: 'VMC',              // 'VMC' (Verified Mark) or 'CMC' (Common Mark)
  mediaType: 'image/svg+xml',
  hashAlgo: 'sha256',       // Hash algorithm used
  hashValue: '07001de5...',  // Hex-encoded hash of the logo
  validHash: true,          // true or false when the certificate has a logo hash, undefined otherwise
  logoFile: 'PHN2ZyB4...',  // Base64-encoded logo file (SVG)
  certificate: {
    subject: {
      commonName: 'Example Corp',
      organizationName: 'Example Corp',
      countryName: 'US',
      trademarkRegistration: '1234567',
      markType: 'Registered Mark',
      // ... other fields, a repeated attribute is returned as an array of values
    },
    subjectAltName: ['example.com'],
    fingerprint: '17:B3:94:...',
    serialNumber: '0A1B2C...',
    validFrom: '2024-01-01T00:00:00.000Z',
    validTo: '2025-01-01T00:00:00.000Z',
    issuer: { /* issuer details */ }
  }
}
```

**What is checked:** every signature in the chain, up to a trusted root; certificate validity periods, including a trusted root that the bundle leaves out; that every issuer is a CA and its path length limit allows the chain; that the leaf is not a CA and has the BIMI Extended Key Usage; and that the embedded logo is a gzip compressed data URL, at most 1 MiB once decompressed.

**What is left to the caller:**

- `validHash: false` (the logo does not match the hash in the certificate) is returned, not thrown. Check it before using the logo.
- `certificate.subjectAltName` is not compared against the sender domain.
- Revocation (CRL, OCSP) and Certificate Transparency are not checked.

### RootStore

Class for managing trusted root certificates.

#### RootStore.create([config])

Creates a new RootStore instance preloaded with built-in VMC root certificates (DigiCert, GlobalSign, GoDaddy, SSL.com, and the legacy Entrust root).

#### rootStore.addCert(pem)

Adds a trusted root certificate to the store.

- `pem` (string) - PEM-encoded certificate
- Returns `true` if added, `false` if duplicate

## Error Codes

All errors include a `code` property for programmatic handling:

| Code                             | Description                                                                                        |
| -------------------------------- | -------------------------------------------------------------------------------------------------- |
| `INVALID_CERT_BUNDLE`            | Empty bundle, or a certificate in it could not be parsed                                           |
| `INVALID_CHAIN`                  | Certificates do not form a chain, are not leaf first, or the chain is longer than an issuer allows |
| `INVALID_SIGNATURE`              | A certificate signature does not verify against its issuer                                         |
| `INVALID_LOGOTYPE_EXT`           | Logotype extension missing or malformed, or logo invalid                                           |
| `CERTIFICATE_VERIFICATION_ERROR` | Certificate expired or not yet valid, issuer is not a CA, or the leaf is a CA                      |
| `SELF_SIGNED_CERT_IN_CHAIN`      | No trusted root found for the certificate chain                                                    |
| `BIMI_EXT_KEY_MISSING`           | Certificate missing BIMI Extended Key Usage OID                                                    |

```javascript
try {
    const logo = await vmc(pemBundle);
} catch (err) {
    if (err.code === 'CERTIFICATE_VERIFICATION_ERROR') {
        console.log('Certificate has expired');
    }
}
```

## VMC vs CMC

- **VMC (Verified Mark Certificate)** - mark types Registered Mark and Government Mark
- **CMC (Common Mark Certificate)** - mark types Prior Use Mark, Modified Registered Mark and Provisional Mark

The mark type comes from the `markType` subject attribute, as defined in the MC Requirements. A certificate without it is reported as a VMC.

The `type` field in the response indicates which certificate type was used.

## License

MIT
