'use strict';

const { certInfo } = require('./cert-info');
const { createError } = require('./tools');

// BIMI Extended Key Usage OID (id-kp-BrandIndicatorforMessageIdentification)
// Required for VMC certificates per BIMI specification
const BIMI_EXT_KEY_USAGE_OID = '1.3.6.1.5.5.7.3.31';

function formatCertError(cert, message, code, meta) {
    const error = createError(message, code);
    error.details = { ...meta, certificate: certInfo(cert) };
    return error;
}

function assertCertTime(now, cert) {
    const validFrom = new Date(cert.validFrom);
    const validTo = new Date(cert.validTo);
    if (now < validFrom || now > validTo) {
        throw formatCertError(cert, 'The certificate has expired or is not yet valid', 'CERTIFICATE_VERIFICATION_ERROR');
    }
}

// Called when certs[i - 1] was not issued by certs[i]. If it is linked to another certificate in the bundle
// (in either direction), the certificates belong together but are in the wrong order.
function chainLinkError(certs, i) {
    const cert = certs[i - 1].cert;
    const misordered = certs.some((entry, j) => j !== i - 1 && (cert.checkIssued(entry.cert) || entry.cert.checkIssued(cert)));
    if (misordered) {
        return formatCertError(cert, 'Certificates in the bundle must be ordered from the leaf certificate to the root', 'INVALID_CHAIN');
    }
    return formatCertError(cert, 'Invalid certificate chain', 'INVALID_CHAIN');
}

function assertCaCert(cert) {
    if (!cert.ca) {
        throw formatCertError(cert, 'Signing certificate is not a certificate authority', 'CERTIFICATE_VERIFICATION_ERROR');
    }
}

// checkIssued() only compares names and key identifiers, so every link must also have its signature verified
function isSignedBy(cert, issuer) {
    try {
        return cert.verify(issuer.publicKey);
    } catch {
        return false;
    }
}

function assertSignedBy(cert, issuer) {
    if (!isSignedBy(cert, issuer)) {
        throw formatCertError(cert, 'Certificate signature verification failed', 'INVALID_SIGNATURE');
    }
}

function findTrustedRoot(chainRoot, rootStore, now) {
    let issuerNameMatched = false;

    for (const rootCert of rootStore.rootCerts) {
        if (rootCert.fingerprint512 === chainRoot.cert.fingerprint512) {
            assertCaCert(rootCert);
            return true;
        }

        if (!chainRoot.cert.checkIssued(rootCert)) {
            continue;
        }

        // A root with a matching name but a different key does not vouch for this certificate
        issuerNameMatched = true;
        if (isSignedBy(chainRoot.cert, rootCert)) {
            assertCertTime(now, rootCert);
            assertCaCert(rootCert);
            return true;
        }
    }

    if (issuerNameMatched) {
        throw formatCertError(chainRoot.cert, 'Certificate signature verification failed', 'INVALID_SIGNATURE');
    }

    return false;
}

function assertBimiExtKeyUsage(cert) {
    const keyUsage = cert.keyUsage || [];
    if (!keyUsage.includes(BIMI_EXT_KEY_USAGE_OID)) {
        throw formatCertError(cert, 'Certificate is missing required Extended Key Usage identifier', 'BIMI_EXT_KEY_MISSING', {
            description: 'BIMI certificates must include the id-kp-BrandIndicatorforMessageIdentification Extended Key Usage OID'
        });
    }
}

function validatedChain(certs, rootStore, now) {
    if (!certs?.length) {
        return false;
    }

    now = now || new Date();

    assertCertTime(now, certs[0].cert);

    for (let i = 1; i < certs.length; i++) {
        if (!certs[i - 1].cert.checkIssued(certs[i].cert)) {
            throw chainLinkError(certs, i);
        }
        assertCaCert(certs[i].cert);
        assertSignedBy(certs[i - 1].cert, certs[i].cert);
        assertCertTime(now, certs[i].cert);
    }

    const chainRoot = certs[certs.length - 1];
    if (!findTrustedRoot(chainRoot, rootStore, now)) {
        throw formatCertError(certs[0].cert, 'Self signed certificate in certificate chain', 'SELF_SIGNED_CERT_IN_CHAIN');
    }

    assertBimiExtKeyUsage(certs[0].cert);

    return certs;
}

module.exports = { validatedChain };
