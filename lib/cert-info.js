'use strict';

const { getDateString, parseSubject } = require('./tools');

// Node renders SANs as "DNS:a.example, DNS:b.example, IP Address:..."; only DNS names are returned
function parseSubjectAltName(subjectAltName) {
    return (subjectAltName || '')
        .split(/,\s*/)
        .filter(entry => entry.startsWith('DNS:'))
        .map(entry => entry.substring(4).trim())
        .filter(Boolean);
}

function certInfo(cert) {
    return {
        subject: parseSubject(cert.subject),
        subjectAltName: parseSubjectAltName(cert.subjectAltName),
        fingerprint: cert.fingerprint,
        serialNumber: cert.serialNumber,
        validFrom: getDateString(cert.validFrom),
        validTo: getDateString(cert.validTo),
        issuer: parseSubject(cert.issuer)
    };
}

module.exports = { certInfo };
