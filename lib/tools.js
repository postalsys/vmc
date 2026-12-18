/* eslint no-control-regex: 0 */
'use strict';

const { X509Certificate } = require('crypto');

// Map of certificate subject OIDs to human-readable names
// Includes standard X.509 attributes and VMC-specific trademark OIDs (1.3.6.1.4.1.53087.*)
const SUBJECT_OIDS = {
    // VMC-specific trademark OIDs (BIMI Working Group private enterprise arc)
    '1.3.6.1.4.1.53087.1.2': 'trademarkOfficeName',
    '1.3.6.1.4.1.53087.1.3': 'trademarkCountryOrRegionName',
    '1.3.6.1.4.1.53087.1.4': 'trademarkRegistration',
    '1.3.6.1.4.1.53087.1.5': 'legalEntityIdentifier',
    '1.3.6.1.4.1.53087.1.6': 'wordMark',
    '1.3.6.1.4.1.53087.1.13': 'markType', // Determines VMC vs CMC certificate type
    '1.3.6.1.4.1.53087.3.2': 'statuteCountryName',
    '1.3.6.1.4.1.53087.3.3': 'statuteStateOrProvinceName',
    '1.3.6.1.4.1.53087.3.4': 'statuteLocalityName',
    '1.3.6.1.4.1.53087.3.5': 'statuteCitation',
    '1.3.6.1.4.1.53087.3.6': 'statuteURL',
    '1.3.6.1.4.1.53087.4.1': 'pilotIdentifier',
    '1.3.6.1.4.1.53087.5.1': 'priorUseMarkSourceURL',
    // Standard X.509 subject attributes
    CN: 'commonName',
    O: 'organizationName',
    OU: 'organizationalUnitName',
    L: 'localityName',
    ST: 'stateOrProvinceName',
    S: 'stateOrProvinceName',
    C: 'countryName',
    jurisdictionC: 'jurisdictionCountryName',
    jurisdictionST: 'jurisdictionStateOrProvinceName',
    jurisdictionL: 'jurisdictionLocalityName'
};

function createError(message, code, cause) {
    const error = new Error(message, cause ? { cause } : undefined);
    error.code = code;
    return error;
}

// Only certificate blocks are used, other PEM blocks in the bundle (keys, CSRs) are ignored
function parsePemBundle(bundle) {
    const normalized = (bundle || '').toString().split(/\r?\n/).join('\x00');
    const matches = normalized.match(/[-]{3,}BEGIN CERTIFICATE[-]{3,}.*?[-]{3,}END CERTIFICATE[-]{3,}/g);
    if (!matches) {
        return null;
    }
    return matches.map(cert => cert.replace(/\x00/g, '\n') + '\n');
}

function getCerts(bundle) {
    const certs = parsePemBundle(bundle);
    if (!certs) {
        return false;
    }

    return certs.map(pem => {
        try {
            return { pem, cert: new X509Certificate(pem) };
        } catch (err) {
            throw createError('Failed to parse a certificate in the bundle', 'INVALID_CERT_BUNDLE', err);
        }
    });
}

function getDateString(date) {
    if (!date) {
        return null;
    }

    if (typeof date === 'string') {
        const parsed = new Date(date);
        return parsed.toString() !== 'Invalid Date' ? parsed.toISOString() : date;
    }

    if (typeof date.toISOString === 'function') {
        return date.toISOString();
    }

    if (typeof date.toString === 'function') {
        return date.toString();
    }

    return null;
}

function parseSubjectLine(line) {
    const separatorPos = line.indexOf('=');
    if (separatorPos < 0) {
        return null;
    }

    const rawKey = line.substring(0, separatorPos);
    const key = SUBJECT_OIDS[rawKey] || rawKey;
    const value = line.substring(separatorPos + 1);

    return [key, unescapeValue(value)];
}

// Node renders subjects in RFC 2253 style: special characters as \, and control characters as \XX
function unescapeValue(value) {
    if (value.startsWith('"')) {
        try {
            return JSON.parse(value);
        } catch {
            // not a JSON string, unescape as usual
        }
    }

    return value.replace(/\\(?:([0-9A-Fa-f]{2})|(.))/g, (match, hex, char) => (hex ? String.fromCharCode(parseInt(hex, 16)) : char));
}

// Attributes that appear more than once (such as several OU values) are returned as an array
function parseSubject(subject) {
    const result = {};
    for (const entry of (subject || '').split(/\r?\n/).map(parseSubjectLine)) {
        if (!entry) {
            continue;
        }
        const [key, value] = entry;
        if (!Object.hasOwn(result, key)) {
            result[key] = value;
        } else {
            result[key] = [].concat(result[key], value);
        }
    }
    return result;
}

module.exports = { createError, parsePemBundle, getCerts, getDateString, parseSubject };
