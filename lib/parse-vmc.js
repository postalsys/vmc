'use strict';

const crypto = require('crypto');
const zlib = require('zlib');
const { promisify } = require('util');
const { AsnParser } = require('@peculiar/asn1-schema');
const { LogotypeExtn } = require('@peculiar/asn1-x509-logotype');
const { Certificate } = require('@peculiar/asn1-x509');
const { createError } = require('./tools');

const gunzip = promisify(zlib.gunzip);

// Upper bound for the decompressed logo. BIMI logos are a few kilobytes, this only stops decompression bombs.
const MAX_LOGO_SIZE = 1024 * 1024;
const GZIP_MAGIC = Buffer.from([0x1f, 0x8b]);

// Logotype extension OID (RFC 3709) - contains embedded logo data in VMC certificates
const LOGOTYPE_EXTENSION_OID = '1.3.6.1.5.5.7.1.12';

// Map of hash algorithm OIDs to Node.js crypto algorithm names
const HASH_ALGORITHMS = {
    '1.3.14.3.2.26': 'sha1',
    '2.16.840.1.101.3.4.2.4': 'sha224',
    '2.16.840.1.101.3.4.2.1': 'sha256',
    '2.16.840.1.101.3.4.2.2': 'sha384',
    '2.16.840.1.101.3.4.2.3': 'sha512',
    '2.16.840.1.101.3.4.2.5': 'sha512-224',
    '2.16.840.1.101.3.4.2.6': 'sha512-256'
};

function parseDataUrl(url) {
    if (!url.startsWith('data:')) {
        return {};
    }

    const commaPos = url.indexOf(',');
    if (commaPos < 0) {
        return {};
    }

    const header = url.substring(5, commaPos);
    const content = url.substring(commaPos + 1);
    const parts = header.split(';');
    const mediaType = parts[0] || '';
    // RFC 2397: ";base64" is the last parameter, after any others such as ";charset=utf-8"
    const base64 = parts.length > 1 && parts[parts.length - 1].trim().toLowerCase() === 'base64';

    return { header, content, mediaType, base64 };
}

function createLogotypeError(message = 'Invalid or missing logotype extension in the certificate', cause) {
    return createError(message, 'INVALID_LOGOTYPE_EXT', cause);
}

// Non-base64 data URLs are percent-encoded bytes
function percentDecode(content) {
    return Buffer.from(
        content.replace(/%([0-9A-Fa-f]{2})/g, (match, hex) => String.fromCharCode(parseInt(hex, 16))),
        'latin1'
    );
}

function extractHashInfo(imageDetails) {
    const hashObject = imageDetails.logotypeHash?.[0];
    if (!hashObject) {
        return { hashAlgo: undefined, hashValue: undefined };
    }

    const hashAlgoOid = hashObject.hashAlg?.algorithm;
    const hashAlgo = hashAlgoOid ? HASH_ALGORITHMS[hashAlgoOid] : undefined;
    const hashValue = hashObject.hashValue?.buffer ? Buffer.from(hashObject.hashValue.buffer) : undefined;

    return { hashAlgo, hashValue };
}

async function extractLogoFile(imageDetails) {
    const logotypeURI = imageDetails.logotypeURI?.[0];
    if (!logotypeURI) {
        return undefined;
    }

    const { content, base64 } = parseDataUrl(logotypeURI);
    if (!content) {
        return undefined;
    }

    const data = base64 ? Buffer.from(content, 'base64') : percentDecode(content);

    // MC Requirements: the embedded SVG must be compressed (RFC 6170 svgz)
    if (!data.subarray(0, 2).equals(GZIP_MAGIC)) {
        throw createLogotypeError('Embedded logo is not gzip compressed');
    }

    try {
        return await gunzip(data, { maxOutputLength: MAX_LOGO_SIZE });
    } catch (err) {
        if (err.code === 'ERR_BUFFER_TOO_LARGE') {
            throw createLogotypeError(`Embedded logo is larger than ${MAX_LOGO_SIZE} bytes`, err);
        }
        throw createLogotypeError('Failed to decompress the embedded logo', err);
    }
}

function validateHash(logoFile, hashAlgo, hashValue) {
    if (!logoFile || !hashAlgo || !hashValue) {
        return undefined;
    }

    try {
        const hasher = crypto.createHash(hashAlgo);
        return hashValue.equals(hasher.update(logoFile).digest());
    } catch {
        return undefined;
    }
}

async function parseVMC(buf) {
    const cert = AsnParser.parse(buf, Certificate);
    const logoExtension = cert.tbsCertificate.extensions?.find(ext => ext.extnID === LOGOTYPE_EXTENSION_OID);

    if (!logoExtension?.extnValue) {
        throw createLogotypeError();
    }

    let logo;
    try {
        logo = AsnParser.parse(logoExtension.extnValue, LogotypeExtn);
    } catch (err) {
        throw createLogotypeError(undefined, err);
    }

    const imageDetails = logo.subjectLogo?.direct?.image?.[0]?.imageDetails;
    if (!imageDetails) {
        throw createLogotypeError();
    }

    const { hashAlgo, hashValue } = extractHashInfo(imageDetails);
    const logoFile = await extractLogoFile(imageDetails);
    const validHash = validateHash(logoFile, hashAlgo, hashValue);

    return {
        mediaType: imageDetails.mediaType,
        hashAlgo,
        hashValue,
        logoFile,
        validHash
    };
}

module.exports = { parseVMC };
