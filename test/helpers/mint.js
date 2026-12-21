'use strict';

// Mints throwaway VMC certificate chains for tests. Every chain gets fresh keys and its own root,
// so nothing secret is committed and nothing expires. Options produce deliberately broken variants.

const { webcrypto, createHash, randomBytes } = require('crypto');
const zlib = require('zlib');
require('reflect-metadata');
const x509 = require('@peculiar/x509');
const { AsnSerializer, OctetString } = require('@peculiar/asn1-schema');
const { AlgorithmIdentifier, Name, RelativeDistinguishedName, AttributeTypeAndValue, AttributeValue } = require('@peculiar/asn1-x509');
const { LogotypeExtn, LogotypeInfo, LogotypeData, LogotypeImage, LogotypeDetails, HashAlgAndValue } = require('@peculiar/asn1-x509-logotype');
const { RootStore } = require('../../lib/root-store');

x509.cryptoProvider.set(webcrypto);

// Fixed validation time for minted chains, so results do not depend on the clock
const MINT_NOW = new Date('2026-06-01T00:00:00.000Z');
const DAY = 24 * 3600 * 1000;

// Date that is the given number of days from MINT_NOW (negative for the past)
function daysFromMintNow(days) {
    return new Date(MINT_NOW.getTime() + days * DAY);
}

const BIMI_EKU = '1.3.6.1.5.5.7.3.31';
const LOGOTYPE_OID = '1.3.6.1.5.5.7.1.12';
const NAME_OIDS = { CN: '2.5.4.3', O: '2.5.4.10', OU: '2.5.4.11', C: '2.5.4.6' };
const MARK_TYPE_OID = '1.3.6.1.4.1.53087.1.13';
const TRADEMARK_REGISTRATION_OID = '1.3.6.1.4.1.53087.1.4';

const HASH_OIDS = {
    sha1: '1.3.14.3.2.26',
    sha256: '2.16.840.1.101.3.4.2.1',
    sha512: '2.16.840.1.101.3.4.2.3'
};

const KEY_ALGORITHMS = {
    ec: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' },
    rsa: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 }
};

const DEFAULT_SVG =
    '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Test</title><rect width="100" height="100" fill="#0a0"/></svg>';

function generateKeys(keyType) {
    return webcrypto.subtle.generateKey(KEY_ALGORITHMS[keyType], true, ['sign', 'verify']);
}

function toPem(cert) {
    return cert.toString('pem') + '\n';
}

async function createCert({ name, issuer, keyType = 'ec', ca, pathLen, extensions = [], notBefore, notAfter }) {
    const keys = await generateKeys(keyType);
    const issuerName = issuer ? issuer.cert.subjectName : name;

    const allExtensions = [new x509.BasicConstraintsExtension(ca, pathLen, true), await x509.SubjectKeyIdentifierExtension.create(keys.publicKey)];
    if (issuer) {
        allExtensions.push(await x509.AuthorityKeyIdentifierExtension.create(issuer.keys.publicKey));
    }
    if (ca) {
        allExtensions.push(new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true)); // eslint-disable-line no-bitwise
    }
    allExtensions.push(...extensions);

    const cert = await x509.X509CertificateGenerator.create({
        serialNumber: randomBytes(16)
            .toString('hex')
            .replace(/^[89a-f]/, '1'),
        subject: name,
        issuer: issuerName,
        notBefore,
        notAfter,
        publicKey: keys.publicKey,
        signingKey: issuer ? issuer.keys.privateKey : keys.privateKey,
        signingAlgorithm: KEY_ALGORITHMS[issuer ? issuer.keyType : keyType],
        extensions: allExtensions
    });

    return { cert, keys, keyType, pem: toPem(cert) };
}

function buildLogoUri({ svg, compress, dataUrlPrefix }) {
    const data = compress ? zlib.gzipSync(Buffer.from(svg)) : Buffer.from(svg);
    return dataUrlPrefix + data.toString('base64');
}

function buildLogotypeExtension(options) {
    if (options.rawLogotype) {
        return new x509.Extension(LOGOTYPE_OID, false, options.rawLogotype);
    }

    const { svg, hashAlg, badHash, omitHash, mediaType } = options;
    const logotypeURI = options.logotypeURI || buildLogoUri(options);

    let logotypeHash = [];
    if (!omitHash) {
        const digest = createHash(hashAlg)
            .update(badHash ? svg + ' ' : svg)
            .digest();
        logotypeHash = [
            new HashAlgAndValue({
                hashAlg: new AlgorithmIdentifier({ algorithm: options.hashOid || HASH_OIDS[hashAlg] }),
                hashValue: new OctetString(digest)
            })
        ];
    }

    const details = new LogotypeDetails({ mediaType, logotypeHash, logotypeURI: [logotypeURI] });
    const direct = new LogotypeData({ image: [new LogotypeImage({ imageDetails: details })] });
    const value = AsnSerializer.serialize(new LogotypeExtn({ subjectLogo: new LogotypeInfo({ direct }) }));

    return new x509.Extension(LOGOTYPE_OID, false, value);
}

// Encoded directly, as the x509 name parser mangles values that contain quotes.
// extraSubject is a list of [type, value] pairs, for example [['OU', 'Unit A'], ['OU', 'Unit B']].
function buildName(attributes) {
    const rdns = attributes.map(([type, value]) => {
        const attributeValue = new AttributeValue(type === 'C' ? { printableString: value } : { utf8String: value });
        return new RelativeDistinguishedName([new AttributeTypeAndValue({ type: NAME_OIDS[type] || type, value: attributeValue })]);
    });
    return new x509.Name(AsnSerializer.serialize(new Name(rdns)));
}

function leafSubject({ commonName, markType, trademarkRegistration, extraSubject = [] }) {
    const attributes = [['CN', commonName], ['O', commonName], ['C', 'US'], ...extraSubject];
    if (markType) {
        attributes.push([MARK_TYPE_OID, markType]);
    }
    if (trademarkRegistration) {
        attributes.push([TRADEMARK_REGISTRATION_OID, trademarkRegistration]);
    }
    return buildName(attributes);
}

/**
 * Mints root -> intermediate -> leaf. Returns the PEM bundle, the pieces, and a RootStore that trusts the root.
 *
 * Leaf options: svg, compress, dataUrlPrefix, logotypeURI, rawLogotype, mediaType, hashAlg, hashOid, badHash, omitHash, omitLogotype,
 *   eku, commonName, markType, trademarkRegistration, extraSubject, san, notBefore, notAfter
 * Chain options: keyType, intermediateKeyType, intermediateNotAfter, intermediateIsCa, intermediatePathLen, rootNotAfter,
 *   rootPathLen, leafIsCa, includeRoot
 */
async function mintChain(options = {}) {
    const opts = Object.assign(
        {
            keyType: 'ec',
            svg: DEFAULT_SVG,
            compress: true,
            dataUrlPrefix: 'data:image/svg+xml;base64,',
            mediaType: 'image/svg+xml',
            hashAlg: 'sha256',
            eku: true,
            commonName: 'Example Corp',
            markType: 'Registered Mark',
            trademarkRegistration: '1234567',
            san: ['example.com'],
            notBefore: daysFromMintNow(-30),
            notAfter: daysFromMintNow(300),
            intermediateNotAfter: daysFromMintNow(3650),
            intermediateIsCa: true,
            rootNotAfter: daysFromMintNow(7300),
            leafIsCa: false,
            includeRoot: false
        },
        options
    );

    const root = await createCert({
        name: buildName([
            ['CN', 'Test Verified Mark Root CA'],
            ['O', 'Test']
        ]),
        keyType: opts.keyType,
        ca: true,
        pathLen: opts.rootPathLen,
        notBefore: daysFromMintNow(-365),
        notAfter: opts.rootNotAfter
    });

    const intermediate = await createCert({
        name: buildName([
            ['CN', 'Test Verified Mark Intermediate CA'],
            ['O', 'Test']
        ]),
        issuer: root,
        keyType: opts.intermediateKeyType || opts.keyType,
        ca: opts.intermediateIsCa,
        pathLen: opts.intermediatePathLen,
        extensions: [new x509.ExtendedKeyUsageExtension([BIMI_EKU])],
        notBefore: daysFromMintNow(-365),
        notAfter: opts.intermediateNotAfter
    });

    const leafExtensions = [new x509.SubjectAlternativeNameExtension(opts.san.map(value => ({ type: 'dns', value })))];
    if (opts.eku) {
        leafExtensions.push(new x509.ExtendedKeyUsageExtension([BIMI_EKU]));
    }
    if (!opts.omitLogotype) {
        leafExtensions.push(buildLogotypeExtension(opts));
    }

    const leaf = await createCert({
        name: leafSubject(opts),
        issuer: intermediate,
        keyType: opts.keyType,
        ca: opts.leafIsCa,
        extensions: leafExtensions,
        notBefore: opts.notBefore,
        notAfter: opts.notAfter
    });

    const parts = [leaf.pem, intermediate.pem];
    if (opts.includeRoot) {
        parts.push(root.pem);
    }

    const rootStore = RootStore.create();
    rootStore.addCert(root.pem);

    return { bundle: parts.join(''), root, intermediate, leaf, rootStore, now: MINT_NOW };
}

// DER of a self-signed certificate without any extensions
async function mintBareCertificate() {
    const keys = await generateKeys('ec');
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: '01',
        name: buildName([['CN', 'Bare certificate']]),
        notBefore: daysFromMintNow(-1),
        notAfter: daysFromMintNow(1),
        keys,
        signingAlgorithm: KEY_ALGORITHMS.ec
    });
    return Buffer.from(cert.rawData);
}

module.exports = { mintChain, mintBareCertificate, daysFromMintNow, MINT_NOW, DEFAULT_SVG };
