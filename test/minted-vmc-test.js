/* eslint no-unused-expressions:0 */
'use strict';

const zlib = require('zlib');
const chai = require('chai');
const expect = chai.expect;

const { vmc, RootStore } = require('../lib/vmc');
const { mintChain, daysFromMintNow, DEFAULT_SVG } = require('./helpers/mint');
const { expectError } = require('./helpers/expect-error');

chai.config.includeStack = true;

function validate(chain, bundle) {
    return vmc(bundle || chain.bundle, { rootStore: chain.rootStore, now: chain.now });
}

async function mintAndValidate(options) {
    return validate(await mintChain(options));
}

function expectMintedError(options, code) {
    return expectError(() => mintAndValidate(options), code);
}

describe('Minted VMC Tests', () => {
    describe('Valid chains', () => {
        for (const keyType of ['ec', 'rsa']) {
            it(`Should validate a ${keyType.toUpperCase()} chain and return the logo`, async () => {
                const logo = await mintAndValidate({ keyType });

                expect(logo.type).to.equal('VMC');
                expect(logo.mediaType).to.equal('image/svg+xml');
                expect(logo.hashAlgo).to.equal('sha256');
                expect(logo.validHash).to.be.true;
                expect(Buffer.from(logo.logoFile, 'base64').toString()).to.equal(DEFAULT_SVG);
                expect(logo.certificate.subjectAltName).to.deep.equal(['example.com']);
                expect(logo.certificate.subject.markType).to.equal('Registered Mark');
                expect(logo.certificate.subject.trademarkRegistration).to.equal('1234567');
            });
        }

        it('Should validate a chain mixing RSA and ECDSA keys', async () => {
            const logo = await mintAndValidate({ keyType: 'ec', intermediateKeyType: 'rsa' });
            expect(logo.validHash).to.be.true;
        });

        it('Should validate a bundle that includes the root', async () => {
            const logo = await mintAndValidate({ includeRoot: true });
            expect(logo.validHash).to.be.true;
        });

        it('Should return every DNS name of the certificate', async () => {
            const logo = await mintAndValidate({ san: ['example.com', 'example.org'] });
            expect(logo.certificate.subjectAltName).to.deep.equal(['example.com', 'example.org']);
        });

        it('Should default to the current time when now is not given', async () => {
            const chain = await mintChain({ notBefore: new Date(Date.now() - 86400000), notAfter: new Date(Date.now() + 86400000) });
            const logo = await vmc(chain.bundle, { rootStore: chain.rootStore });
            expect(logo.validHash).to.be.true;
        });
    });

    describe('Mark types', () => {
        const cases = {
            'Registered Mark': 'VMC',
            'Government Mark': 'VMC',
            'Prior Use Mark': 'CMC',
            'Modified Registered Mark': 'CMC',
            'Provisional Mark': 'CMC'
        };

        for (const [markType, type] of Object.entries(cases)) {
            it(`Should report ${markType} as ${type}`, async () => {
                const logo = await mintAndValidate({ markType });
                expect(logo.type).to.equal(type);
            });
        }

        it('Should report CMC when one of repeated markType values is a CMC type', async () => {
            const logo = await mintAndValidate({ extraSubject: [['1.3.6.1.4.1.53087.1.13', 'Prior Use Mark']] });
            expect(logo.certificate.subject.markType).to.deep.equal(['Prior Use Mark', 'Registered Mark']);
            expect(logo.type).to.equal('CMC');
        });

        it('Should report a certificate without markType as VMC', async () => {
            const logo = await mintAndValidate({ markType: null });
            expect(logo.type).to.equal('VMC');
            expect(logo.certificate.subject.markType).to.not.exist;
        });
    });

    describe('Chain failures', () => {
        it('Should reject a chain that does not lead to a trusted root', async () => {
            const chain = await mintChain();
            await expectError(() => vmc(chain.bundle, { now: chain.now }), 'SELF_SIGNED_CERT_IN_CHAIN');
        });

        it('Should reject a leaf from another chain with the same issuer names', async () => {
            const [chainA, chainB] = await Promise.all([mintChain(), mintChain()]);
            const bundle = chainA.leaf.pem + chainB.intermediate.pem;
            await expectError(() => validate(chainB, bundle), 'INVALID_CHAIN');
        });

        const misorderings = {
            'intermediate, leaf': c => [c.intermediate, c.leaf],
            'root, intermediate, leaf': c => [c.root, c.intermediate, c.leaf],
            'intermediate, root, leaf': c => [c.intermediate, c.root, c.leaf],
            'leaf, root, intermediate': c => [c.leaf, c.root, c.intermediate]
        };

        for (const [order, arrange] of Object.entries(misorderings)) {
            it(`Should reject a bundle ordered as ${order}`, async () => {
                const chain = await mintChain();
                const bundle = arrange(chain)
                    .map(cert => cert.pem)
                    .join('');
                const err = await expectError(() => validate(chain, bundle), 'INVALID_CHAIN');
                expect(err.message).to.include('ordered');
            });
        }

        it('Should not blame the order for unrelated certificates', async () => {
            const [chainA, chainB] = await Promise.all([mintChain(), mintChain()]);
            const err = await expectError(() => validate(chainB, chainA.leaf.pem + chainB.intermediate.pem), 'INVALID_CHAIN');
            expect(err.message).to.equal('Invalid certificate chain');
        });

        it('Should reject a leaf without the BIMI extended key usage', async () => {
            await expectMintedError({ eku: false }, 'BIMI_EXT_KEY_MISSING');
        });

        it('Should reject an expired leaf', async () => {
            await expectMintedError({ notBefore: daysFromMintNow(-400), notAfter: daysFromMintNow(-1) }, 'CERTIFICATE_VERIFICATION_ERROR');
        });

        it('Should reject a leaf that is not yet valid', async () => {
            await expectMintedError({ notBefore: daysFromMintNow(1), notAfter: daysFromMintNow(400) }, 'CERTIFICATE_VERIFICATION_ERROR');
        });

        it('Should reject an expired intermediate', async () => {
            await expectMintedError({ intermediateNotAfter: daysFromMintNow(-1), notBefore: daysFromMintNow(-30) }, 'CERTIFICATE_VERIFICATION_ERROR');
        });

        it('Should reject an issuer that is not a certificate authority', async () => {
            const err = await expectMintedError({ intermediateIsCa: false }, 'CERTIFICATE_VERIFICATION_ERROR');
            expect(err.message).to.include('not a certificate authority');
        });

        it('Should reject a leaf that is a certificate authority', async () => {
            const err = await expectMintedError({ leafIsCa: true }, 'CERTIFICATE_VERIFICATION_ERROR');
            expect(err.message).to.include('Leaf certificate must not be a certificate authority');
        });

        it('Should reject an expired root that is not in the bundle', async () => {
            await expectMintedError({ rootNotAfter: daysFromMintNow(-1) }, 'CERTIFICATE_VERIFICATION_ERROR');
        });

        it('Should reject an expired root that is in the bundle', async () => {
            await expectMintedError({ rootNotAfter: daysFromMintNow(-1), includeRoot: true }, 'CERTIFICATE_VERIFICATION_ERROR');
        });

        it('Should accept issuers whose path length allows the chain', async () => {
            const logo = await mintAndValidate({ rootPathLen: 1, intermediatePathLen: 0, includeRoot: true });
            expect(logo.type).to.equal('VMC');
            await mintAndValidate({ rootPathLen: 1 });
        });

        for (const includeRoot of [false, true]) {
            it(`Should reject a root whose path length forbids intermediates (root ${includeRoot ? 'in' : 'not in'} the bundle)`, async () => {
                const err = await expectMintedError({ rootPathLen: 0, includeRoot }, 'INVALID_CHAIN');
                expect(err.message).to.include('longer than the issuer allows');
                expect(err.details.pathLenConstraint).to.equal(0);
                expect(err.details.certificate.subject.commonName).to.equal('Test Verified Mark Root CA');
            });
        }

        it('Should include certificate details in chain errors', async () => {
            const err = await expectMintedError({ eku: false }, 'BIMI_EXT_KEY_MISSING');
            expect(err.details.certificate.subject.commonName).to.equal('Example Corp');
            expect(err.details.certificate.subjectAltName).to.deep.equal(['example.com']);
        });
    });

    describe('Logo encodings', () => {
        it('Should accept a data URL with a charset parameter before base64', async () => {
            const logo = await mintAndValidate({ dataUrlPrefix: 'data:image/svg+xml;charset=utf-8;base64,' });
            expect(logo.validHash).to.be.true;
        });

        it('Should accept a percent-encoded data URL', async () => {
            const encoded = [...zlib.gzipSync(Buffer.from(DEFAULT_SVG))].map(byte => '%' + byte.toString(16).padStart(2, '0')).join('');
            const logo = await mintAndValidate({ logotypeURI: 'data:image/svg+xml,' + encoded });
            expect(logo.validHash).to.be.true;
            expect(Buffer.from(logo.logoFile, 'base64').toString()).to.equal(DEFAULT_SVG);
        });

        for (const hashAlg of ['sha1', 'sha512']) {
            it(`Should validate a ${hashAlg} logo hash`, async () => {
                const logo = await mintAndValidate({ hashAlg });
                expect(logo.hashAlgo).to.equal(hashAlg);
                expect(logo.validHash).to.be.true;
            });
        }

        it('Should report a logo hash mismatch without throwing', async () => {
            const logo = await mintAndValidate({ badHash: true });
            expect(logo.validHash).to.be.false;
        });

        it('Should leave validHash unset when the certificate has no logo hash', async () => {
            const logo = await mintAndValidate({ omitHash: true });
            expect(logo.validHash).to.be.undefined;
            expect(logo.logoFile).to.exist;
        });

        it('Should leave the logo unset for a remote logotype URI', async () => {
            const logo = await mintAndValidate({ logotypeURI: 'https://example.com/logo.svgz' });
            expect(logo.logoFile).to.be.undefined;
            expect(logo.validHash).to.be.undefined;
        });

        it('Should leave the logo unset for a data URL without a comma', async () => {
            const logo = await mintAndValidate({ logotypeURI: 'data:image/svg+xml;base64' });
            expect(logo.logoFile).to.be.undefined;
        });

        it('Should leave validHash unset for an unknown hash algorithm', async () => {
            const logo = await mintAndValidate({ hashOid: '1.2.3.4' });
            expect(logo.hashAlgo).to.be.undefined;
            expect(logo.validHash).to.be.undefined;
            expect(logo.logoFile).to.exist;
        });

        it('Should reject a leaf without the logotype extension', async () => {
            await expectMintedError({ omitLogotype: true }, 'INVALID_LOGOTYPE_EXT');
        });

        it('Should reject an uncompressed logo', async () => {
            await expectMintedError({ compress: false }, 'INVALID_LOGOTYPE_EXT');
        });

        it('Should reject a corrupt gzip logo', async () => {
            const corrupt = Buffer.concat([Buffer.from([0x1f, 0x8b]), Buffer.from('not really gzip')]).toString('base64');
            await expectMintedError({ logotypeURI: 'data:image/svg+xml;base64,' + corrupt }, 'INVALID_LOGOTYPE_EXT');
        });

        it('Should reject a logo that decompresses beyond the size limit', async () => {
            const bomb = '<svg>' + ' '.repeat(2 * 1024 * 1024) + '</svg>';
            const err = await expectMintedError({ svg: bomb }, 'INVALID_LOGOTYPE_EXT');
            expect(err.message).to.include('larger than');
        });
    });

    describe('Subject parsing', () => {
        it('Should return repeated attributes as an array and unescape special characters', async () => {
            const logo = await mintAndValidate({
                commonName: 'Example, "Quoted" + <Corp>; \\ Ltd',
                extraSubject: [
                    ['OU', 'Unit A'],
                    ['OU', 'Unit B'],
                    ['1.3.6.1.4.1.53087.3.2', 'US'],
                    ['1.3.6.1.4.1.53087.5.1', 'https://example.com/prior']
                ]
            });
            const subject = logo.certificate.subject;

            expect(subject.commonName).to.equal('Example, "Quoted" + <Corp>; \\ Ltd');
            expect(subject.organizationalUnitName).to.deep.equal(['Unit A', 'Unit B']);
            expect(subject.statuteCountryName).to.equal('US');
            expect(subject.priorUseMarkSourceURL).to.equal('https://example.com/prior');
        });
    });

    describe('Root store', () => {
        it('Should not trust a minted root unless it is added', async () => {
            const chain = await mintChain();
            const store = RootStore.create();
            await expectError(() => vmc(chain.bundle, { rootStore: store, now: chain.now }), 'SELF_SIGNED_CERT_IN_CHAIN');

            expect(store.addCert(chain.root.pem)).to.be.true;
            const logo = await vmc(chain.bundle, { rootStore: store, now: chain.now });
            expect(logo.validHash).to.be.true;
        });
    });
});
