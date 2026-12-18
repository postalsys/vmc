/* eslint no-unused-expressions:0 */
'use strict';

const fs = require('fs');
const chai = require('chai');
const expect = chai.expect;
const Path = require('path');
const { X509Certificate } = require('crypto');

const { getCerts } = require('../lib/tools');
const { RootStore } = require('../lib/root-store');
const { validatedChain } = require('../lib/validated-chain');

chai.config.includeStack = true;

// Use fixed time for validation checks
const CUR_DATE_FIXED = '2022-07-09T08:30:14.715Z';

const fixtures = {
    cnn: fs.readFileSync(Path.join(__dirname, 'fixtures', 'cnn.pem')),
    postal: fs.readFileSync(Path.join(__dirname, 'fixtures', 'postal_vmc.pem')),
    catchall: fs.readFileSync(Path.join(__dirname, 'fixtures', 'catchall.delivery.pem')),
    globalsign: fs.readFileSync(Path.join(__dirname, 'fixtures', 'globalsign-vmc.pem')),
    godaddyIntermediate: fs.readFileSync(Path.join(__dirname, 'fixtures', 'godaddy-intermediate.pem'))
};

// Flip a bit in the signature (the last bytes of the DER). Names and key identifiers stay intact,
// so only signature verification can tell the forged certificate apart from the real one.
function tamperSignature(entry) {
    const der = Buffer.from(entry.cert.raw);
    der[der.length - 1] = der[der.length - 1] === 0 ? 1 : 0;
    const pem = `-----BEGIN CERTIFICATE-----\n${der
        .toString('base64')
        .match(/.{1,64}/g)
        .join('\n')}\n-----END CERTIFICATE-----\n`;
    return { pem, cert: new X509Certificate(pem) };
}

function expectChainError(certs, now, code) {
    let error;
    try {
        validatedChain(certs, RootStore.create(), new Date(now));
    } catch (err) {
        error = err;
    }
    expect(error, 'chain validation should have failed').to.exist;
    expect(error.code).to.equal(code);
}

describe('Chain Validation Tests', () => {
    it('Should validate chain', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.cnn);

        // use fixed date so that the tests would not break in the future
        const chain = validatedChain(certs, rootStore, new Date(CUR_DATE_FIXED));
        expect(chain).to.exist;
        expect(chain.length).to.equal(3);
    });

    it('Should anchor GoDaddy intermediate to the built-in GoDaddy root', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.godaddyIntermediate);

        const chain = validatedChain(certs, rootStore, new Date('2026-06-01T00:00:00.000Z'));
        expect(chain).to.exist;
        expect(chain.length).to.equal(1);
    });

    it('Should reject a leaf with a forged signature', async () => {
        const certs = getCerts(fixtures.cnn);
        certs[0] = tamperSignature(certs[0]);
        expectChainError(certs, CUR_DATE_FIXED, 'INVALID_SIGNATURE');
    });

    it('Should reject an intermediate with a forged signature', async () => {
        const certs = getCerts(fixtures.cnn);
        certs[1] = tamperSignature(certs[1]);
        expectChainError(certs, CUR_DATE_FIXED, 'INVALID_SIGNATURE');
    });

    it('Should reject a forged intermediate when the bundle omits the root', async () => {
        const certs = getCerts(fixtures.cnn).slice(0, 2);
        certs[1] = tamperSignature(certs[1]);
        expectChainError(certs, CUR_DATE_FIXED, 'INVALID_SIGNATURE');
    });

    it('Should reject a forged copy of a trusted root', async () => {
        const certs = getCerts(fixtures.cnn);
        certs[2] = tamperSignature(certs[2]);
        expectChainError(certs, CUR_DATE_FIXED, 'INVALID_SIGNATURE');
    });

    it('Should reject a forged GoDaddy intermediate', async () => {
        const certs = getCerts(fixtures.godaddyIntermediate).map(tamperSignature);
        expectChainError(certs, '2026-06-01T00:00:00.000Z', 'INVALID_SIGNATURE');
    });

    it('Should validate chain without the root in the bundle', async () => {
        const certs = getCerts(fixtures.cnn).slice(0, 2);
        const chain = validatedChain(certs, RootStore.create(), new Date(CUR_DATE_FIXED));
        expect(chain.length).to.equal(2);
    });

    it('Should validate chain  (globalsign)', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.globalsign);

        // use fixed date so that the tests would not break in the future
        const chain = validatedChain(certs, rootStore, new Date('2025-04-21T11:15:01.885Z'));
        expect(chain).to.exist;
        expect(chain.length).to.equal(3);
    });

    it('Should fail chain validation', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.cnn);

        try {
            const chain = validatedChain(certs, rootStore, new Date('1982-07-09T08:30:14.715Z'));
            expect(chain).to.not.exist;
        } catch (err) {
            expect(err).to.exist;
            expect(err.code).to.equal('CERTIFICATE_VERIFICATION_ERROR');
        }
    });

    it('Should fail invalid chain', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.cnn);
        const psCerts = getCerts(fixtures.postal);
        certs[0] = psCerts[0];

        try {
            const chain = validatedChain(certs, rootStore, new Date(CUR_DATE_FIXED));
            expect(chain).to.not.exist;
        } catch (err) {
            expect(err).to.exist;
            expect(err.code).to.equal('INVALID_CHAIN');
        }
    });

    it('Should fail non-vmc validation', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.catchall);

        try {
            const chain = validatedChain(certs, rootStore, new Date(CUR_DATE_FIXED));
            expect(chain).to.not.exist;
        } catch (err) {
            expect(err).to.exist;
            expect(err.code).to.equal('SELF_SIGNED_CERT_IN_CHAIN');
        }
    });

    it('Should fail non-vmc cert with custom root cert', async () => {
        const rootStore = RootStore.create();
        const certs = getCerts(fixtures.catchall);

        rootStore.addCert(certs[certs.length - 1].pem);

        try {
            const chain = validatedChain(certs, rootStore, new Date(CUR_DATE_FIXED));
            expect(chain).to.not.exist;
        } catch (err) {
            expect(err).to.exist;
            expect(err.code).to.equal('BIMI_EXT_KEY_MISSING');
        }
    });
});
