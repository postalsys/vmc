/* eslint no-unused-expressions:0 */
'use strict';

const fs = require('fs');
const chai = require('chai');
const expect = chai.expect;
const Path = require('path');

const { vmc, RootStore } = require('../lib/vmc');
const { expectError } = require('./helpers/expect-error');

chai.config.includeStack = true;

// Use fixed time for validation checks
const CUR_DATE_FIXED_2 = '2024-11-05T06:50:13.343Z';

const fixtures = {
    paypal: fs.readFileSync(Path.join(__dirname, 'fixtures', 'paypal_vmc.pem'))
};

describe('VMC Function Tests', () => {
    describe('Error Cases', () => {
        it('Should throw INVALID_CERT_BUNDLE for empty certificate bundle', async () => {
            await expectError(() => vmc(''), 'INVALID_CERT_BUNDLE');
        });

        it('Should throw INVALID_CERT_BUNDLE for null certificate bundle', async () => {
            await expectError(() => vmc(null), 'INVALID_CERT_BUNDLE');
        });

        it('Should throw INVALID_CERT_BUNDLE for undefined certificate bundle', async () => {
            await expectError(() => vmc(undefined), 'INVALID_CERT_BUNDLE');
        });

        it('Should throw INVALID_CERT_BUNDLE for a malformed certificate block', async () => {
            const pem = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
            const err = await expectError(() => vmc(pem), 'INVALID_CERT_BUNDLE');
            expect(err.cause).to.exist;
        });

        it('Should throw INVALID_CERT_BUNDLE for a bundle with only a private key', async () => {
            await expectError(() => vmc('-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n'), 'INVALID_CERT_BUNDLE');
        });

        it('Should ignore non-certificate blocks in the bundle', async () => {
            const pem = fixtures.paypal.toString() + '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n';
            const logo = await vmc(pem, { now: new Date(CUR_DATE_FIXED_2) });
            expect(logo.certificate.subjectAltName).to.deep.equal(['paypal.com']);
        });
    });

    describe('Custom RootStore Option', () => {
        it('Should accept custom rootStore option', async () => {
            const customRootStore = RootStore.create();
            const logo = await vmc(fixtures.paypal, {
                rootStore: customRootStore,
                now: new Date(CUR_DATE_FIXED_2)
            });

            expect(logo).to.exist;
            expect(logo.type).to.equal('VMC');
            expect(logo.certificate.subjectAltName).to.deep.equal(['paypal.com']);
        });
    });
});
