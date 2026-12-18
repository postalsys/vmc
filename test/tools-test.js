/* eslint no-unused-expressions:0 */
'use strict';

const fs = require('fs');
const chai = require('chai');
const expect = chai.expect;
const Path = require('path');
const { X509Certificate } = require('crypto');

const { getCerts, parsePemBundle, getDateString, parseSubject } = require('../lib/tools');
const { expectError } = require('./helpers/expect-error');

chai.config.includeStack = true;

const fixtures = {
    cnn: fs.readFileSync(Path.join(__dirname, 'fixtures', 'cnn.pem')),
    redshift: fs.readFileSync(Path.join(__dirname, 'fixtures', 'redshift.pem')),
    digicert: fs.readFileSync(Path.join(__dirname, 'fixtures', 'digicert.pem')),
    entrust: fs.readFileSync(Path.join(__dirname, 'fixtures', 'entrust_vmc_specific.pem')),
    globalsignRoot: fs.readFileSync(Path.join(__dirname, 'fixtures', 'globalsign-root.pem'))
};

describe('Tools Tests', () => {
    describe('parsePemBundle Tests', () => {
        it('Should parse CNN bundle', async () => {
            let certs = parsePemBundle(fixtures.cnn);
            expect(certs.length).to.equal(3);
        });

        it('Should parse Redshift bundle', async () => {
            let certs = parsePemBundle(fixtures.redshift);
            expect(certs.length).to.equal(2);
        });

        it('Should parse DigiCert root', async () => {
            let certs = parsePemBundle(fixtures.digicert);
            expect(certs.length).to.equal(1);
        });

        it('Should parse Entrust root', async () => {
            let certs = parsePemBundle(fixtures.entrust);
            expect(certs.length).to.equal(1);
        });

        it('Should parse Globalsign root', async () => {
            let certs = parsePemBundle(fixtures.globalsignRoot);
            expect(certs.length).to.equal(1);
        });
    });

    describe('getCerts Tests', () => {
        it('Should parse CNN bundle', async () => {
            let certs = getCerts(fixtures.cnn);
            expect(certs.length).to.equal(3);
            for (let cert of certs) {
                expect(cert.cert instanceof X509Certificate).to.be.true;
            }
        });

        it('Should parse Redshift bundle', async () => {
            let certs = getCerts(fixtures.redshift);
            expect(certs.length).to.equal(2);
            for (let cert of certs) {
                expect(cert.cert instanceof X509Certificate).to.be.true;
            }
        });

        it('Should return false for null input', async () => {
            let certs = getCerts(null);
            expect(certs).to.equal(false);
        });

        it('Should return false for empty string', async () => {
            let certs = getCerts('');
            expect(certs).to.equal(false);
        });

        it('Should throw INVALID_CERT_BUNDLE for a malformed certificate', async () => {
            await expectError(() => getCerts('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'), 'INVALID_CERT_BUNDLE');
        });
    });

    describe('parsePemBundle Edge Cases', () => {
        it('Should return null for null input', async () => {
            let certs = parsePemBundle(null);
            expect(certs).to.be.null;
        });

        it('Should return null for empty string', async () => {
            let certs = parsePemBundle('');
            expect(certs).to.be.null;
        });

        it('Should only return certificate blocks', async () => {
            const bundle = fixtures.digicert.toString() + '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n';
            const certs = parsePemBundle(bundle);
            expect(certs.length).to.equal(1);
            expect(certs[0]).to.include('BEGIN CERTIFICATE');
        });

        it('Should return null for invalid PEM content', async () => {
            let certs = parsePemBundle('not a valid pem');
            expect(certs).to.be.null;
        });
    });

    describe('getDateString Tests', () => {
        it('Should convert Date object to ISO string', async () => {
            let date = new Date('2024-01-15T10:30:00.000Z');
            let result = getDateString(date);
            expect(result).to.equal('2024-01-15T10:30:00.000Z');
        });

        it('Should convert valid date string to ISO string', async () => {
            let result = getDateString('Jan 15, 2024 10:30:00 GMT');
            expect(result).to.be.a('string');
            // Verify it's a valid ISO date
            let parsed = new Date(result);
            expect(parsed.toString()).to.not.equal('Invalid Date');
        });

        it('Should return original string for invalid date string', async () => {
            let result = getDateString('not a date');
            expect(result).to.equal('not a date');
        });

        it('Should return null for null input', async () => {
            let result = getDateString(null);
            expect(result).to.be.null;
        });

        it('Should return null for undefined input', async () => {
            let result = getDateString(undefined);
            expect(result).to.be.null;
        });

        it('Should handle object with toISOString method', async () => {
            let obj = {
                toISOString: () => '2024-01-15T10:30:00.000Z'
            };
            let result = getDateString(obj);
            expect(result).to.equal('2024-01-15T10:30:00.000Z');
        });

        it('Should return null for an object without string conversion', async () => {
            expect(getDateString(Object.create(null))).to.be.null;
        });

        it('Should handle object with only toString method', async () => {
            let obj = {
                toString: () => 'custom date string'
            };
            let result = getDateString(obj);
            expect(result).to.equal('custom date string');
        });
    });

    describe('parseSubject Tests', () => {
        it('Should parse standard subject with CN, O, C', async () => {
            let subject = 'CN=example.com\nO=Example Inc\nC=US';
            let result = parseSubject(subject);

            expect(result).to.be.an('object');
            expect(result.commonName).to.equal('example.com');
            expect(result.organizationName).to.equal('Example Inc');
            expect(result.countryName).to.equal('US');
        });

        it('Should parse subject with VMC OIDs', async () => {
            let subject = 'CN=example.com\n1.3.6.1.4.1.53087.1.4=12345\n1.3.6.1.4.1.53087.1.6=EXAMPLE';
            let result = parseSubject(subject);

            expect(result).to.be.an('object');
            expect(result.commonName).to.equal('example.com');
            expect(result.trademarkRegistration).to.equal('12345');
            expect(result.wordMark).to.equal('EXAMPLE');
        });

        it('Should return empty object for null input', async () => {
            let result = parseSubject(null);
            expect(result).to.be.an('object');
            expect(Object.keys(result).length).to.equal(0);
        });

        it('Should return empty object for empty string', async () => {
            let result = parseSubject('');
            expect(result).to.be.an('object');
            expect(Object.keys(result).length).to.equal(0);
        });

        it('Should handle escaped commas in values', async () => {
            let subject = 'CN=example.com\nO=Company\\, Inc';
            let result = parseSubject(subject);

            expect(result.organizationName).to.equal('Company, Inc');
        });

        it('Should handle quoted values', async () => {
            let subject = 'CN=example.com\nO="Company Name"';
            let result = parseSubject(subject);

            expect(result.organizationName).to.equal('Company Name');
        });

        it('Should unescape RFC 2253 special characters', async () => {
            let result = parseSubject('O=A\\+B \\"C\\" \\<D\\> \\; \\\\ E\\=F');
            expect(result.organizationName).to.equal('A+B "C" <D> ; \\ E=F');
        });

        it('Should decode hex escaped control characters', async () => {
            let result = parseSubject('O=Line\\0ABreak');
            expect(result.organizationName).to.equal('Line\nBreak');
        });

        it('Should not treat an escaped backslash followed by hex digits as a hex escape', async () => {
            let result = parseSubject('O=A\\\\41');
            expect(result.organizationName).to.equal('A\\41');
        });

        it('Should return repeated attributes as an array', async () => {
            let result = parseSubject('CN=example.com\nOU=One\nOU=Two\nOU=Three');
            expect(result.commonName).to.equal('example.com');
            expect(result.organizationalUnitName).to.deep.equal(['One', 'Two', 'Three']);
        });

        it('Should name the MC Requirements subject OIDs', async () => {
            let result = parseSubject(
                [
                    '1.3.6.1.4.1.53087.1.2=USPTO',
                    '1.3.6.1.4.1.53087.1.3=US',
                    '1.3.6.1.4.1.53087.1.5=LEI1',
                    '1.3.6.1.4.1.53087.1.13=Government Mark',
                    '1.3.6.1.4.1.53087.3.2=US',
                    '1.3.6.1.4.1.53087.3.3=Virginia',
                    '1.3.6.1.4.1.53087.3.4=Arlington',
                    '1.3.6.1.4.1.53087.3.5=Statute 1',
                    '1.3.6.1.4.1.53087.3.6=https://example.com/statute',
                    '1.3.6.1.4.1.53087.4.1=Pilot',
                    '1.3.6.1.4.1.53087.5.1=https://example.com/prior',
                    'jurisdictionC=US',
                    'jurisdictionST=Delaware',
                    'jurisdictionL=Dover'
                ].join('\n')
            );

            expect(result).to.deep.equal({
                trademarkOfficeName: 'USPTO',
                trademarkCountryOrRegionName: 'US',
                legalEntityIdentifier: 'LEI1',
                markType: 'Government Mark',
                statuteCountryName: 'US',
                statuteStateOrProvinceName: 'Virginia',
                statuteLocalityName: 'Arlington',
                statuteCitation: 'Statute 1',
                statuteURL: 'https://example.com/statute',
                pilotIdentifier: 'Pilot',
                priorUseMarkSourceURL: 'https://example.com/prior',
                jurisdictionCountryName: 'US',
                jurisdictionStateOrProvinceName: 'Delaware',
                jurisdictionLocalityName: 'Dover'
            });
        });

        it('Should keep a value that only looks like a JSON string', async () => {
            let result = parseSubject('O="unterminated');
            expect(result.organizationName).to.equal('"unterminated');
        });

        it('Should skip lines without a separator', async () => {
            let result = parseSubject('CN=example.com\ngarbage');
            expect(result).to.deep.equal({ commonName: 'example.com' });
        });

        it('Should handle all standard OIDs', async () => {
            let subject = 'CN=example.com\nO=Org\nOU=Unit\nL=City\nST=State\nC=US';
            let result = parseSubject(subject);

            expect(result.commonName).to.equal('example.com');
            expect(result.organizationName).to.equal('Org');
            expect(result.organizationalUnitName).to.equal('Unit');
            expect(result.localityName).to.equal('City');
            expect(result.stateOrProvinceName).to.equal('State');
            expect(result.countryName).to.equal('US');
        });
    });
});
