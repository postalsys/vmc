/* eslint no-unused-expressions:0 */
'use strict';

const fs = require('fs');
const chai = require('chai');
const expect = chai.expect;
const Path = require('path');
const crypto = require('crypto');

const { AsnParser, AsnSerializer } = require('@peculiar/asn1-schema');
const { Certificate } = require('@peculiar/asn1-x509');

const { getCerts } = require('../lib/tools');
const { parseVMC } = require('../lib/parse-vmc');
const { mintChain, mintBareCertificate } = require('./helpers/mint');
const { expectError } = require('./helpers/expect-error');

chai.config.includeStack = true;

const fixtures = {
    cnn: getCerts(fs.readFileSync(Path.join(__dirname, 'fixtures', 'cnn.pem'))),
    redshift: getCerts(fs.readFileSync(Path.join(__dirname, 'fixtures', 'redshift.pem'))),
    digicert: getCerts(fs.readFileSync(Path.join(__dirname, 'fixtures', 'digicert.pem')))
};

describe('VMC Parser Tests', () => {
    it('Should parse Redshift VMC', async () => {
        let parsed = await parseVMC(fixtures.redshift[0].cert.raw);
        expect(parsed).to.exist;

        expect(parsed.hashAlgo).to.equal('sha256');
        expect(parsed.hashValue.toString('hex')).to.equal('07001de5838688fb340e2a92a8d1e23e5b28aea5fc195403bcfa02055b318a00');
        expect(parsed.validHash).to.be.true;

        let hash = crypto.createHash('sha256').update(parsed.logoFile).digest('hex');
        expect(hash).to.equal('07001de5838688fb340e2a92a8d1e23e5b28aea5fc195403bcfa02055b318a00');
    });

    it('Should parse CNN VMC', async () => {
        let parsed = await parseVMC(fixtures.cnn[0].cert.raw);
        expect(parsed).to.exist;

        expect(parsed.hashAlgo).to.equal('sha1');
        expect(parsed.hashValue.toString('hex')).to.equal('ea8c81da633c66a16262134a78576cdf067638e9');
        expect(parsed.validHash).to.be.true;

        let hash = crypto.createHash('sha1').update(parsed.logoFile).digest('hex');
        expect(hash).to.equal('ea8c81da633c66a16262134a78576cdf067638e9');
    });

    it('Should throw INVALID_LOGOTYPE_EXT for certificate without logotype extension', async () => {
        // digicert.pem is a root certificate without logotype extension
        await expectError(() => parseVMC(fixtures.digicert[0].cert.raw), 'INVALID_LOGOTYPE_EXT');
    });

    it('Should throw INVALID_LOGOTYPE_EXT for certificate with an empty extension list', async () => {
        await expectError(async () => parseVMC(await mintBareCertificate()), 'INVALID_LOGOTYPE_EXT');
    });

    it('Should throw INVALID_LOGOTYPE_EXT for certificate without an extensions field', async () => {
        const cert = AsnParser.parse(await mintBareCertificate(), Certificate);
        cert.tbsCertificate.extensions = undefined;
        await expectError(() => parseVMC(Buffer.from(AsnSerializer.serialize(cert))), 'INVALID_LOGOTYPE_EXT');
    });

    it('Should throw INVALID_LOGOTYPE_EXT for a malformed logotype extension', async () => {
        const chain = await mintChain({ rawLogotype: Buffer.from('not asn.1') });
        await expectError(() => parseVMC(chain.leaf.cert.rawData), 'INVALID_LOGOTYPE_EXT');
    });

    it('Should throw INVALID_LOGOTYPE_EXT for a logotype extension without an image', async () => {
        // An empty SEQUENCE is a valid LogotypeExtn with no subject logo
        const chain = await mintChain({ rawLogotype: Buffer.from([0x30, 0x00]) });
        await expectError(() => parseVMC(chain.leaf.cert.rawData), 'INVALID_LOGOTYPE_EXT');
    });
});
