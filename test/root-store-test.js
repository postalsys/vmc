/* eslint no-unused-expressions:0 */
'use strict';

const fs = require('fs');
const chai = require('chai');
const expect = chai.expect;
const Path = require('path');

const { RootStore } = require('../lib/root-store');
const { buildRootStore, OUTPUT_FILE } = require('../build-root-store');

chai.config.includeStack = true;

const fixtures = {
    postal: fs.readFileSync(Path.join(__dirname, 'fixtures', 'postal_vmc.pem'))
};

// Root certificates of the issuers listed at https://bimigroup.org/vmc-issuers/
const BIMI_ISSUER_ROOTS = {
    'DigiCert Verified Mark Root CA': '50:43:86:C9:EE:89:32:FE:CC:95:FA:DE:42:7F:69:C3:E2:53:4B:73:10:48:9E:30:0F:EE:44:8E:33:C4:6B:42',
    'GlobalSign Verified Mark Root R42': 'CD:12:2C:B8:77:C6:92:8B:90:17:B0:F0:B8:0D:BD:50:81:96:30:0B:BD:03:CD:73:56:C3:BE:EF:52:4E:7E:0B',
    'GoDaddy Verified Mark Root CA - VMCR1': '6A:E4:F0:B0:6B:18:7A:7F:C2:B5:81:5D:25:2B:63:76:29:73:4A:E6:4A:40:9C:CB:B5:3B:14:A3:52:56:3D:61',
    'SSL.com VMC ECC Root CA 2024': '1B:82:E7:F4:91:0B:51:E3:E8:02:A4:93:AC:DC:17:FF:58:EA:C8:B9:EB:7C:09:B5:2A:C6:CD:2E:FB:83:59:8C',
    'SSL.com VMC RSA Root CA 2024': '8F:9D:1B:76:98:88:67:82:A5:99:B4:85:10:65:1C:66:A1:AA:0C:5C:A3:19:20:97:BD:C6:85:34:15:4B:D3:0D'
};

describe('Root Store Tests', () => {
    it('Should create Root Store', async () => {
        let rootStore = RootStore.create();
        expect(rootStore).to.exist;
    });

    for (const [name, fingerprint] of Object.entries(BIMI_ISSUER_ROOTS)) {
        it(`Should include ${name}`, async () => {
            let rootStore = RootStore.create();
            const rootCert = rootStore.rootCerts.find(cert => cert.fingerprint256 === fingerprint);
            expect(rootCert).to.exist;
            expect(rootCert.subject).to.include(`CN=${name}`);
        });
    }

    it('Should match the PEM files in data/root-store (run npm run root-store)', async () => {
        // Compare contents, not text: Windows checkouts may convert the file to CRLF line endings
        expect(JSON.parse(fs.readFileSync(OUTPUT_FILE, 'utf8'))).to.deep.equal(JSON.parse(buildRootStore()));
    });

    it('Should only contain valid, self-signed CA certificates', async () => {
        let rootStore = RootStore.create();
        expect(rootStore.rootCerts.length).to.equal(JSON.parse(fs.readFileSync(OUTPUT_FILE, 'utf8')).length);

        for (const cert of rootStore.rootCerts) {
            expect(cert.ca, cert.subject).to.be.true;
            expect(cert.checkIssued(cert), cert.subject).to.be.true;
            expect(cert.verify(cert.publicKey), cert.subject).to.be.true;
            expect(new Date(cert.validTo) > new Date(), cert.subject).to.be.true;
        }
    });

    it('Should reject a malformed certificate', async () => {
        let rootStore = RootStore.create();
        expect(() => rootStore.addCert('not a certificate')).to.throw();
    });

    it('Should add extra cert to Root Store', async () => {
        let rootStore = RootStore.create();
        expect(rootStore).to.exist;
        expect(rootStore.addCert(fixtures.postal)).to.equal(true);
        expect(rootStore.addCert(fixtures.postal)).to.equal(false);
    });
});
