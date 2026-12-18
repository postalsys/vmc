/* eslint no-unused-expressions:0 */
'use strict';

const { expect } = require('chai');

// Runs fn (sync or async) and asserts that it throws an error with the given code
async function expectError(fn, code) {
    let error;
    try {
        await fn();
    } catch (err) {
        error = err;
    }
    expect(error, `expected an error with code ${code}`).to.exist;
    expect(error.code).to.equal(code);
    return error;
}

module.exports = { expectError };
