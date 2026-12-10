import assert from 'node:assert/strict';
import test from 'node:test';
import { check, init } from '../src/index.js';

function fixture(t, organizationId, documents, roles = []) {
    const requests = [];
    const db = { async execute(request) {
        requests.push(structuredClone(request));
        if (!request.filter) return { object: structuredClone(roles) };
        const limit = request.filter.limit;
        return { object: structuredClone(limit ? documents.slice(0, limit) : documents) };
    } };
    init({ db });
    t.after(() => init({}));
    return { db, requests, payload: { execute: 'db.object.read', organizationId, apiKey: `test-${organizationId}` } };
}

test('multiple default records cannot exclude the supplied admin key', async t => {
    const org = 'default-admin-regression';
    const { requests, payload } = fixture(t, org, [
        { default: true, type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.read': false },
        { default: 'true', type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.read': false },
        { apiKey: `test-${org}`, type: 'apiKey', status: 'active', organizationId: org, admin: true }
    ]);
    assert.equal(await check(payload), true);
    assert.equal(requests[0].filter.limit, 0);
    assert.ok(requests[0].filter.query.$or.some(query => query.apiKey === payload.apiKey));
});

test('all default permissions and role references are merged with the supplied key', async t => {
    const org = 'default-merge-regression';
    const compactUuid = '019fd11122227a998ab2aabbccddeeff';
    const hyphenatedUuid = '019fd111-3333-7a99-8ab2-aabbccddeeff';
    const { requests, payload } = fixture(t, org, [
        { default: true, type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.read': true, roles: [compactUuid] },
        { default: 1, type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.update': true, roles: ['role-two', compactUuid] },
        { apiKey: `test-${org}`, type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.delete': true, roles: [hyphenatedUuid] }
    ], [{}]);
    for (const execute of ['db.object.read', 'db.object.update', 'db.object.delete']) {
        const request = { ...payload, execute };
        assert.equal((await check(request)).authorized, request);
    }
    assert.deepEqual(requests[1].object, [{ uuid: compactUuid }, { _id: 'role-two' }, { uuid: hyphenatedUuid }]);
    assert.equal(requests.length, 6, 'Each check reads keys and roles');
});

test('requests without a supplied key merge every default', async t => {
    const org = 'anonymous-default-regression';
    const { payload } = fixture(t, org, [
        { default: true, type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.read': true },
        { default: 'true', type: 'apiKey', status: 'active', organizationId: org, 'authorize.object.update': true }
    ]);
    delete payload.apiKey;
    for (const execute of ['db.object.read', 'db.object.update']) {
        const request = { ...payload, execute };
        assert.equal((await check(request)).authorized, request);
    }
});

test('a legacy key scope is accepted only for its organization UUID', async t => {
    const uuid = '019fd11122227a998ab2aabbccddeeff';
    const legacyId = '5ff747727005da1c272740ab';
    const { db, payload } = fixture(t, uuid, [
        { apiKey: `test-${uuid}`, type: 'apiKey', status: 'active', organizationId: legacyId, admin: true }
    ]);
    db.getOrganization = async ({ uuid: requested }) => ({
        uuid: requested, _id: requested === uuid ? legacyId : '60f747727005da1c272740ac'
    });
    assert.equal(await check(payload), true);
    assert.equal(await check({ ...payload, organizationId: '019fd11133337a998ab2aabbccddeeff' }), false);
});

test('explicit admin false remains a configured override', async t => {
    const org = 'configured-admin-override';
    const { payload } = fixture(t, org, [
        { default: true, type: 'apiKey', status: 'active', organizationId: org, admin: false, 'authorize.object.read': false },
        { apiKey: `test-${org}`, type: 'apiKey', status: 'active', organizationId: org, admin: true }
    ]);
    assert.equal(await check(payload), false);
});
