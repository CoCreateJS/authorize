import { test } from 'node:test';
import assert from 'node:assert/strict';
import { check, init, request } from '../src/index.js';

function useDB(t, send) {
    init({ db: { execute: send } });
    t.after(() => init({}));
}

function authorizationDocument(key) {
    return {
        type: 'apiKey', status: 'active', apiKey: key,
        organizationId: 'org',
        authorize: {
            'db.object.read': { '$storage': '$userId' }
        }
    };
}

test('user ID rules use the trusted check argument without data.socket', async t => {
    useDB(t, async request => ({
        object: [authorizationDocument(request.filter.query.$or[1]?.apiKey || 'trusted-user')]
    }));

    const data = {
        execute: 'db.object.read',
        organizationId: 'org',
        storage: 'trusted-user',
        userId: 'message-sender'
    };
    const result = await check(data, 'trusted-user');

    assert.equal(result.authorized, data);
    assert.equal(data.userId, 'message-sender');
    assert.equal('socket' in data, false);
});

test('nested $userId filters use the trusted check argument without changing data.userId', async t => {
    useDB(t, async request => ({
        object: [{
            type: 'user', status: 'active', uuid: 'independent-user-key', userId: 'trusted-filter-user',
            organizationId: 'org',
            authorize: {
                'db.object.read': {
                    '$storage': {
                        users: { 'filter.query.owner_id.$eq': '$userId' }
                    }
                }
            }
        }]
    }));

    const data = {
        execute: 'db.object.read',
        organizationId: 'org',
        storage: 'users',
        userId: 'message-sender'
    };
    const result = await check(data, 'trusted-filter-user');

    assert.equal(result.authorized, data);
    assert.equal(data.filter.query['filter.query.owner_id'].$eq, 'trusted-filter-user');
    assert.equal(data.userId, 'message-sender');
    assert.equal('socket' in data, false);
});

test('unauthenticated requests cannot use a supplied data user ID for $userId rules', async t => {
    useDB(t, async request => ({
        object: [authorizationDocument(request.filter.query.$or[1]?.apiKey || 'api-key')]
    }));

    const result = await check({
        execute: 'db.object.read',
        organizationId: 'org',
        apiKey: 'api-key',
        storage: 'forged-user',
        userId: 'forged-user'
    });

    assert.equal(result, false);
});

test('each authorization check reads the current permissions from DB', async t => {
    const reads = [];
    const key = 'fresh-permissions-key';
    const organizationId = 'fresh-permissions-org';
    const document = { type: 'apiKey', status: 'active', apiKey: key, organizationId, authorize: { 'db.object.read': true } };
    useDB(t, async request => {
        reads.push(request);
        return { object: [document] };
    });
    const data = { execute: 'db.object.read', organizationId, apiKey: key };
    assert.equal((await check({ ...data })).authorized.execute, 'db.object.read');
    document.authorize['db.object.read'] = false;
    assert.equal(await check({ ...data }), false);
    assert.equal(reads.length, 2);
    for (const request of reads) {
        assert.equal(request.execute, 'db.object.read');
        assert.equal(request.array, 'keys');
        assert.equal(request.organizationId, organizationId);
        assert.ok(request.filter.query.$or.some(condition => condition.apiKey === key));
    }
});

test('configured API endpoints and direct API paths use separate authorization branches', async t => {
    const document = {
        type: 'apiKey', status: 'active', apiKey: 'api-path-key', organizationId: 'org',
        authorize: { 'api.stripe': true }
    };
    useDB(t, async () => ({ object: [document] }));

    const configured = { execute: 'api.stripe.customers.create', organizationId: 'org', apiKey: 'api-path-key' };
    assert.equal((await check(configured)).authorized, configured);

    const direct = { execute: 'api.stripe.customers', method: 'post', organizationId: 'org', apiKey: 'api-path-key' };
    assert.equal(await check(direct), false, 'provider-level configured endpoint permission does not grant direct access');

    document.authorize = { 'api.stripe.$direct.customers': true };
    assert.equal((await check(direct)).authorized, direct);

    await assert.rejects(request.call({ check: async payload => ({
        authorized: { ...payload, method: 'delete' }
    }) }, direct), { code: 'AUTHORIZATION_DENIED' });
});

test('execute authorization path matches and legacy method is ignored', async t => {
    const organizationId = 'db-permissions-org';
    const apiKey = 'db-permissions-key';
    useDB(t, async () => ({ object: [{
        type: 'apiKey', status: 'active', apiKey, organizationId,
        authorize: { db: { object: { read: { $keys: { private: false } } } } }
    }] }));
    const request = { execute: 'db.object.read', organizationId, apiKey,
        object: [{ uuid: 'record', private: 'secret' }] };
    const result = await check(request);
    assert.equal(result.authorized.execute, 'db.object.read');
    assert.deepEqual(result.authorized.object, [{ uuid: 'record' }]);
    assert.equal(await check({ ...request, execute: 'db.object.update' }), false);
    assert.equal((await check({ ...request, execute: undefined, method: 'db.object.read' })).error,
        'execute is required');
});
