import { test } from 'node:test';
import assert from 'node:assert/strict';
import { check, init } from '../src/index.js';

function useDB(t, send) {
    init({ db: { execute: send } });
    t.after(() => init({}));
}

function authorizationDocument(key) {
    return {
        key,
        organization_id: 'org',
        authorize: {
            'db.object.read': { '$storage': '$user_id' }
        }
    };
}

test('user ID rules use the trusted check argument without data.socket', async t => {
    useDB(t, async request => ({
        object: [authorizationDocument(request.filter.query.$or[1]?.key || 'trusted-user')]
    }));

    const data = {
        method: 'db.object.read',
        organization_id: 'org',
        storage: 'trusted-user',
        user_id: 'message-sender'
    };
    const result = await check(data, 'trusted-user');

    assert.equal(result.authorized, data);
    assert.equal(data.user_id, 'message-sender');
    assert.equal('socket' in data, false);
});

test('nested $user_id filters use the trusted check argument without changing data.user_id', async t => {
    useDB(t, async request => ({
        object: [{
            key: 'trusted-filter-user',
            organization_id: 'org',
            authorize: {
                'db.object.read': {
                    '$storage': {
                        users: { 'filter.query.owner_id.$eq': '$user_id' }
                    }
                }
            }
        }]
    }));

    const data = {
        method: 'db.object.read',
        organization_id: 'org',
        storage: 'users',
        user_id: 'message-sender'
    };
    const result = await check(data, 'trusted-filter-user');

    assert.equal(result.authorized, data);
    assert.equal(data.filter.query['filter.query.owner_id'].$eq, 'trusted-filter-user');
    assert.equal(data.user_id, 'message-sender');
    assert.equal('socket' in data, false);
});

test('unauthenticated requests cannot use a supplied data user ID for $user_id rules', async t => {
    useDB(t, async request => ({
        object: [authorizationDocument(request.filter.query.$or[1]?.key || 'api-key')]
    }));

    const result = await check({
        method: 'db.object.read',
        organization_id: 'org',
        apikey: 'api-key',
        storage: 'forged-user',
        user_id: 'forged-user'
    });

    assert.equal(result, false);
});

test('each authorization check reads the current permissions from DB', async t => {
    const reads = [];
    const key = 'fresh-permissions-key';
    const organization_id = 'fresh-permissions-org';
    const document = { key, organization_id, authorize: { 'db.object.read': true } };
    useDB(t, async request => {
        reads.push(request);
        return { object: [document] };
    });
    const data = { method: 'db.object.read', organization_id, apikey: key };
    assert.equal((await check({ ...data })).authorized.method, 'db.object.read');
    document.authorize['db.object.read'] = false;
    assert.equal(await check({ ...data }), false);
    assert.equal(reads.length, 2);
    for (const request of reads) {
        assert.equal(request.method, 'db.object.read');
        assert.equal(request.array, 'keys');
        assert.equal(request.organization_id, organization_id);
        assert.ok(request.filter.query.$or.some(condition => condition.key === key));
    }
});

test('DB authorization path matches and sanitizes its root records', async t => {
    const organization_id = 'db-permissions-org';
    const apikey = 'db-permissions-key';
    useDB(t, async () => ({ object: [{
        key: apikey, organization_id,
        authorize: { db: { object: { read: { $keys: { private: false } } } } }
    }] }));
    const request = { authorize: 'db.object.read', organization_id, apikey,
        object: [{ uuid: 'record', private: 'secret' }] };
    const result = await check(request);
    assert.equal(result.authorized.authorize, 'db.object.read');
    assert.deepEqual(result.authorized.object, [{ uuid: 'record' }]);
    assert.equal(await check({ ...request, authorize: undefined, method: 'db.object.read' }), false);
});
