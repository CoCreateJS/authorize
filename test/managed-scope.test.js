import assert from 'node:assert/strict';
import test from 'node:test';
import { check, init, request } from '../src/index.js';

function useDB(t, send) {
    init({ db: { execute: send } });
    t.after(() => init({}));
}

test('a managed credential is restricted to its assigned tenant', async t => {
    useDB(t, async () => ({ object: [{ type: 'apiKey', status: 'active', apiKey: 'managed-scope-key', managedOrganization: 'tenant',
        organizationId: 'scope-platform', authorize: { workflow: { createOrganizationServer: true } } }] }));
    const payload = { execute: 'workflow.createOrganizationServer', organizationId: 'scope-platform', host: 'platform.test',
        managedOrganization: 'tenant', apiKey: 'managed-scope-key' };
    assert.ok(await check({ ...payload }));
    const authorized = await request({ ...payload });
    assert.equal(authorized.managedOrganization, 'tenant');
    assert.equal(authorized.apiKey, undefined);
    for (const managedOrganization of ['other', undefined]) {
        await assert.rejects(request({ ...payload, managedOrganization }), { code: 'AUTHORIZATION_DENIED' });
    }
});

test('authorization cannot rewrite the managed tenant reference', async () => {
    const payload = { execute: 'workflow.createOrganizationServer', organizationId: 'platform', managedOrganization: 'tenant' };
    await assert.rejects(request.call({ check: async () => ({ authorized: { ...payload, managedOrganization: 'other' } }) }, payload),
        { code: 'AUTHORIZATION_DENIED' });
});

test('a managed role grants both parent workflows only within the assigned tenant', async t => {
    const role = {
        _id: '6b0700000000000000000021',
        authorize: { workflow: { createOrganizationServer: true, deleteOrganizationServer: true } }
    };
    const originalRole = structuredClone(role);
    useDB(t, async query => ({ object: query.filter
        ? [{ type: 'apiKey', status: 'active', apiKey: 'workflow-role-key', organizationId: 'role-platform', managedOrganization: 'tenant', roles: [role._id] }]
        : [role] }));
    for (const name of ['createOrganizationServer', 'deleteOrganizationServer']) {
        const payload = { execute: `workflow.${name}`, organizationId: 'role-platform', host: 'platform.test',
            managedOrganization: 'tenant', apiKey: 'workflow-role-key' };
        assert.equal((await request({ ...payload })).execute, payload.execute);
        await assert.rejects(request({ ...payload, managedOrganization: 'other' }), { code: 'AUTHORIZATION_DENIED' });
    }
    assert.deepEqual(role, originalRole, 'Permission merges leave DB role records unchanged');
});
